//! Local overrides: answers configured by the user that take precedence
//! over recursion, matched by name patterns with whole-label wildcards.
//!
//! An override owns every type at the names it matches: a query for a type
//! it has no records for gets NODATA, never an upstream answer.

mod pattern;
mod text;

use std::collections::HashMap;

pub use pattern::{Pattern, PatternError, Specificity, Token};
pub use text::{RecordTextError, address, parse_rdata};
use thiserror::Error;

use crate::wire::{Class, Name, Question, RData, RType, Rcode, Record};

/// Default TTL of override answers, in seconds.
pub const DEFAULT_TTL: u32 = 5;

/// What an override answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Answer with these records (owner is the query name).
    Records(Vec<RData>),
    /// The name does not exist.
    Nxdomain,
}

/// One configured override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Override {
    pub pattern: Pattern,
    pub action: Action,
    /// TTL for this override's answers; `None` uses the set's default.
    pub ttl: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OverrideError {
    #[error("override {0}: a CNAME cannot coexist with other records")]
    CnameWithOtherData(String),
    #[error("override {0}: more than one CNAME")]
    MultipleCnames(String),
    #[error("override {0}: no records")]
    Empty(String),
}

/// An override's answer to one question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideAnswer {
    pub rcode: Rcode,
    pub answers: Vec<Record>,
    /// Set when the answer is a CNAME and the query was for another type:
    /// the caller continues resolution at this name.
    pub cname_target: Option<Name>,
}

struct Entry {
    ov: Override,
    spec: Specificity,
    order: usize,
}

/// The compiled set of overrides, ready for lookups.
#[derive(Default)]
pub struct OverrideSet {
    entries: Vec<Entry>,
    /// Exact names -> entry index (the first in config order wins).
    exact: HashMap<Name, usize>,
    /// Wildcard patterns whose rightmost token is a literal label, keyed by
    /// that label; each bucket sorted most specific first.
    by_last_label: HashMap<Box<[u8]>, Vec<usize>>,
    /// Wildcard patterns ending in a wildcard, sorted most specific first.
    unanchored: Vec<usize>,
    default_ttl: u32,
}

impl std::fmt::Debug for OverrideSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverrideSet")
            .field("overrides", &self.entries.len())
            .field("default_ttl", &self.default_ttl)
            .finish()
    }
}

impl OverrideSet {
    /// The TTL of answers from overrides that don't set their own.
    pub fn default_ttl(&self) -> u32 {
        self.default_ttl
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Compile overrides, given in config order.
    pub fn new(overrides: Vec<Override>, default_ttl: u32) -> Result<OverrideSet, OverrideError> {
        let mut set = OverrideSet {
            default_ttl,
            ..OverrideSet::default()
        };
        for (order, ov) in overrides.into_iter().enumerate() {
            validate(&ov)?;
            let spec = ov.pattern.specificity();
            let idx = set.entries.len();
            if let Some(name) = ov.pattern.as_name() {
                set.exact.entry(name).or_insert(idx);
            } else if let Some(label) = ov.pattern.last_label() {
                set.by_last_label.entry(label.into()).or_default().push(idx);
            } else {
                set.unanchored.push(idx);
            }
            set.entries.push(Entry { ov, spec, order });
        }
        let entries = &set.entries;
        let sort = |bucket: &mut Vec<usize>| {
            bucket.sort_by(|&a, &b| {
                pattern::rank(
                    (&entries[a].spec, entries[a].order),
                    (&entries[b].spec, entries[b].order),
                )
            })
        };
        set.by_last_label.values_mut().for_each(sort);
        sort(&mut set.unanchored);
        Ok(set)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The most specific override matching `name`, if any.
    pub fn lookup(&self, name: &Name) -> Option<&Override> {
        if let Some(&idx) = self.exact.get(name) {
            return Some(&self.entries[idx].ov);
        }
        let first_match = |bucket: &[usize]| {
            bucket
                .iter()
                .copied()
                .find(|&i| self.entries[i].ov.pattern.matches(name))
        };
        let last = name.labels().last().map(<[u8]>::to_ascii_lowercase);
        let anchored = last
            .and_then(|l| self.by_last_label.get(l.as_slice()))
            .and_then(|b| first_match(b));
        let unanchored = first_match(&self.unanchored);
        let best = match (anchored, unanchored) {
            (Some(a), Some(b)) => {
                let (ea, eb) = (&self.entries[a], &self.entries[b]);
                if pattern::rank((&ea.spec, ea.order), (&eb.spec, eb.order)).is_le() {
                    a
                } else {
                    b
                }
            }
            (a, b) => a.or(b)?,
        };
        Some(&self.entries[best].ov)
    }

    /// Answer a question from the overrides, or `None` if no override
    /// applies (the caller then resolves normally).
    pub fn answer(&self, q: &Question) -> Option<OverrideAnswer> {
        if q.qclass != Class::IN && q.qclass != Class::ANY {
            return None;
        }
        let ov = self.lookup(&q.name)?;
        let ttl = ov.ttl.unwrap_or(self.default_ttl);
        let record = |rdata: &RData| Record {
            name: q.name.clone(),
            class: Class::IN,
            ttl,
            rdata: rdata.clone(),
        };
        let records = match &ov.action {
            Action::Nxdomain => {
                return Some(OverrideAnswer {
                    rcode: Rcode::NXDOMAIN,
                    answers: Vec::new(),
                    cname_target: None,
                });
            }
            Action::Records(records) => records,
        };
        if let [RData::Cname(target)] = records.as_slice() {
            return Some(OverrideAnswer {
                rcode: Rcode::NOERROR,
                answers: vec![record(&records[0])],
                cname_target: (q.qtype != RType::CNAME).then(|| target.clone()),
            });
        }
        // ANY gets a minimal answer (RFC 8482 spirit): one RRset only.
        let qtype = match q.qtype {
            RType::ANY => records[0].rtype(),
            t => t,
        };
        Some(OverrideAnswer {
            rcode: Rcode::NOERROR,
            answers: records
                .iter()
                .filter(|r| r.rtype() == qtype)
                .map(record)
                .collect(),
            cname_target: None,
        })
    }
}

fn validate(ov: &Override) -> Result<(), OverrideError> {
    let Action::Records(records) = &ov.action else {
        return Ok(());
    };
    let name = || ov.pattern.to_string();
    if records.is_empty() {
        return Err(OverrideError::Empty(name()));
    }
    let cnames = records.iter().filter(|r| r.rtype() == RType::CNAME).count();
    if cnames > 1 {
        return Err(OverrideError::MultipleCnames(name()));
    }
    if cnames == 1 && records.len() > 1 {
        return Err(OverrideError::CnameWithOtherData(name()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn a(last: u8) -> RData {
        RData::A(Ipv4Addr::new(192, 168, 1, last))
    }

    fn ov(pattern: &str, records: Vec<RData>) -> Override {
        Override {
            pattern: pattern.parse().unwrap(),
            action: Action::Records(records),
            ttl: None,
        }
    }

    fn set(overrides: Vec<Override>) -> OverrideSet {
        OverrideSet::new(overrides, DEFAULT_TTL).unwrap()
    }

    fn q(name: &str, qtype: RType) -> Question {
        Question {
            name: n(name),
            qtype,
            qclass: Class::IN,
        }
    }

    /// Which override (by its first A record's last octet) answers `name`.
    fn winner(set: &OverrideSet, name: &str) -> Option<u8> {
        match &set.lookup(&n(name))?.action {
            Action::Records(r) => match r[0] {
                RData::A(ip) => Some(ip.octets()[3]),
                _ => None,
            },
            Action::Nxdomain => None,
        }
    }

    #[test]
    fn most_specific_wins_regardless_of_order() {
        let s = set(vec![
            ov("??", vec![a(1)]),
            ov("**.lan", vec![a(2)]),
            ov("*.lan", vec![a(3)]),
            ov("nas.lan", vec![a(4)]),
            ov("**.home.lan", vec![a(5)]),
        ]);
        assert_eq!(winner(&s, "nas.lan"), Some(4));
        assert_eq!(winner(&s, "NAS.LAN"), Some(4));
        assert_eq!(winner(&s, "tv.lan"), Some(3));
        assert_eq!(winner(&s, "a.b.lan"), Some(2));
        assert_eq!(winner(&s, "x.home.lan"), Some(5), "more literal labels win");
        assert_eq!(winner(&s, "example.com"), Some(1));
        assert_eq!(winner(&s, "lan"), Some(1));
    }

    #[test]
    fn config_order_breaks_ties() {
        let s = set(vec![ov("*.a.lan", vec![a(1)]), ov("x.*.lan", vec![a(2)])]);
        assert_eq!(winner(&s, "x.a.lan"), Some(1));
        let s = set(vec![ov("x.*.lan", vec![a(2)]), ov("*.a.lan", vec![a(1)])]);
        assert_eq!(winner(&s, "x.a.lan"), Some(2));
        // Duplicate exact names: the first one wins.
        let s = set(vec![ov("nas.lan", vec![a(1)]), ov("nas.lan", vec![a(2)])]);
        assert_eq!(winner(&s, "nas.lan"), Some(1));
    }

    #[test]
    fn anchored_vs_unanchored_buckets() {
        // `nas.??` (unanchored) has one wildcard; `**.lan` (anchored) has a
        // broader one. The unanchored pattern must still win.
        let s = set(vec![ov("**.lan", vec![a(1)]), ov("nas.??", vec![a(2)])]);
        assert_eq!(winner(&s, "nas.lan"), Some(1), "?? is broader than **");
        let s = set(vec![ov("**.lan", vec![a(1)]), ov("nas.*", vec![a(2)])]);
        assert_eq!(winner(&s, "nas.lan"), Some(2), "* is narrower than **");
    }

    #[test]
    fn no_match() {
        let s = set(vec![ov("*.lan", vec![a(1)])]);
        assert!(s.lookup(&n("example.com")).is_none());
        assert!(s.answer(&q("example.com", RType::A)).is_none());
        assert!(set(vec![]).lookup(&n("x")).is_none());
    }

    #[test]
    fn answer_uses_query_name_and_default_ttl() {
        let s = set(vec![ov("*.lan", vec![a(1), a(2)])]);
        let ans = s.answer(&q("Tv.Lan", RType::A)).unwrap();
        assert_eq!(ans.rcode, Rcode::NOERROR);
        assert_eq!(ans.answers.len(), 2);
        assert!(ans.answers[0].name.eq_exact(&n("Tv.Lan")));
        assert_eq!(ans.answers[0].ttl, 5);
    }

    #[test]
    fn per_override_ttl() {
        let mut o = ov("nas.lan", vec![a(1)]);
        o.ttl = Some(60);
        let s = OverrideSet::new(vec![o, ov("tv.lan", vec![a(2)])], 2).unwrap();
        assert_eq!(
            s.answer(&q("nas.lan", RType::A)).unwrap().answers[0].ttl,
            60
        );
        assert_eq!(s.answer(&q("tv.lan", RType::A)).unwrap().answers[0].ttl, 2);
    }

    #[test]
    fn other_types_get_nodata() {
        let s = set(vec![ov("nas.lan", vec![a(1)])]);
        let ans = s.answer(&q("nas.lan", RType::AAAA)).unwrap();
        assert_eq!(ans.rcode, Rcode::NOERROR);
        assert!(ans.answers.is_empty());
    }

    #[test]
    fn nxdomain_action() {
        let s = set(vec![Override {
            pattern: "**.ads.example".parse().unwrap(),
            action: Action::Nxdomain,
            ttl: None,
        }]);
        let ans = s.answer(&q("x.ads.example", RType::AAAA)).unwrap();
        assert_eq!(ans.rcode, Rcode::NXDOMAIN);
    }

    #[test]
    fn cname_answers_every_type() {
        let s = set(vec![ov("www.lan", vec![RData::Cname(n("nas.lan"))])]);
        let ans = s.answer(&q("www.lan", RType::AAAA)).unwrap();
        assert_eq!(ans.answers.len(), 1);
        assert_eq!(ans.answers[0].rtype(), RType::CNAME);
        assert_eq!(ans.cname_target, Some(n("nas.lan")));
        let ans = s.answer(&q("www.lan", RType::CNAME)).unwrap();
        assert_eq!(ans.cname_target, None);
    }

    #[test]
    fn any_is_minimal() {
        let s = set(vec![ov(
            "nas.lan",
            vec![a(1), RData::Aaaa(Ipv6Addr::LOCALHOST), a(2)],
        )]);
        let ans = s.answer(&q("nas.lan", RType::ANY)).unwrap();
        assert_eq!(ans.answers.len(), 2);
        assert!(ans.answers.iter().all(|r| r.rtype() == RType::A));
    }

    #[test]
    fn other_classes_ignored() {
        let s = set(vec![ov("nas.lan", vec![a(1)])]);
        let mut question = q("nas.lan", RType::A);
        question.qclass = Class::CH;
        assert!(s.answer(&question).is_none());
    }

    #[test]
    fn validation() {
        let cname_plus = ov("x.lan", vec![RData::Cname(n("y.lan")), a(1)]);
        assert!(matches!(
            OverrideSet::new(vec![cname_plus], 5),
            Err(OverrideError::CnameWithOtherData(_))
        ));
        let two = ov(
            "x.lan",
            vec![RData::Cname(n("y.lan")), RData::Cname(n("z.lan"))],
        );
        assert!(matches!(
            OverrideSet::new(vec![two], 5),
            Err(OverrideError::MultipleCnames(_))
        ));
        assert!(matches!(
            OverrideSet::new(vec![ov("x.lan", vec![])], 5),
            Err(OverrideError::Empty(_))
        ));
    }
}
