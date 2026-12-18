//! Blocking names from subscribed blocklists.
//!
//! The order of precedence, first match wins: the user's overrides, the
//! user's `allow` patterns, exception rules in any list, block rules in
//! any list. Blocking sits above the resolver and its cache, so a list
//! change takes effect at once and never touches cached answers.
//!
//! - [`list`] parses one list into a compact set.
//! - [`fetch`] downloads over HTTPS, finding hosts with dnsink's own
//!   recursor (the system's resolver may well be dnsink itself).
//! - [`update`] keeps the lists current, with the last good copy on disk.

pub mod fetch;
pub mod list;
pub mod update;

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use arc_swap::ArcSwap;

pub use list::Match;
use list::{HashKey, HashedName, List};

use crate::overrides::{Action, Override, OverrideSet, Pattern};
use crate::server::{ExtendedError, Resolution};
use crate::wire::{Class, Name, Question, RData, RType, Rcode, Record};

/// Where a blocklist comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Source {
    Url(String),
    File(PathBuf),
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Url(u) => f.write_str(u),
            Source::File(p) => p.display().fmt(f),
        }
    }
}

impl FromStr for Source {
    type Err = String;

    fn from_str(s: &str) -> Result<Source, String> {
        if s.starts_with('/') {
            return Ok(Source::File(s.into()));
        }
        fetch::check_url(s)?;
        Ok(Source::Url(s.into()))
    }
}

/// What a blocked name gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockAnswer {
    /// The unspecified address (`0.0.0.0`, `::`), where connecting fails at
    /// once; NODATA for other types.
    #[default]
    Null,
    Nxdomain,
}

/// The user's side of blocking. Part of the policy a query sees.
#[derive(Debug, Default)]
pub struct Rules {
    /// Patterns that are never blocked. Only the matching of the override
    /// set is used, for its index; the actions mean nothing.
    allow: OverrideSet,
    pub answer: BlockAnswer,
}

impl Rules {
    pub fn new(allow: Vec<Pattern>, answer: BlockAnswer) -> Rules {
        let allow = allow
            .into_iter()
            .map(|pattern| Override {
                pattern,
                action: Action::Nxdomain,
                ttl: None,
            })
            .collect();
        Rules {
            allow: OverrideSet::new(allow, 0).expect("no records to conflict"),
            answer,
        }
    }

    pub fn allows(&self, name: &Name) -> bool {
        self.allow.lookup(name).is_some()
    }

    /// The answer to a question for a blocked name.
    pub fn blocked(&self, q: &Question, ttl: u32) -> Resolution {
        let mut res = Resolution::rcode(match self.answer {
            BlockAnswer::Null => Rcode::NOERROR,
            BlockAnswer::Nxdomain => Rcode::NXDOMAIN,
        });
        // RFC 8914 §4.16: blocked by the operator of this resolver.
        res.extended_error = Some(ExtendedError {
            code: 15,
            text: "on a blocklist",
        });
        let rdata = match (self.answer, q.qtype) {
            (BlockAnswer::Null, RType::A | RType::ANY) => RData::A(Ipv4Addr::UNSPECIFIED),
            (BlockAnswer::Null, RType::AAAA) => RData::Aaaa(Ipv6Addr::UNSPECIFIED),
            _ => return res,
        };
        res.answers.push(Record {
            name: q.name.clone(),
            class: Class::IN,
            ttl,
            rdata,
        });
        res
    }
}

struct Loaded {
    source: Source,
    list: List,
}

/// The lists in use. The updater swaps them while queries read them.
pub struct Blocklists {
    key: HashKey,
    lists: ArcSwap<Vec<Arc<Loaded>>>,
}

impl Default for Blocklists {
    fn default() -> Blocklists {
        Blocklists {
            key: HashKey::random(),
            lists: ArcSwap::default(),
        }
    }
}

impl Blocklists {
    /// A parser for a list that will go into this set.
    pub fn parser(&self) -> list::ListParser {
        list::ListParser::new(self.key)
    }

    /// Add a list, or replace the one from the same source.
    pub fn set(&self, source: Source, list: List) {
        let new = Arc::new(Loaded { source, list });
        self.lists.rcu(|lists| {
            let mut lists = Vec::clone(lists);
            match lists.iter_mut().find(|l| l.source == new.source) {
                Some(l) => *l = new.clone(),
                None => lists.push(new.clone()),
            }
            lists
        });
    }

    /// Drop the lists whose source `keep` rejects.
    pub fn retain(&self, keep: impl Fn(&Source) -> bool) {
        self.lists.rcu(|lists| {
            let mut lists = Vec::clone(lists);
            lists.retain(|l| keep(&l.source));
            lists
        });
    }

    pub fn contains(&self, source: &Source) -> bool {
        self.lists.load().iter().any(|l| l.source == *source)
    }

    /// Names blocked, counting one on several lists several times.
    pub fn names(&self) -> usize {
        self.lists.load().iter().map(|l| l.list.len()).sum()
    }

    /// What the lists say about `name`: an exception in one list also
    /// holds for the others.
    pub fn check(&self, name: &Name) -> Match {
        let lists = self.lists.load();
        if lists.is_empty() {
            return Match::None;
        }
        let name = HashedName::new(self.key, name);
        let mut found = Match::None;
        for l in lists.iter() {
            match l.list.check(&name) {
                Match::Allowed => return Match::Allowed,
                Match::Blocked => found = Match::Blocked,
                Match::None => {}
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(texts: &[&str]) -> Blocklists {
        let b = Blocklists::default();
        for (i, text) in texts.iter().enumerate() {
            set(&b, i, text);
        }
        b
    }

    fn set(b: &Blocklists, i: usize, text: &str) {
        let mut p = b.parser();
        p.feed(text.as_bytes()).unwrap();
        b.set(Source::File(format!("/{i}").into()), p.finish().unwrap());
    }

    fn check(b: &Blocklists, name: &str) -> Match {
        b.check(&name.parse().unwrap())
    }

    #[test]
    fn lists_combine() {
        let b = lists(&["||ads.example^\n", "one.example\n@@||ok.ads.example^\n"]);
        assert_eq!(b.names(), 2);
        assert_eq!(check(&b, "x.ads.example"), Match::Blocked);
        assert_eq!(check(&b, "one.example"), Match::Blocked);
        assert_eq!(check(&b, "ok.ads.example"), Match::Allowed);
        assert_eq!(check(&b, "other.example"), Match::None);
        assert_eq!(check(&b, "."), Match::None);

        set(&b, 1, "two.example\n");
        assert_eq!(check(&b, "one.example"), Match::None, "replaced");
        assert_eq!(check(&b, "ok.ads.example"), Match::Blocked);
        b.retain(|s| *s == Source::File("/1".into()));
        assert_eq!(check(&b, "x.ads.example"), Match::None, "removed");
        assert_eq!(check(&b, "two.example"), Match::Blocked);
    }

    #[test]
    fn sources() {
        assert_eq!(
            "/etc/dnsink/my.txt".parse(),
            Ok(Source::File("/etc/dnsink/my.txt".into()))
        );
        assert_eq!(
            "https://lists.example/a.txt".parse(),
            Ok(Source::Url("https://lists.example/a.txt".into()))
        );
        for bad in [
            "http://lists.example/a.txt",
            "ftp://x.example/",
            "lists.example/a.txt",
            "my.txt",
            "https://",
            "https:///a",
            "https://user:pw@lists.example/a",
            "https://lists.example/a b",
            "",
        ] {
            assert!(bad.parse::<Source>().is_err(), "{bad}");
        }
    }
}
