//! Classifying a response from a server authoritative for `zone`.
//!
//! This is where bailiwick is enforced: only records for names inside the
//! sender's zone are taken from a response; everything else is dropped and
//! never cached or used to steer resolution.

use crate::cache::Validation;
use crate::dnssec::Ede;
use crate::wire::{Class, Message, Name, RData, RType, Rcode, Record};

/// One resolution step's result for a single name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub rcode: Rcode,
    /// Records answering the name (CNAME/DNAME chain and data), with owner
    /// names normalized to our spelling.
    pub answers: Vec<Record>,
    /// For negative results: SOA and denial records. For positive ones:
    /// NSEC/NSEC3 proving a wildcard expansion, if any.
    pub authorities: Vec<Record>,
    /// The chain left the zone (or stopped) at this name: resolve it next.
    pub next: Option<Name>,
    /// The zone of the server that answered (the root for cache hits).
    pub zone: Name,
    pub validation: Validation,
    /// Why validation failed, for an Extended DNS Error.
    pub ede: Option<Ede>,
}

impl Step {
    pub fn new(
        rcode: Rcode,
        answers: Vec<Record>,
        authorities: Vec<Record>,
        next: Option<Name>,
        zone: &Name,
    ) -> Step {
        Step {
            rcode,
            answers,
            authorities,
            next,
            zone: zone.clone(),
            validation: Validation::Indeterminate,
            ede: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referral {
    /// The child zone being delegated to (strictly below the sender's zone).
    pub zone: Name,
    pub ns: Vec<Record>,
    /// In-bailiwick A/AAAA glue for the NS names.
    pub glue: Vec<Record>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classified {
    Answer(Step),
    Negative(Step),
    Referral(Referral),
    /// Useless response: error rcode, upward or sideways referral, or
    /// nothing usable. Try another server.
    Lame,
}

/// Upper bound on CNAME/DNAME hops followed inside one response.
const MAX_CHAIN_IN_RESPONSE: usize = 16;

fn rrsigs_for<'a>(
    resp: &'a Message,
    owner: &'a Name,
    covered: RType,
) -> impl Iterator<Item = Record> + 'a {
    resp.answers
        .iter()
        .filter(move |r| {
            r.name == *owner && matches!(&r.rdata, RData::Rrsig(s) if s.type_covered == covered)
        })
        .map(move |r| Record {
            name: owner.clone(),
            ..r.clone()
        })
}

/// Authority records for a negative answer: SOA, NSEC(3) and their
/// signatures, inside the zone only.
fn negative_authority(resp: &Message, zone: &Name) -> Vec<Record> {
    resp.authorities
        .iter()
        .filter(|r| r.class == Class::IN && r.name.is_subdomain_of(zone))
        .filter(|r| {
            matches!(
                r.rtype(),
                RType::SOA | RType::NSEC | RType::NSEC3 | RType::RRSIG
            )
        })
        .cloned()
        .collect()
}

/// NSEC/NSEC3 records (and signatures) that may prove a wildcard
/// expansion in a positive answer.
fn wildcard_authority(resp: &Message, zone: &Name) -> Vec<Record> {
    resp.authorities
        .iter()
        .filter(|r| r.class == Class::IN && r.name.is_subdomain_of(zone))
        .filter(|r| match &r.rdata {
            RData::Nsec(_) | RData::Nsec3(_) => true,
            RData::Rrsig(s) => matches!(s.type_covered, RType::NSEC | RType::NSEC3),
            _ => false,
        })
        .cloned()
        .collect()
}

fn has_soa(auth: &[Record]) -> bool {
    auth.iter().any(|r| r.rtype() == RType::SOA)
}

enum ChainEnd {
    Data,
    /// Stopped at this name without data for it.
    At(Name),
}

/// Follow the answer section from `qname`, accepting only records owned by
/// names inside `zone`.
fn extract_chain(
    resp: &Message,
    zone: &Name,
    qname: &Name,
    qtype: RType,
) -> Result<(Vec<Record>, ChainEnd), ()> {
    let mut out = Vec::new();
    let mut cur = qname.clone();
    for _ in 0..MAX_CHAIN_IN_RESPONSE {
        if !cur.is_subdomain_of(zone) {
            return Ok((out, ChainEnd::At(cur)));
        }
        let data: Vec<&Record> = resp
            .answers
            .iter()
            .filter(|r| r.name == cur && r.rtype() == qtype && r.class == Class::IN)
            .collect();
        if !data.is_empty() {
            out.extend(data.into_iter().map(|r| Record {
                name: cur.clone(),
                ..r.clone()
            }));
            out.extend(rrsigs_for(resp, &cur, qtype));
            return Ok((out, ChainEnd::Data));
        }
        if qtype == RType::CNAME {
            break;
        }
        // A covering DNAME takes precedence over the CNAME servers
        // synthesize next to it: the DNAME is the signed record.
        let dname = resp.answers.iter().find(|r| {
            r.rtype() == RType::DNAME
                && r.class == Class::IN
                && cur.is_subdomain_of(&r.name)
                && cur != r.name
        });
        if let Some(dname) = dname
            && dname.name.is_subdomain_of(zone)
        {
            let RData::Dname(target) = &dname.rdata else {
                unreachable!()
            };
            // RFC 6672: replace the DNAME owner suffix with the target.
            let keep = cur.label_count() - dname.name.label_count();
            let prefix: Vec<&[u8]> = cur.labels().take(keep).collect();
            let new =
                Name::from_labels(prefix.into_iter().chain(target.labels())).map_err(|_| ())?;
            out.push(dname.clone());
            out.extend(rrsigs_for(resp, &dname.name, RType::DNAME));
            out.push(Record {
                name: cur.clone(),
                class: Class::IN,
                ttl: dname.ttl,
                rdata: RData::Cname(new.clone()),
            });
            cur = new;
            continue;
        }
        if let Some(cname) = resp
            .answers
            .iter()
            .find(|r| r.name == cur && r.rtype() == RType::CNAME && r.class == Class::IN)
        {
            let RData::Cname(target) = &cname.rdata else {
                unreachable!()
            };
            let target = target.clone();
            out.push(Record {
                name: cur.clone(),
                ..cname.clone()
            });
            out.extend(rrsigs_for(resp, &cur, RType::CNAME));
            cur = target;
            continue;
        }
        break;
    }
    if out.is_empty() {
        return Ok((out, ChainEnd::At(cur)));
    }
    Ok((out, ChainEnd::At(cur)))
}

/// Classify `resp`, received from a server for `zone`, to a query for
/// `qname`/`qtype`.
pub fn classify(resp: &Message, zone: &Name, qname: &Name, qtype: RType) -> Classified {
    let rcode = resp.rcode();
    if rcode != Rcode::NOERROR && rcode != Rcode::NXDOMAIN {
        return Classified::Lame;
    }
    let Ok((answers, end)) = extract_chain(resp, zone, qname, qtype) else {
        return Classified::Lame;
    };

    if !answers.is_empty() {
        let step = match end {
            ChainEnd::Data => Step::new(
                Rcode::NOERROR,
                answers,
                wildcard_authority(resp, zone),
                None,
                zone,
            ),
            ChainEnd::At(name) if name.is_subdomain_of(zone) => {
                let auth = negative_authority(resp, zone);
                if has_soa(&auth) {
                    // The chain ends in this zone with an authoritative
                    // NXDOMAIN or NODATA for the target.
                    Step::new(rcode, answers, auth, None, zone)
                } else {
                    Step::new(
                        Rcode::NOERROR,
                        answers,
                        wildcard_authority(resp, zone),
                        Some(name),
                        zone,
                    )
                }
            }
            ChainEnd::At(name) => Step::new(
                Rcode::NOERROR,
                answers,
                wildcard_authority(resp, zone),
                Some(name),
                zone,
            ),
        };
        return Classified::Answer(step);
    }

    // Without an answer, the response can only deny the name or refer
    // downward, and a server can do neither for a name outside its zone,
    // whatever SOA it attaches.
    if !qname.is_subdomain_of(zone) {
        return Classified::Lame;
    }
    // Some authoritative servers set neither AA nor RA. Like Unbound, take
    // an entirely empty answer from them as authoritative; a recursive
    // server's (RA without AA) is lame, and so is anything carrying NS
    // records that weren't a downward referral (upward or sideways).
    let has_ns = resp.authorities.iter().any(|r| r.rtype() == RType::NS);
    let authoritative = resp.header.aa || (!resp.header.ra && !has_ns);
    if rcode == Rcode::NXDOMAIN {
        let auth = negative_authority(resp, zone);
        if !authoritative && !has_soa(&auth) {
            return Classified::Lame;
        }
        return Classified::Negative(Step::new(rcode, Vec::new(), auth, None, zone));
    }

    // NOERROR without an answer: a referral or NODATA.
    let child = resp
        .authorities
        .iter()
        .filter(|r| r.rtype() == RType::NS && r.class == Class::IN)
        .map(|r| &r.name)
        .find(|owner| {
            owner.is_subdomain_of(zone) && **owner != *zone && qname.is_subdomain_of(owner)
        })
        .cloned();
    if let Some(child) = child
        && !resp.header.aa
    {
        let ns: Vec<Record> = resp
            .authorities
            .iter()
            .filter(|r| r.rtype() == RType::NS && r.name == child)
            .cloned()
            .collect();
        let targets: Vec<&Name> = ns
            .iter()
            .filter_map(|r| match &r.rdata {
                RData::Ns(t) => Some(t),
                _ => None,
            })
            .collect();
        let glue = resp
            .additionals
            .iter()
            .filter(|r| matches!(r.rtype(), RType::A | RType::AAAA) && r.class == Class::IN)
            .filter(|r| r.name.is_subdomain_of(zone) && targets.contains(&&r.name))
            .cloned()
            .collect();
        return Classified::Referral(Referral {
            zone: child,
            ns,
            glue,
        });
    }

    let auth = negative_authority(resp, zone);
    // RFC 2308 asks for the zone's SOA, but some large providers leave it
    // out. An authoritative empty answer is NODATA all the same, like an
    // authoritative NXDOMAIN without SOA above; it just isn't cached.
    if has_soa(&auth) || authoritative {
        return Classified::Negative(Step::new(Rcode::NOERROR, Vec::new(), auth, None, zone));
    }
    Classified::Lame
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{Zone, parse_records, reply_to};
    use crate::wire::{Header, Question};

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn query(name: &str, qtype: RType) -> Message {
        Message {
            header: Header::default(),
            questions: vec![Question {
                name: n(name),
                qtype,
                qclass: Class::IN,
            }],
            ..Message::default()
        }
    }

    fn com() -> Zone {
        Zone::new(
            "com",
            "example.com 86400 NS ns1.example.com
             example.com 86400 NS ns.elsewhere.net
             ns1.example.com 86400 A 192.0.2.1",
        )
    }

    #[test]
    fn referral() {
        let resp = com().answer(&query("www.example.com", RType::A));
        let Classified::Referral(r) = classify(&resp, &n("com"), &n("www.example.com"), RType::A)
        else {
            panic!()
        };
        assert_eq!(r.zone, n("example.com"));
        assert_eq!(r.ns.len(), 2);
        assert_eq!(r.glue.len(), 1);
    }

    #[test]
    fn hostile_out_of_bailiwick_glue_dropped() {
        let mut resp = com().answer(&query("www.example.com", RType::A));
        // A glue record for a name outside the sender's zone.
        resp.additionals
            .extend(parse_records("ns.elsewhere.net 86400 A 6.6.6.6"));
        let Classified::Referral(r) = classify(&resp, &n("com"), &n("www.example.com"), RType::A)
        else {
            panic!()
        };
        assert_eq!(r.glue.len(), 1);
        assert!(r.glue.iter().all(|g| g.name.is_subdomain_of(&n("com"))));
        // Additional data for names that aren't NS targets is dropped too.
        let mut resp = com().answer(&query("www.example.com", RType::A));
        resp.additionals
            .extend(parse_records("www.bank.com 86400 A 6.6.6.6"));
        let Classified::Referral(r) = classify(&resp, &n("com"), &n("www.example.com"), RType::A)
        else {
            panic!()
        };
        assert_eq!(r.glue.len(), 1);
    }

    #[test]
    fn hostile_upward_and_sideways_referrals_are_lame() {
        let q = query("www.example.com", RType::A);
        for owner in ["com", ".", "example.net", "other.example.com"] {
            let mut resp = reply_to(&q);
            resp.header.aa = false;
            resp.authorities = parse_records(&format!("{owner} 3600 NS ns.example.net"));
            assert_eq!(
                classify(&resp, &n("example.com"), &n("www.example.com"), RType::A),
                Classified::Lame,
                "{owner}"
            );
        }
    }

    #[test]
    fn hostile_out_of_bailiwick_answers_dropped() {
        let q = query("www.example.com", RType::A);
        let mut resp = reply_to(&q);
        resp.answers = parse_records(
            "www.example.com 300 A 192.0.2.80
             www.bank.com 300 A 6.6.6.6",
        );
        let Classified::Answer(step) =
            classify(&resp, &n("example.com"), &n("www.example.com"), RType::A)
        else {
            panic!()
        };
        assert_eq!(step.answers.len(), 1);
        // A server for example.com can't answer for another zone at all.
        let q = query("www.bank.com", RType::A);
        let mut resp = reply_to(&q);
        resp.answers = parse_records("www.bank.com 300 A 6.6.6.6");
        assert_eq!(
            classify(&resp, &n("example.com"), &n("www.bank.com"), RType::A),
            Classified::Lame
        );
        // Nor deny it exists, AA or not, even with its own zone's SOA.
        resp.answers.clear();
        resp.authorities =
            parse_records("example.com 300 SOA ns.example.com h.example.com 1 2 3 4 300");
        for rcode in [Rcode::NOERROR, Rcode::NXDOMAIN] {
            resp.header.rcode = rcode.0 as u8;
            assert_eq!(
                classify(&resp, &n("example.com"), &n("www.bank.com"), RType::A),
                Classified::Lame,
                "{rcode:?}"
            );
        }
    }

    #[test]
    fn hostile_cname_out_of_zone_target_data_ignored() {
        let q = query("www.example.com", RType::A);
        let mut resp = reply_to(&q);
        resp.answers = parse_records(
            "www.example.com 300 CNAME www.bank.com
             www.bank.com 300 A 6.6.6.6",
        );
        let Classified::Answer(step) =
            classify(&resp, &n("example.com"), &n("www.example.com"), RType::A)
        else {
            panic!()
        };
        assert_eq!(step.answers.len(), 1, "only the in-zone CNAME is taken");
        assert_eq!(
            step.next,
            Some(n("www.bank.com")),
            "the target is resolved separately"
        );
    }

    #[test]
    fn owner_case_is_normalized() {
        let q = query("WwW.eXaMpLe.CoM", RType::A);
        let mut resp = reply_to(&q);
        resp.answers = parse_records("wWw.ExAmPlE.cOm 300 A 192.0.2.80");
        let Classified::Answer(step) =
            classify(&resp, &n("example.com"), &n("www.example.com"), RType::A)
        else {
            panic!()
        };
        assert!(step.answers[0].name.eq_exact(&n("www.example.com")));
    }

    #[test]
    fn negatives() {
        let z = Zone::new("example.com", "www.example.com 300 A 192.0.2.1");
        let resp = z.answer(&query("nope.example.com", RType::A));
        let Classified::Negative(s) =
            classify(&resp, &n("example.com"), &n("nope.example.com"), RType::A)
        else {
            panic!()
        };
        assert_eq!(s.rcode, Rcode::NXDOMAIN);
        assert_eq!(s.authorities[0].rtype(), RType::SOA);
        let resp = z.answer(&query("www.example.com", RType::AAAA));
        let Classified::Negative(s) =
            classify(&resp, &n("example.com"), &n("www.example.com"), RType::AAAA)
        else {
            panic!()
        };
        assert_eq!(s.rcode, Rcode::NOERROR);
        // A SOA from another zone is never taken, and without AA it does
        // not make a negative answer either.
        let mut resp = reply_to(&query("www.example.com", RType::AAAA));
        resp.authorities = parse_records("bank.com 300 SOA ns.bank.com h.bank.com 1 2 3 4 300");
        let Classified::Negative(s) =
            classify(&resp, &n("example.com"), &n("www.example.com"), RType::AAAA)
        else {
            panic!()
        };
        assert!(s.authorities.is_empty(), "foreign SOA dropped");
        // From a recursive server (RA, no AA) it's a lame answer.
        resp.header.aa = false;
        resp.header.ra = true;
        assert_eq!(
            classify(&resp, &n("example.com"), &n("www.example.com"), RType::AAAA),
            Classified::Lame
        );
    }

    #[test]
    fn authoritative_nodata_without_soa() {
        // bunnydns and others answer NODATA without the SOA RFC 2308 asks
        // for; with AA set it is still a NODATA, not a lame server.
        let resp = reply_to(&query("bunnyinfra.net", RType::A));
        let Classified::Negative(s) =
            classify(&resp, &n("bunnyinfra.net"), &n("bunnyinfra.net"), RType::A)
        else {
            panic!("an authoritative empty answer is NODATA")
        };
        assert_eq!(s.rcode, Rcode::NOERROR);
        assert!(s.answers.is_empty());
        // qh-cdn.com's servers set neither AA nor RA: still NODATA.
        let mut resp = resp;
        resp.header.aa = false;
        assert!(matches!(
            classify(&resp, &n("bunnyinfra.net"), &n("bunnyinfra.net"), RType::A),
            Classified::Negative(_)
        ));
        // A recursive server's empty answer is lame.
        resp.header.ra = true;
        assert_eq!(
            classify(&resp, &n("bunnyinfra.net"), &n("bunnyinfra.net"), RType::A),
            Classified::Lame
        );
    }

    #[test]
    fn errors_are_lame() {
        let mut resp = reply_to(&query("www.example.com", RType::A));
        for rcode in [
            Rcode::SERVFAIL,
            Rcode::REFUSED,
            Rcode::FORMERR,
            Rcode::NOTIMP,
        ] {
            resp.header.rcode = rcode.0 as u8;
            assert_eq!(
                classify(&resp, &n("example.com"), &n("www.example.com"), RType::A),
                Classified::Lame
            );
        }
    }

    #[test]
    fn dname_synthesis() {
        let z = Zone::new(
            "example.com",
            "old.example.com 300 DNAME new.example.com
             x.new.example.com 300 A 192.0.2.7",
        );
        let resp = z.answer(&query("x.old.example.com", RType::A));
        let Classified::Answer(step) =
            classify(&resp, &n("example.com"), &n("x.old.example.com"), RType::A)
        else {
            panic!()
        };
        let types: Vec<RType> = step.answers.iter().map(Record::rtype).collect();
        assert_eq!(types, [RType::DNAME, RType::CNAME, RType::A]);
        assert_eq!(step.next, None);
    }
}
