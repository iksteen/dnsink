//! Simulated authoritative zones, parsed from a minimal zone-file syntax.

use std::net::SocketAddr;

use super::{Behavior, SimNetwork, reply_to};
use crate::wire::rdata::{Mx, Soa};
use crate::wire::{Class, Message, Name, RData, RType, Rcode, Record};

/// One zone's data, including delegation NS records and glue.
#[derive(Debug, Clone)]
pub struct Zone {
    pub origin: Name,
    pub records: Vec<Record>,
}

/// Parse `name ttl TYPE rdata...` lines (absolute names, `;` comments).
/// Supported types: A, AAAA, NS, CNAME, DNAME, PTR, MX, TXT, SOA.
pub fn parse_records(text: &str) -> Vec<Record> {
    text.lines()
        .map(|l| l.split(';').next().unwrap().trim())
        .filter(|l| !l.is_empty())
        .map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let name: Name = f[0].parse().unwrap_or_else(|e| panic!("{line}: {e}"));
            let ttl: u32 = f[1].parse().unwrap_or_else(|e| panic!("{line}: {e}"));
            let n = |i: usize| -> Name { f[i].parse().unwrap_or_else(|e| panic!("{line}: {e}")) };
            let num = |i: usize| -> u32 { f[i].parse().unwrap_or_else(|e| panic!("{line}: {e}")) };
            let rdata = match f[2] {
                "A" => RData::A(f[3].parse().unwrap()),
                "AAAA" => RData::Aaaa(f[3].parse().unwrap()),
                "NS" => RData::Ns(n(3)),
                "CNAME" => RData::Cname(n(3)),
                "DNAME" => RData::Dname(n(3)),
                "PTR" => RData::Ptr(n(3)),
                "MX" => RData::Mx(Box::new(Mx {
                    preference: num(3) as u16,
                    exchange: n(4),
                })),
                "TXT" => RData::Txt(vec![f[3..].join(" ").into_bytes().into_boxed_slice()].into()),
                "SOA" => RData::Soa(Box::new(Soa {
                    mname: n(3),
                    rname: n(4),
                    serial: num(5),
                    refresh: num(6),
                    retry: num(7),
                    expire: num(8),
                    minimum: num(9),
                })),
                t => panic!("unsupported type {t} in sim zone: {line}"),
            };
            Record {
                name,
                class: Class::IN,
                ttl,
                rdata,
            }
        })
        .collect()
}

impl Zone {
    /// A zone from text records; a SOA is synthesized if none is given.
    pub fn new(origin: &str, text: &str) -> Zone {
        let origin: Name = origin.parse().unwrap();
        let mut records = parse_records(text);
        if !records
            .iter()
            .any(|r| r.rtype() == RType::SOA && r.name == origin)
        {
            records.push(Record {
                name: origin.clone(),
                class: Class::IN,
                ttl: 3600,
                rdata: RData::Soa(Box::new(Soa {
                    mname: "ns.invalid".parse().unwrap(),
                    rname: "hostmaster.invalid".parse().unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 300,
                })),
            });
        }
        Zone { origin, records }
    }

    fn rrset(&self, name: &Name, rtype: RType) -> Vec<Record> {
        self.records
            .iter()
            .filter(|r| r.name == *name && r.rtype() == rtype)
            .cloned()
            .collect()
    }

    fn exists(&self, name: &Name) -> bool {
        self.records.iter().any(|r| r.name.is_subdomain_of(name))
    }

    fn soa(&self) -> Vec<Record> {
        self.rrset(&self.origin, RType::SOA)
    }

    /// The delegation point (child zone apex) covering `name`, if any.
    fn cut(&self, name: &Name, qtype: RType) -> Option<Name> {
        let base = self.origin.label_count();
        (base + 1..=name.label_count())
            .map(|k| name.suffix(k).unwrap())
            // DS records live in the parent: no referral for DS at the cut.
            .filter(|anc| !(qtype == RType::DS && anc == name))
            .find(|anc| !self.rrset(anc, RType::NS).is_empty())
    }

    /// Answer a query as an authoritative server for this zone would.
    pub fn answer(&self, query: &Message) -> Message {
        let mut r = reply_to(query);
        let Some(q) = query.question().cloned() else {
            r.header.rcode = Rcode::FORMERR.0 as u8;
            return r;
        };
        if !q.name.is_subdomain_of(&self.origin) {
            r.header.aa = false;
            r.header.rcode = Rcode::REFUSED.0 as u8;
            return r;
        }
        if let Some(cut) = self.cut(&q.name, q.qtype) {
            r.header.aa = false;
            let ns = self.rrset(&cut, RType::NS);
            for rec in &ns {
                if let RData::Ns(target) = &rec.rdata {
                    r.additionals.extend(self.rrset(target, RType::A));
                    r.additionals.extend(self.rrset(target, RType::AAAA));
                }
            }
            r.authorities = ns;
            return r;
        }
        let mut cur = q.name.clone();
        for _ in 0..16 {
            let data = self.rrset(&cur, q.qtype);
            if !data.is_empty() {
                if q.qtype == RType::NS {
                    // Like real servers: addresses of the nameservers.
                    for rec in &data {
                        if let RData::Ns(target) = &rec.rdata {
                            r.additionals.extend(self.rrset(target, RType::A));
                            r.additionals.extend(self.rrset(target, RType::AAAA));
                        }
                    }
                }
                r.answers.extend(data);
                return r;
            }
            if q.qtype != RType::CNAME
                && let Some(cname) = self.rrset(&cur, RType::CNAME).into_iter().next()
            {
                let RData::Cname(target) = &cname.rdata else {
                    unreachable!()
                };
                let target = target.clone();
                r.answers.push(cname);
                if !target.is_subdomain_of(&self.origin) {
                    return r;
                }
                cur = target;
                continue;
            }
            let dname = self.records.iter().find(|rec| {
                rec.rtype() == RType::DNAME && cur.is_subdomain_of(&rec.name) && cur != rec.name
            });
            if let Some(dname) = dname.cloned() {
                let RData::Dname(target) = &dname.rdata else {
                    unreachable!()
                };
                let keep = cur.label_count() - dname.name.label_count();
                let prefix: Vec<&[u8]> = cur.labels().take(keep).collect();
                let new = Name::from_labels(prefix.into_iter().chain(target.labels())).unwrap();
                r.answers.push(Record {
                    name: cur.clone(),
                    class: Class::IN,
                    ttl: dname.ttl,
                    rdata: RData::Cname(new.clone()),
                });
                r.answers.insert(r.answers.len() - 1, dname);
                if !new.is_subdomain_of(&self.origin) {
                    return r;
                }
                cur = new;
                continue;
            }
            break;
        }
        if !self.exists(&cur) {
            r.header.rcode = Rcode::NXDOMAIN.0 as u8;
        }
        r.authorities = self.soa();
        r
    }
}

impl SimNetwork {
    /// Serve `zones` authoritatively at `addr` (the most specific zone
    /// containing the query name answers).
    pub fn serve_zones(&self, addr: SocketAddr, zones: Vec<Zone>) {
        self.add_server(addr, move |q, _| {
            let zone = q.question().and_then(|question| {
                zones
                    .iter()
                    .filter(|z| question.name.is_subdomain_of(&z.origin))
                    .max_by_key(|z| z.origin.label_count())
            });
            match zone {
                Some(z) => Behavior::Reply(z.answer(q)),
                None => {
                    let mut r = reply_to(q);
                    r.header.aa = false;
                    r.header.rcode = Rcode::REFUSED.0 as u8;
                    Behavior::Reply(r)
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Header, Question};

    fn query(name: &str, qtype: RType) -> Message {
        Message {
            header: Header {
                id: 1,
                ..Header::default()
            },
            questions: vec![Question {
                name: name.parse().unwrap(),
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
             ns1.example.com 86400 A 192.0.2.1
             other.com 86400 NS ns.elsewhere.net",
        )
    }

    fn example() -> Zone {
        Zone::new(
            "example.com",
            "example.com 3600 NS ns1.example.com
             ns1.example.com 3600 A 192.0.2.1
             www.example.com 300 A 192.0.2.80
             alias.example.com 300 CNAME www.example.com
             out.example.com 300 CNAME www.example.net
             deep.a.b.example.com 300 A 192.0.2.99
             old.example.com 300 DNAME new.example.com
             x.new.example.com 300 A 192.0.2.7",
        )
    }

    #[test]
    fn referral_with_glue() {
        let r = com().answer(&query("www.example.com", RType::A));
        assert!(!r.header.aa);
        assert_eq!(r.authorities.len(), 1);
        assert_eq!(r.authorities[0].rtype(), RType::NS);
        assert_eq!(r.additionals.len(), 1);
        let r = com().answer(&query("www.other.com", RType::A));
        assert!(r.additionals.is_empty(), "no glue for out-of-zone NS names");
    }

    #[test]
    fn ds_is_answered_by_the_parent() {
        let mut z = com();
        z.records
            .extend(parse_records("example.com 86400 TXT pretend-ds"));
        let r = z.answer(&query("example.com", RType::DS));
        assert!(r.header.aa, "no referral for DS at the cut");
    }

    #[test]
    fn answers_cnames_dnames_and_negatives() {
        let z = example();
        let r = z.answer(&query("www.example.com", RType::A));
        assert!(r.header.aa);
        assert_eq!(r.answers.len(), 1);
        let r = z.answer(&query("alias.example.com", RType::A));
        assert_eq!(r.answers.len(), 2);
        let r = z.answer(&query("out.example.com", RType::A));
        assert_eq!(r.answers.len(), 1, "out-of-zone CNAME target is not chased");
        let r = z.answer(&query("x.old.example.com", RType::A));
        assert_eq!(r.answers.len(), 3, "DNAME, synthesized CNAME, target");
        assert_eq!(r.answers[0].rtype(), RType::DNAME);
        let r = z.answer(&query("nope.example.com", RType::A));
        assert_eq!(r.header.rcode, Rcode::NXDOMAIN.0 as u8);
        assert_eq!(r.authorities[0].rtype(), RType::SOA);
        let r = z.answer(&query("www.example.com", RType::AAAA));
        assert_eq!(r.header.rcode, 0);
        assert!(r.answers.is_empty());
        let r = z.answer(&query("b.example.com", RType::A));
        assert_eq!(r.header.rcode, 0, "empty non-terminal is NODATA");
        let r = z.answer(&query("www.example.org", RType::A));
        assert_eq!(r.header.rcode, Rcode::REFUSED.0 as u8);
    }
}
