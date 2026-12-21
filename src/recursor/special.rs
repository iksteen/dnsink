//! Names that only mean something on the local network (or nothing at all):
//! `.local`, `home.arpa`, the reverse zones of private addresses and such.
//!
//! They are answered here instead of by the root or IANA's servers. Those
//! only know that the names don't exist, and would learn the names and
//! addresses of the user's devices. The user's overrides come first: they
//! never reach the recursor.
//!
//! From IANA's special-use names and locally-served zones registries, plus
//! `.internal`, which ICANN reserved for private use. Left out because
//! resolvers must not treat them as special: `example` (RFC 6761) and `alt`
//! (RFC 9476).

use std::net::{Ipv4Addr, Ipv6Addr};

use super::classify::Step;
use crate::cache::Validation;
use crate::wire::rdata::Soa;
use crate::wire::{Class, Name, RData, RType, Rcode, Record};

/// Short, so that clients soon see an override the user adds.
const TTL: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A reserved top-level domain: nothing in it exists.
    Tld,
    /// `localhost` and everything below it is this machine (RFC 6761).
    Localhost,
    /// An empty zone (RFC 6303). It is delegated without DS in the public
    /// DNS, which validating clients may want to see proven.
    Empty,
    /// `resolver.arpa`: nothing in it has data, but every name exists
    /// (RFC 9462 §6.4). Clients ask it how to upgrade to encrypted DNS.
    Resolver,
}

/// The special zone `name` is in, as its number of labels.
fn zone(name: &Name) -> Option<(usize, Kind)> {
    let tld = name.labels().last()?;
    let is = |s: &str| tld.eq_ignore_ascii_case(s.as_bytes());
    if is("arpa") {
        arpa_zone(name)
    } else if is("localhost") {
        Some((1, Kind::Localhost))
    } else {
        ["local", "internal", "onion", "test", "invalid"]
            .into_iter()
            .any(is)
            .then_some((1, Kind::Tld))
    }
}

fn arpa_zone(name: &Name) -> Option<(usize, Kind)> {
    let name = name.to_lowercase();
    let mut labels: Vec<&[u8]> = name.labels().collect();
    labels.reverse();
    let below = labels.get(2..)?;
    let depth = match labels[1] {
        b"home" | b"service" => 0,
        b"resolver" => return Some((2, Kind::Resolver)),
        b"in-addr" => ipv4_prefix(below)?,
        b"ip6" => ipv6_prefix(below)?,
        _ => return None,
    };
    Some((2 + depth, Kind::Empty))
}

/// How many leading octets make up the locally served prefix that the
/// address in `labels` (most significant octet first) is in.
fn ipv4_prefix(labels: &[&[u8]]) -> Option<usize> {
    // Anything but the usual spelling of a number is not an address.
    let octet = |l: &[u8]| {
        let n: u8 = std::str::from_utf8(l).ok()?.parse().ok()?;
        (n.to_string().as_bytes() == l).then_some(n)
    };
    let octets: Vec<u8> = labels.iter().map_while(|l| octet(l)).collect();
    match octets[..] {
        // This network, RFC 1918 and loopback.
        [0 | 10 | 127, ..] => Some(1),
        // RFC 1918, link-local, and carrier-grade NAT (RFC 7793).
        [172, 16..=31, ..] | [192, 168, ..] | [169, 254, ..] | [100, 64..=127, ..] => Some(2),
        // Documentation.
        [192, 0, 2, ..] | [198, 51, 100, ..] | [203, 0, 113, ..] => Some(3),
        [255, 255, 255, 255, ..] => Some(4),
        _ => None,
    }
}

/// Like [`ipv4_prefix`], for IPv6 and in nibbles.
fn ipv6_prefix(labels: &[&[u8]]) -> Option<usize> {
    const PREFIXES: [&str; 8] = [
        // Unspecified and loopback.
        "00000000000000000000000000000000",
        "00000000000000000000000000000001",
        // Unique local, link-local and documentation.
        "fd",
        "fe8",
        "fe9",
        "fea",
        "feb",
        "20010db8",
    ];
    PREFIXES.into_iter().map(str::as_bytes).find_map(|p| {
        let found = labels.len() >= p.len() && p.iter().zip(labels).all(|(n, l)| **l == [*n]);
        found.then_some(p.len())
    })
}

/// Whether `name` is never looked up on the internet.
pub(super) fn is_special(name: &Name) -> bool {
    zone(name).is_some()
}

/// The answer for a special name, or `None` if it has to be resolved.
pub(super) fn answer(name: &Name, qtype: RType) -> Option<Step> {
    let (labels, kind) = zone(name)?;
    let apex = name.label_count() == labels;
    // A zone's DS records are its parent's. They prove to validating
    // clients that the zone is unsigned (RFC 8375 §4).
    if apex && qtype == RType::DS && matches!(kind, Kind::Empty | Kind::Resolver) {
        return None;
    }
    let zone = name.suffix(labels)?;
    let record = |rdata| Record {
        name: name.clone(),
        class: Class::IN,
        ttl: TTL,
        rdata,
    };
    let soa = RData::Soa(Box::new(Soa {
        mname: zone.clone(),
        rname: "nobody.invalid".parse().expect("a valid name"),
        serial: 1,
        refresh: 3600,
        retry: 1200,
        expire: 604_800,
        minimum: TTL,
    }));
    let data = match (kind, qtype) {
        (Kind::Localhost, RType::A) => Some(RData::A(Ipv4Addr::LOCALHOST)),
        (Kind::Localhost, RType::AAAA) => Some(RData::Aaaa(Ipv6Addr::LOCALHOST)),
        (Kind::Empty | Kind::Resolver, RType::SOA) if apex => Some(soa.clone()),
        _ => None,
    };
    let exists = match kind {
        Kind::Tld => false,
        Kind::Empty => apex,
        Kind::Localhost | Kind::Resolver => true,
    };
    let (answers, authorities) = match data {
        Some(data) => (vec![record(data)], Vec::new()),
        None => {
            let mut soa = record(soa);
            soa.name = zone.clone();
            (Vec::new(), vec![soa])
        }
    };
    let rcode = if exists {
        Rcode::NOERROR
    } else {
        Rcode::NXDOMAIN
    };
    let mut step = Step::new(rcode, answers, authorities, None, &zone);
    step.validation = Validation::Insecure;
    Some(step)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// The name of the zone `name` is answered from.
    fn zone_of(name: &str) -> Option<String> {
        let name = n(name);
        let (labels, _) = zone(&name)?;
        Some(name.suffix(labels).unwrap().to_string())
    }

    fn reverse(ip: std::net::IpAddr) -> String {
        match ip {
            std::net::IpAddr::V4(ip) => {
                let [a, b, c, d] = ip.octets();
                format!("{d}.{c}.{b}.{a}.in-addr.arpa")
            }
            std::net::IpAddr::V6(ip) => {
                let hex = format!("{:032x}", u128::from(ip));
                let nibbles: Vec<String> = hex.chars().rev().map(String::from).collect();
                format!("{}.ip6.arpa", nibbles.join("."))
            }
        }
    }

    #[test]
    fn finds_the_zone() {
        for (name, zone) in [
            ("local", "local"),
            ("printer.local", "local"),
            ("_ipp._tcp.LOCAL", "LOCAL"),
            ("db.corp.internal", "internal"),
            ("x.onion", "onion"),
            ("a.test", "test"),
            ("a.invalid", "invalid"),
            ("app.localhost", "localhost"),
            ("home.arpa", "home.arpa"),
            ("nas.Home.ARPA", "Home.ARPA"),
            ("default.service.arpa", "service.arpa"),
            ("_dns.resolver.arpa", "resolver.arpa"),
            ("10.in-addr.arpa", "10.in-addr.arpa"),
            (
                "b._dns-sd._udp.0.1.168.192.in-addr.arpa",
                "168.192.in-addr.arpa",
            ),
        ] {
            assert_eq!(zone_of(name), Some(format!("{zone}.")), "{name}");
        }
        for name in [
            ".",
            "com",
            "arpa",
            "in-addr.arpa",
            "ip6.arpa",
            "local.example.com",
            "mylocal",
            "nas.home.lan",
            "example",
            "x.alt",
            "ipv4only.arpa",
            "168.192.example",
            // Above a local zone, so public.
            "172.in-addr.arpa",
            "192.in-addr.arpa",
            "f.ip6.arpa",
            "e.f.ip6.arpa",
            // Not how addresses are written.
            "010.in-addr.arpa",
            "+10.in-addr.arpa",
            "266.in-addr.arpa",
            "fd.ip6.arpa",
        ] {
            assert_eq!(zone_of(name), None, "{name}");
        }
    }

    #[test]
    fn reverse_zones_match_the_address_ranges() {
        for (ip, local) in [
            ("0.0.0.0", true),
            ("1.1.1.1", false),
            ("9.255.255.255", false),
            ("10.0.0.0", true),
            ("10.255.255.255", true),
            ("11.0.0.0", false),
            ("100.63.255.255", false),
            ("100.64.0.0", true),
            ("100.127.255.255", true),
            ("100.128.0.0", false),
            ("127.0.0.1", true),
            ("169.253.0.1", false),
            ("169.254.0.1", true),
            ("172.15.255.255", false),
            ("172.16.0.0", true),
            ("172.31.255.255", true),
            ("172.32.0.0", false),
            ("192.0.0.170", false),
            ("192.0.2.1", true),
            ("192.167.1.1", false),
            ("192.168.1.1", true),
            ("198.51.100.1", true),
            ("203.0.113.1", true),
            ("255.255.255.255", true),
            ("255.255.255.254", false),
            ("::", true),
            ("::1", true),
            ("::2", false),
            ("fc00::1", false),
            ("fd12:3456::1", true),
            ("fe7f::1", false),
            ("fe80::1", true),
            ("febf::1", true),
            ("fec0::1", false),
            ("2001:db8::1", true),
            ("2001:db9::1", false),
            ("2606:4700::1111", false),
        ] {
            let name = reverse(ip.parse().unwrap());
            assert_eq!(is_special(&n(&name)), local, "{ip}");
            assert_eq!(is_special(&n(&name.to_uppercase())), local, "{ip}");
        }
    }

    #[test]
    fn answers() {
        let ask = |name: &str, qtype| answer(&n(name), qtype).unwrap();
        for (name, qtype, rcode) in [
            // nss-mdns gives up on .local if it has a SOA in the DNS.
            ("local", RType::SOA, Rcode::NXDOMAIN),
            ("local", RType::DS, Rcode::NXDOMAIN),
            ("printer.local", RType::A, Rcode::NXDOMAIN),
            ("nas.home.arpa", RType::A, Rcode::NXDOMAIN),
            ("nas.home.arpa", RType::DS, Rcode::NXDOMAIN),
            ("home.arpa", RType::NS, Rcode::NOERROR),
            ("1.1.168.192.in-addr.arpa", RType::PTR, Rcode::NXDOMAIN),
            ("_dns.resolver.arpa", RType(64), Rcode::NOERROR),
            ("localhost", RType::MX, Rcode::NOERROR),
        ] {
            let step = ask(name, qtype);
            assert_eq!(step.rcode, rcode, "{name}");
            assert!(step.answers.is_empty(), "{name}");
            let [soa] = &step.authorities[..] else {
                panic!("{name}: {:?}", step.authorities);
            };
            assert!(n(name).is_subdomain_of(&soa.name), "{name}");
            assert_eq!((soa.rtype(), soa.ttl), (RType::SOA, TTL), "{name}");
            assert_eq!(step.validation, Validation::Insecure);
        }

        let a = ask("App.localhost", RType::A);
        assert_eq!(a.answers[0].rdata, RData::A(Ipv4Addr::LOCALHOST));
        assert!(a.answers[0].name.eq_exact(&n("App.localhost")));
        let aaaa = ask("localhost", RType::AAAA);
        assert_eq!(aaaa.answers[0].rdata, RData::Aaaa(Ipv6Addr::LOCALHOST));
        assert_eq!(ask("home.arpa", RType::SOA).answers[0].rtype(), RType::SOA);

        // Whether a zone is signed is for its parent to say.
        assert_eq!(answer(&n("home.arpa"), RType::DS), None);
        assert_eq!(answer(&n("168.192.in-addr.arpa"), RType::DS), None);
        assert_eq!(answer(&n("example.com"), RType::A), None);
    }

    proptest! {
        #[test]
        fn never_panics(
            labels in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..5), 0..6),
            under in prop::sample::select(vec!["", "arpa", "in-addr.arpa", "ip6.arpa", "local"]),
            qtype: u16,
        ) {
            let under = n(if under.is_empty() { "." } else { under });
            let labels = labels.iter().map(Vec::as_slice).chain(under.labels());
            if let Ok(name) = Name::from_labels(labels) {
                let _ = answer(&name, RType(qtype));
            }
        }
    }
}
