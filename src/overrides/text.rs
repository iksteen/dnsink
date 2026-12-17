//! Override records in presentation-like text, as written in the config:
//! a bare address (`192.168.1.10`, `fd00::10`) or `TYPE rdata`.

use std::net::IpAddr;

use thiserror::Error;

use crate::wire::Name;
use crate::wire::rdata::{Mx, RData, Srv};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RecordTextError {
    #[error("empty record")]
    Empty,
    #[error("unsupported record type `{0}` (use A, AAAA, CNAME, PTR, NS, MX, SRV or TXT)")]
    UnsupportedType(String),
    #[error("{0}: expected {1}")]
    Syntax(String, &'static str),
    #[error("{0}: invalid name: {1}")]
    BadName(String, String),
    #[error("{0}: unterminated quoted string")]
    Unterminated(String),
    #[error("{0}: TXT strings are at most 255 bytes")]
    TxtTooLong(String),
}

/// Parse one record's data. Names are absolute (a trailing dot is
/// optional).
pub fn parse_rdata(text: &str) -> Result<RData, RecordTextError> {
    let text = text.trim();
    let (ty, rest) = match text.split_once(char::is_whitespace) {
        Some((t, r)) => (t, r.trim()),
        None => (text, ""),
    };
    if ty.is_empty() {
        return Err(RecordTextError::Empty);
    }
    if rest.is_empty()
        && let Ok(ip) = ty.parse::<IpAddr>()
    {
        return Ok(address(ip));
    }
    let syntax = |what| RecordTextError::Syntax(text.to_string(), what);
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let name = |s: &str| -> Result<Name, RecordTextError> {
        s.parse().map_err(|e: crate::wire::NameError| {
            RecordTextError::BadName(text.into(), e.to_string())
        })
    };
    let one = |what| match fields.as_slice() {
        [f] => Ok(*f),
        _ => Err(syntax(what)),
    };
    let rdata = match ty.to_ascii_uppercase().as_str() {
        "A" => RData::A(
            one("an IPv4 address")?
                .parse()
                .map_err(|_| syntax("an IPv4 address"))?,
        ),
        "AAAA" => RData::Aaaa(
            one("an IPv6 address")?
                .parse()
                .map_err(|_| syntax("an IPv6 address"))?,
        ),
        "CNAME" => RData::Cname(name(one("a target name")?)?),
        "PTR" => RData::Ptr(name(one("a target name")?)?),
        "NS" => RData::Ns(name(one("a nameserver name")?)?),
        "MX" => match fields.as_slice() {
            [pref, exchange] => RData::Mx(Box::new(Mx {
                preference: pref
                    .parse()
                    .map_err(|_| syntax("MX <preference> <exchange>"))?,
                exchange: name(exchange)?,
            })),
            _ => return Err(syntax("MX <preference> <exchange>")),
        },
        "SRV" => match fields.as_slice() {
            [prio, weight, port, target] => {
                let num = |s: &str| {
                    s.parse()
                        .map_err(|_| syntax("SRV <priority> <weight> <port> <target>"))
                };
                RData::Srv(Box::new(Srv {
                    priority: num(prio)?,
                    weight: num(weight)?,
                    port: num(port)?,
                    target: name(target)?,
                }))
            }
            _ => return Err(syntax("SRV <priority> <weight> <port> <target>")),
        },
        "TXT" => RData::Txt(txt_strings(text, rest)?.into()),
        other => return Err(RecordTextError::UnsupportedType(other.to_string())),
    };
    Ok(rdata)
}

pub fn address(ip: IpAddr) -> RData {
    match ip {
        IpAddr::V4(a) => RData::A(a),
        IpAddr::V6(a) => RData::Aaaa(a),
    }
}

/// TXT data: one or more `"quoted"` strings (with `\"` and `\\`
/// escapes), or unquoted text taken as a single string.
fn txt_strings(text: &str, rest: &str) -> Result<Vec<Box<[u8]>>, RecordTextError> {
    let mut out: Vec<Box<[u8]>> = Vec::new();
    if !rest.starts_with('"') {
        out.push(rest.as_bytes().into());
    } else {
        let mut chars = rest.chars();
        loop {
            match chars.find(|c| !c.is_whitespace()) {
                None => break,
                Some('"') => {}
                Some(_) => return Err(RecordTextError::Syntax(text.into(), "quoted strings")),
            }
            let mut s = String::new();
            loop {
                match chars.next() {
                    None => return Err(RecordTextError::Unterminated(text.into())),
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some(c) => s.push(c),
                        None => return Err(RecordTextError::Unterminated(text.into())),
                    },
                    Some(c) => s.push(c),
                }
            }
            out.push(s.into_bytes().into());
        }
    }
    if out.iter().any(|s| s.len() > 255) {
        return Err(RecordTextError::TxtTooLong(text.into()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn records() {
        let cases: Vec<(&str, RData)> = vec![
            ("192.168.1.10", RData::A(Ipv4Addr::new(192, 168, 1, 10))),
            (
                "fd00::10",
                RData::Aaaa("fd00::10".parse::<Ipv6Addr>().unwrap()),
            ),
            ("A 10.0.0.1", RData::A(Ipv4Addr::new(10, 0, 0, 1))),
            ("aaaa ::1", RData::Aaaa(Ipv6Addr::LOCALHOST)),
            ("CNAME nas.home.lan.", RData::Cname(n("nas.home.lan"))),
            ("PTR nas.home.lan", RData::Ptr(n("nas.home.lan"))),
            ("NS ns.home.lan", RData::Ns(n("ns.home.lan"))),
            (
                "MX 10 mail.home.lan",
                RData::Mx(Box::new(Mx {
                    preference: 10,
                    exchange: n("mail.home.lan"),
                })),
            ),
            (
                "SRV 0 5 5060 sip.home.lan",
                RData::Srv(Box::new(Srv {
                    priority: 0,
                    weight: 5,
                    port: 5060,
                    target: n("sip.home.lan"),
                })),
            ),
            (
                "TXT v=spf1 -all",
                RData::Txt(vec![b"v=spf1 -all".as_slice().into()].into()),
            ),
            (
                r#"TXT "a \"b\"" "c""#,
                RData::Txt(vec![br#"a "b""#.as_slice().into(), b"c".as_slice().into()].into()),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(parse_rdata(text), Ok(want), "{text}");
        }
    }

    #[test]
    fn errors() {
        for bad in [
            "",
            "A",
            "A 1.2.3.4 5.6.7.8",
            "A ::1",
            "AAAA 1.2.3.4",
            "MX ten mail",
            "MX 10",
            "CNAME a..b",
            "HINFO x y",
            "192.168.1.300",
            r#"TXT "open"#,
            "nxdomain",
        ] {
            assert!(parse_rdata(bad).is_err(), "{bad:?}");
        }
        let long = format!("TXT {}", "x".repeat(256));
        assert_eq!(
            parse_rdata(&long),
            Err(RecordTextError::TxtTooLong(long.clone()))
        );
    }

    mod hostile {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn hostile_record_text_never_panics(s in "\\PC{0,80}") {
                let _ = parse_rdata(&s);
            }
        }
    }
}
