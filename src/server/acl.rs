//! Client access control: dnsink answers only clients from allowed networks.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use thiserror::Error;

/// An IP network in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CidrError {
    #[error("invalid address in `{0}`")]
    BadAddress(String),
    #[error("invalid prefix length in `{0}`")]
    BadPrefix(String),
}

impl Cidr {
    /// A network; host bits in `addr` are cleared.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Cidr> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then(|| Cidr {
            addr: mask(addr, prefix),
            prefix,
        })
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.prefix) == self.addr
    }
}

/// Map IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`, as seen on dual-stack
/// sockets) to plain IPv4, so they are checked against IPv4 rules.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Clear all but the first `prefix` bits.
pub fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let m = u32::MAX
                .checked_shl(32 - prefix.min(32) as u32)
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(bits & m))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let m = u128::MAX
                .checked_shl(128 - prefix.min(128) as u32)
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(bits & m))
        }
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    /// `addr/prefix`, or a bare address meaning a single host.
    fn from_str(s: &str) -> Result<Cidr, CidrError> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| CidrError::BadAddress(s.into()))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p.parse().map_err(|_| CidrError::BadPrefix(s.into()))?,
        };
        Cidr::new(addr, prefix).ok_or_else(|| CidrError::BadPrefix(s.into()))
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// The set of networks whose clients may use the resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessList {
    allow: Vec<Cidr>,
}

/// Allowed with no configuration: loopback, RFC 1918, IPv6 ULA and
/// link-local. `100.64.0.0/10` is deliberately not included.
pub const DEFAULT_ALLOW: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "169.254.0.0/16",
    "fe80::/10",
];

impl Default for AccessList {
    fn default() -> AccessList {
        AccessList::new(
            DEFAULT_ALLOW
                .iter()
                .map(|s| s.parse().expect("valid default network")),
        )
    }
}

impl AccessList {
    pub fn new(allow: impl IntoIterator<Item = Cidr>) -> AccessList {
        AccessList {
            allow: allow.into_iter().collect(),
        }
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        self.allow.iter().any(|c| c.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parse() {
        assert_eq!(
            "10.1.2.3/8".parse::<Cidr>().unwrap().to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            "10.1.2.3".parse::<Cidr>().unwrap().to_string(),
            "10.1.2.3/32"
        );
        assert_eq!(
            "fe80::1/10".parse::<Cidr>().unwrap().to_string(),
            "fe80::/10"
        );
        assert_eq!(
            "0.0.0.0/0".parse::<Cidr>().unwrap().to_string(),
            "0.0.0.0/0"
        );
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("::/129".parse::<Cidr>().is_err());
        assert!("10.0.0/8".parse::<Cidr>().is_err());
        assert!("10.0.0.0/x".parse::<Cidr>().is_err());
    }

    #[test]
    fn amplification_default_allow_list_edges() {
        let acl = AccessList::default();
        let allowed = [
            "127.0.0.1",
            "127.255.255.255",
            "::1",
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "169.254.0.0",
            "169.254.255.255",
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "::ffff:192.168.1.10",
        ];
        let refused = [
            "126.255.255.255",
            "128.0.0.0",
            "::2",
            "::",
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe00::",
            "169.253.255.255",
            "169.255.0.0",
            "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fec0::",
            "8.8.8.8",
            "2001:db8::1",
            "::ffff:8.8.8.8",
            // Shared address space is left out on purpose.
            "100.64.0.0",
            "100.127.255.255",
        ];
        for a in allowed {
            assert!(acl.allows(ip(a)), "{a} should be allowed");
        }
        for a in refused {
            assert!(!acl.allows(ip(a)), "{a} should be refused");
        }
    }

    #[test]
    fn mapped_v4_never_matches_v6_rules() {
        // ::ffff:10.0.0.1 is IPv4 10.0.0.1, not something inside ::/0 only.
        let acl = AccessList::new(["::/0".parse().unwrap()]);
        assert!(!acl.allows(ip("::ffff:10.0.0.1")));
        assert!(acl.allows(ip("2001:db8::1")));
    }

    #[test]
    fn mask_prefixes() {
        assert_eq!(mask(ip("192.168.77.9"), 24), ip("192.168.77.0"));
        assert_eq!(mask(ip("192.168.77.9"), 0), ip("0.0.0.0"));
        assert_eq!(mask(ip("192.168.77.9"), 32), ip("192.168.77.9"));
        assert_eq!(mask(ip("2001:db8:1:2:3::9"), 56), ip("2001:db8:1::"));
        assert_eq!(mask(ip("2001:db8:1:2:3::9"), 64), ip("2001:db8:1:2::"));
    }
}
