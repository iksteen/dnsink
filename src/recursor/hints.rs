//! Root server hints (IANA root.hints). Priming replaces them with the
//! root's own NS set at startup; they remain the fallback.

use std::net::IpAddr;

use crate::wire::Name;

const ROOTS: &[(&str, &str, &str)] = &[
    ("a.root-servers.net", "198.41.0.4", "2001:503:ba3e::2:30"),
    ("b.root-servers.net", "170.247.170.2", "2801:1b8:10::b"),
    ("c.root-servers.net", "192.33.4.12", "2001:500:2::c"),
    ("d.root-servers.net", "199.7.91.13", "2001:500:2d::d"),
    ("e.root-servers.net", "192.203.230.10", "2001:500:a8::e"),
    ("f.root-servers.net", "192.5.5.241", "2001:500:2f::f"),
    ("g.root-servers.net", "192.112.36.4", "2001:500:12::d0d"),
    ("h.root-servers.net", "198.97.190.53", "2001:500:1::53"),
    ("i.root-servers.net", "192.36.148.17", "2001:7fe::53"),
    ("j.root-servers.net", "192.58.128.30", "2001:503:c27::2:30"),
    ("k.root-servers.net", "193.0.14.129", "2001:7fd::1"),
    ("l.root-servers.net", "199.7.83.42", "2001:500:9f::42"),
    ("m.root-servers.net", "202.12.27.33", "2001:dc3::35"),
];

/// The built-in root hints: (server name, address) pairs.
pub fn root_hints() -> Vec<(Name, IpAddr)> {
    ROOTS
        .iter()
        .flat_map(|(name, v4, v6)| {
            let name: Name = name.parse().expect("valid root server name");
            [
                (name.clone(), v4.parse().expect("valid root IPv4")),
                (name, v6.parse().expect("valid root IPv6")),
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn thirteen_roots_both_families() {
        let hints = super::root_hints();
        assert_eq!(hints.len(), 26);
        assert_eq!(hints.iter().filter(|(_, a)| a.is_ipv4()).count(), 13);
    }
}
