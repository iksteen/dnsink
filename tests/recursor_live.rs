//! Resolution and DNSSEC validation against the real internet, from the
//! built-in root hints and IANA trust anchors. Ignored by default:
//! `cargo test --test recursor_live -- --ignored`.

use dnsink::clock::SystemClock;
use dnsink::recursor::{Recursor, RecursorConfig};
use dnsink::server::{ResolveOptions, Resolver};
use dnsink::upstream::net::RealNetwork;
use dnsink::wire::{Class, Question, RType, Rcode};

fn question(name: &str, qtype: RType) -> Question {
    Question {
        name: name.parse().unwrap(),
        qtype,
        qclass: Class::IN,
    }
}

#[tokio::test]
#[ignore = "needs internet access"]
async fn validates_real_zones() {
    let cfg = RecursorConfig {
        // IPv6 may be routed but broken on test machines.
        ipv6: false,
        ..RecursorConfig::default()
    };
    let r = Recursor::new(cfg, RealNetwork, SystemClock::shared());
    r.prime().await;
    let opts = ResolveOptions::default();

    let res = r.resolve(&question("isc.org", RType::A), opts).await;
    assert_eq!(res.rcode, Rcode::NOERROR);
    assert!(res.authenticated, "isc.org is signed");

    let res = r
        .resolve(&question("nonexistent-dnsink-test.nl", RType::A), opts)
        .await;
    assert_eq!(res.rcode, Rcode::NXDOMAIN);
    assert!(res.authenticated, ".nl proves non-existence with NSEC3");

    let res = r.resolve(&question("google.com", RType::A), opts).await;
    assert_eq!(res.rcode, Rcode::NOERROR);
    assert!(!res.authenticated, "google.com is unsigned");

    let res = r
        .resolve(&question("dnssec-failed.org", RType::A), opts)
        .await;
    assert_eq!(res.rcode, Rcode::SERVFAIL, "deliberately broken zone");
    assert_eq!(res.extended_error.map(|e| e.code), Some(9));
}
