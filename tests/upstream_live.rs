//! Against the real internet; run with `cargo test --test upstream_live -- --ignored`.

use std::net::SocketAddr;

use dnsink::upstream::net::RealNetwork;
use dnsink::upstream::{QueryOptions, UpstreamClient, UpstreamConfig};
use dnsink::wire::{Class, Name, Question, RType};

#[tokio::test]
#[ignore = "needs internet access"]
async fn query_a_root_server() {
    // a.root-servers.net
    let root: SocketAddr = "198.41.0.4:53".parse().unwrap();
    let client = UpstreamClient::new(RealNetwork, UpstreamConfig::default());
    let q = Question {
        name: "com".parse::<Name>().unwrap(),
        qtype: RType::NS,
        qclass: Class::IN,
    };
    let r = client
        .query(
            root,
            &q,
            QueryOptions {
                dnssec_ok: true,
                ..QueryOptions::default()
            },
        )
        .await
        .unwrap();
    // The root refers us to the com servers.
    assert!(
        r.message
            .authorities
            .iter()
            .any(|rec| rec.rtype() == RType::NS)
    );
    assert!(client.srtt(root).is_some());
    // Root servers echo 0x20 case and support cookies; a second query must
    // still succeed over UDP.
    let r = client
        .query(root, &q, QueryOptions::default())
        .await
        .unwrap();
    assert!(!r.via_tcp);
}
