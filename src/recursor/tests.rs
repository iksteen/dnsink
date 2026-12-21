//! Recursor tests against a simulated DNS hierarchy.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::clock::MockClock;
use crate::server::{ResolveOptions, Resolver};
use crate::sim::{Behavior, Proto, SimNetwork, Zone, parse_records, reply_to};
use crate::wire::Message;

fn sa(ip: &str) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), 53)
}

const ROOT: &str = "10.0.0.1";
const COM: &str = "10.0.1.1";
const NET: &str = "10.0.1.2";
const INFO: &str = "10.0.1.3";
const ORG: &str = "10.0.1.4";
const EXAMPLE_COM: &str = "10.0.2.1";
const EXAMPLE_NET: &str = "10.0.2.2";
const BANK: &str = "10.0.2.3";
const EXAMPLE_COM_2: &str = "10.0.2.4";

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn root_zone() -> Zone {
    Zone::new(
        ".",
        "com 172800 NS a.nic.com
         a.nic.com 172800 A 10.0.1.1
         net 172800 NS a.nic.net
         a.nic.net 172800 A 10.0.1.2
         info 172800 NS a.nic.info
         a.nic.info 172800 A 10.0.1.3
         org 172800 NS a.nic.org
         a.nic.org 172800 A 10.0.1.4",
    )
}

fn com_zone() -> Zone {
    Zone::new(
        "com",
        "example.com 172800 NS ns1.example.com
         ns1.example.com 172800 A 10.0.2.1
         bank.com 172800 NS ns1.bank.com
         ns1.bank.com 172800 A 10.0.2.3",
    )
}

fn example_com_zone() -> Zone {
    Zone::new(
        "example.com",
        "example.com 3600 NS ns1.example.com
         ns1.example.com 3600 A 10.0.2.1
         www.example.com 300 A 192.0.2.80
         alias.example.com 300 CNAME www.example.net
         inzone.example.com 300 CNAME www.example.com
         old.example.com 300 DNAME new.example.com
         host.new.example.com 300 A 192.0.2.7
         a.b.c.example.com 300 A 192.0.2.9",
    )
}

/// The standard world: root, com, net, info, org, and a few domains.
fn world() -> SimNetwork {
    let net = SimNetwork::new();
    net.serve_zones(sa(ROOT), vec![root_zone()]);
    net.serve_zones(sa(COM), vec![com_zone()]);
    net.serve_zones(
        sa(NET),
        vec![Zone::new(
            "net",
            "example.net 172800 NS ns1.example.net
             ns1.example.net 172800 A 10.0.2.2",
        )],
    );
    net.serve_zones(sa(EXAMPLE_COM), vec![example_com_zone()]);
    net.serve_zones(
        sa(EXAMPLE_NET),
        vec![Zone::new(
            "example.net",
            "www.example.net 300 A 198.51.100.80",
        )],
    );
    net.serve_zones(
        sa(BANK),
        vec![Zone::new("bank.com", "www.bank.com 300 A 203.0.113.10")],
    );
    net
}

fn config() -> RecursorConfig {
    RecursorConfig {
        root_hints: vec![(n("a.root.info"), ROOT.parse().unwrap())],
        ipv6: false,
        // Unsigned world: validation off (see dnssec_tests for signed ones).
        trust_anchors: Vec::new(),
        ..RecursorConfig::default()
    }
}

fn recursor_with(net: &SimNetwork, cfg: RecursorConfig) -> Recursor<SimNetwork> {
    Recursor::new(cfg, net.clone(), MockClock::new(1_700_000_000))
}

fn recursor(net: &SimNetwork) -> Recursor<SimNetwork> {
    recursor_with(net, config())
}

async fn ask(r: &Recursor<SimNetwork>, name: &str, qtype: RType) -> Resolution {
    let q = Question {
        name: n(name),
        qtype,
        qclass: Class::IN,
    };
    r.resolve(&q, ResolveOptions::default()).await
}

fn addrs(res: &Resolution) -> Vec<Ipv4Addr> {
    res.answers
        .iter()
        .filter_map(|r| match r.rdata {
            RData::A(a) => Some(a),
            _ => None,
        })
        .collect()
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

// --- happy paths ---------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn resolves_from_the_root() {
    let net = world();
    let r = recursor(&net);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::NOERROR);
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
    assert_eq!(net.log().len(), 3, "root, com, example.com");
}

#[tokio::test(start_paused = true)]
async fn local_names_never_leave_the_network() {
    let net = world();
    let r = recursor_with(&net, config());
    for (name, qtype) in [
        ("printer.local", RType::A),
        ("nas.home.arpa", RType::AAAA),
        ("10.1.168.192.in-addr.arpa", RType::PTR),
        ("_dns.resolver.arpa", RType(64)),
        ("localhost", RType::A),
    ] {
        let res = ask(&r, name, qtype).await;
        assert_ne!(res.rcode, Rcode::SERVFAIL, "{name}");
        assert!(!res.authenticated, "{name}");
        assert!(net.log().is_empty(), "{name}: {:?}", net.log());
    }
    // Except for the proof that such a zone is unsigned.
    ask(&r, "home.arpa", RType::DS).await;
    assert!(!net.log().is_empty());
}

#[tokio::test(start_paused = true)]
async fn hostile_public_names_pointing_at_local_ones() {
    let net = world();
    net.serve_zones(
        sa(INFO),
        vec![Zone::new(
            "info",
            "alias.info 300 CNAME nas.local
             broken.info 172800 NS localhost
             broken.info 172800 NS ns1.corp.internal",
        )],
    );
    let r = recursor_with(&net, config());
    let res = ask(&r, "alias.info", RType::A).await;
    assert_eq!(res.rcode, Rcode::NXDOMAIN);
    assert_eq!(res.answers.len(), 1, "the CNAME");

    // Neither looked up nor, for localhost, asked: that's this machine.
    let res = ask(&r, "www.broken.info", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    let asked: Vec<SocketAddr> = net.log().iter().map(|q| q.server).collect();
    assert!(
        asked.iter().all(|s| [sa(ROOT), sa(INFO)].contains(s)),
        "{asked:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn qname_minimisation_hides_the_full_name() {
    let net = world();
    let r = recursor(&net);
    ask(&r, "a.b.c.example.com", RType::A).await;
    let to = |addr: &str| -> Vec<String> {
        net.log()
            .iter()
            .filter(|s| s.server == sa(addr))
            .map(|s| s.query.questions[0].name.to_lowercase().to_string())
            .collect()
    };
    assert_eq!(to(ROOT), ["com."]);
    assert_eq!(to(COM), ["example.com."]);
    // Inside example.com each label is revealed until the full name.
    assert_eq!(
        to(EXAMPLE_COM),
        ["c.example.com.", "b.c.example.com.", "a.b.c.example.com."]
    );
    let full = net
        .log()
        .iter()
        .find(|s| s.query.questions[0].name == n("a.b.c.example.com"))
        .unwrap()
        .query
        .questions[0]
        .qtype;
    assert_eq!(full, RType::A);
}

#[tokio::test(start_paused = true)]
async fn without_minimisation_the_full_name_goes_everywhere() {
    let net = world();
    let r = recursor_with(
        &net,
        RecursorConfig {
            qname_minimisation: false,
            ..config()
        },
    );
    ask(&r, "www.example.com", RType::A).await;
    assert!(
        net.log()
            .iter()
            .all(|s| s.query.questions[0].name == n("www.example.com"))
    );
}

#[tokio::test(start_paused = true)]
async fn answers_and_delegations_are_cached() {
    let net = world();
    let r = recursor(&net);
    ask(&r, "www.example.com", RType::A).await;
    net.clear_log();
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
    assert!(net.log().is_empty(), "answered from cache");
    // Another name in the same zone goes straight to its server.
    ask(&r, "ns1.example.com", RType::A).await;
    assert_eq!(net.log().len(), 1);
    assert_eq!(net.log()[0].server, sa(EXAMPLE_COM));
}

#[tokio::test(start_paused = true)]
async fn client_spelling_is_kept() {
    let net = world();
    let r = recursor(&net);
    let res = ask(&r, "WwW.ExAmPlE.CoM", RType::A).await;
    assert!(res.answers[0].name.eq_exact(&n("WwW.ExAmPlE.CoM")));
    let res = ask(&r, "www.EXAMPLE.com", RType::A).await;
    assert!(
        res.answers[0].name.eq_exact(&n("www.EXAMPLE.com")),
        "from cache too"
    );
}

#[tokio::test(start_paused = true)]
async fn cname_across_zones() {
    let net = world();
    let r = recursor(&net);
    let res = ask(&r, "alias.example.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::NOERROR);
    assert_eq!(res.answers.len(), 2);
    assert_eq!(res.answers[0].rtype(), RType::CNAME);
    assert_eq!(res.answers[1].name, n("www.example.net"));
    assert_eq!(addrs(&res), [ip("198.51.100.80")]);
    // And again from cache, chain intact.
    net.clear_log();
    let res = ask(&r, "alias.example.com", RType::A).await;
    assert_eq!(res.answers.len(), 2);
    assert!(net.log().is_empty());
}

#[tokio::test(start_paused = true)]
async fn cname_inside_zone_and_dname() {
    let net = world();
    let r = recursor(&net);
    let res = ask(&r, "inzone.example.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
    let res = ask(&r, "host.old.example.com", RType::A).await;
    let types: Vec<RType> = res.answers.iter().map(Record::rtype).collect();
    assert_eq!(types, [RType::DNAME, RType::CNAME, RType::A]);
    assert_eq!(addrs(&res), [ip("192.0.2.7")]);
}

#[tokio::test(start_paused = true)]
async fn nxdomain_and_nodata() {
    let net = world();
    let r = recursor(&net);
    let res = ask(&r, "nope.example.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::NXDOMAIN);
    assert!(res.answers.is_empty());
    assert_eq!(res.authorities[0].rtype(), RType::SOA);
    net.clear_log();
    assert_eq!(
        ask(&r, "nope.example.com", RType::A).await.rcode,
        Rcode::NXDOMAIN
    );
    assert!(net.log().is_empty(), "negative answers are cached");

    let res = ask(&r, "www.example.com", RType::AAAA).await;
    assert_eq!(res.rcode, Rcode::NOERROR);
    assert!(res.answers.is_empty());
    assert_eq!(res.authorities[0].rtype(), RType::SOA);
}

#[tokio::test(start_paused = true)]
async fn lame_and_dead_servers_are_skipped() {
    let net = world();
    // example.com gets two more nameservers: one silent, one refusing.
    net.serve_zones(
        sa(COM),
        vec![Zone::new(
            "com",
            "example.com 172800 NS dead.example.com
             example.com 172800 NS lame.example.com
             example.com 172800 NS ns1.example.com
             dead.example.com 172800 A 10.0.9.1
             lame.example.com 172800 A 10.0.9.2
             ns1.example.com 172800 A 10.0.2.1",
        )],
    );
    net.add_server(sa("10.0.9.1"), |_, _| Behavior::Silent);
    net.add_server(sa("10.0.9.2"), |q, _| {
        let mut r = reply_to(q);
        r.header.rcode = Rcode::REFUSED.0 as u8;
        Behavior::Reply(r)
    });
    let r = recursor(&net);
    for name in ["www", "inzone", "ns1", "lame", "dead", "a.b.c"] {
        let res = ask(&r, &format!("{name}.example.com"), RType::A).await;
        assert_ne!(res.rcode, Rcode::SERVFAIL, "{name}");
    }
    // Each bad server is tried once (one UDP attempt for the silent one:
    // there are others to ask), then avoided because of its penalised RTT.
    assert!(
        net.queries_to(sa("10.0.9.1")) <= 1,
        "{}",
        net.queries_to(sa("10.0.9.1"))
    );
    assert!(
        net.queries_to(sa("10.0.9.2")) <= 1,
        "{}",
        net.queries_to(sa("10.0.9.2"))
    );
}

#[tokio::test(start_paused = true)]
async fn dead_servers_cost_one_short_timeout_each() {
    let net = world();
    net.serve_zones(
        sa(COM),
        vec![Zone::new(
            "com",
            "example.com 172800 NS dead1.example.com
             example.com 172800 NS dead2.example.com
             example.com 172800 NS dead3.example.com
             example.com 172800 NS ns1.example.com
             dead1.example.com 172800 A 10.0.9.1
             dead2.example.com 172800 A 10.0.9.2
             dead3.example.com 172800 A 10.0.9.3
             ns1.example.com 172800 A 10.0.2.1",
        )],
    );
    for ip in ["10.0.9.1", "10.0.9.2", "10.0.9.3"] {
        net.add_server(sa(ip), |_, _| Behavior::Silent);
    }
    let r = recursor(&net);
    let started = tokio::time::Instant::now();
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
    // At worst all three dead servers come first: 800 ms each, not the
    // 2 × 1.5 s of retrying each one; well within a stub's patience.
    assert!(
        started.elapsed() <= Duration::from_millis(3 * 800 + 100),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn dead_glueless_servers_cost_one_short_timeout_each() {
    // Like uidai.gov.in: glueless nameservers, most of them dead. Each
    // address is the only one known when it's asked, but more NS names are
    // still to be looked up, so one short timeout is enough.
    let net = world();
    net.serve_zones(
        sa(COM),
        vec![Zone::new(
            "com",
            "example.com 172800 NS ns1.example.net
             example.com 172800 NS ns2.example.net
             example.com 172800 NS ns3.example.net",
        )],
    );
    net.serve_zones(
        sa(EXAMPLE_NET),
        vec![Zone::new(
            "example.net",
            "ns1.example.net 300 A 10.0.9.1
             ns2.example.net 300 A 10.0.9.2
             ns3.example.net 300 A 10.0.2.4",
        )],
    );
    for ip in ["10.0.9.1", "10.0.9.2"] {
        net.add_server(sa(ip), |_, _| Behavior::Silent);
    }
    net.serve_zones(sa(EXAMPLE_COM_2), vec![example_com_zone()]);
    let r = recursor(&net);
    let started = tokio::time::Instant::now();
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
    assert!(
        started.elapsed() <= Duration::from_millis(2 * 800 + 100),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn glueless_delegation_is_resolved_lazily() {
    let net = world();
    // example.com served by a nameserver in another TLD, without glue.
    net.serve_zones(
        sa(COM),
        vec![Zone::new("com", "example.com 172800 NS ns.example.net")],
    );
    net.serve_zones(
        sa(EXAMPLE_NET),
        vec![Zone::new(
            "example.net",
            "www.example.net 300 A 198.51.100.80
             ns.example.net 300 A 10.0.2.4",
        )],
    );
    net.serve_zones(sa(EXAMPLE_COM_2), vec![example_com_zone()]);
    let r = recursor(&net);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
}

#[tokio::test(start_paused = true)]
async fn concurrent_identical_queries_are_coalesced() {
    let net = world();
    let r = Arc::new(recursor(&net));
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let r = r.clone();
        tasks.push(tokio::spawn(async move {
            ask(&r, "www.example.com", RType::A).await
        }));
    }
    for t in tasks {
        assert_eq!(addrs(&t.await.unwrap()), [ip("192.0.2.80")]);
    }
    assert_eq!(net.log().len(), 3, "one resolution for all 20 clients");
}

#[tokio::test(start_paused = true)]
async fn priming_replaces_hints() {
    let net = world();
    let mut root = root_zone();
    root.records.extend(parse_records(
        ". 518400 NS b.root.info
         b.root.info 518400 A 10.0.0.2",
    ));
    net.serve_zones(sa(ROOT), vec![root.clone()]);
    net.serve_zones(sa("10.0.0.2"), vec![root]);
    let r = recursor(&net);
    assert!(r.prime().await);
    net.clear_log();
    ask(&r, "www.example.com", RType::A).await;
    assert_eq!(
        net.log()[0].server,
        sa("10.0.0.2"),
        "the primed root is used"
    );
}

#[tokio::test(start_paused = true)]
async fn dnssec_records_only_with_do() {
    let net = world();
    let mut z = example_com_zone();
    z.records.push(Record {
        name: n("www.example.com"),
        class: Class::IN,
        ttl: 300,
        rdata: RData::Rrsig(Box::new(crate::wire::rdata::Rrsig {
            type_covered: RType::A,
            algorithm: 13,
            labels: 3,
            original_ttl: 300,
            expiration: u32::MAX,
            inception: 0,
            key_tag: 1,
            signer: n("example.com"),
            signature: vec![0; 64].into(),
        })),
    });
    net.add_server(sa(EXAMPLE_COM), move |q, _| {
        let mut resp = z.answer(q);
        // Attach the signature like a signing server would.
        if q.questions[0].qtype == RType::A
            && let Some(sig) = z
                .records
                .iter()
                .find(|r| r.rtype() == RType::RRSIG && r.name == q.questions[0].name)
        {
            resp.answers.push(sig.clone());
        }
        Behavior::Reply(resp)
    });
    let r = recursor(&net);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_eq!(res.answers.len(), 1, "RRSIG stripped without DO");
    let q = Question {
        name: n("www.example.com"),
        qtype: RType::A,
        qclass: Class::IN,
    };
    let res = r
        .resolve(
            &q,
            ResolveOptions {
                dnssec_ok: true,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(res.answers.len(), 2, "kept with DO");
    // Upstream queries always ask for DNSSEC records.
    assert!(
        net.log()
            .iter()
            .all(|s| s.query.edns.as_ref().is_some_and(|e| e.dnssec_ok))
    );
}

// --- hostile servers -----------------------------------------------------

fn assert_within_budget(net: &SimNetwork, r: &Recursor<SimNetwork>) {
    let sent = net.log().len();
    assert!(
        sent <= r.cfg.limits.max_upstream_queries,
        "{sent} upstream queries"
    );
}

#[tokio::test(start_paused = true)]
async fn hostile_out_of_bailiwick_glue_is_not_followed() {
    let net = world();
    // The com server delegates example.com to a nameserver under org and
    // slips in "glue" for it pointing at the attacker.
    net.add_server(sa(COM), |q, _| {
        let z = Zone::new("com", "example.com 172800 NS ns.victim.org");
        let mut r = z.answer(q);
        r.additionals
            .extend(parse_records("ns.victim.org 172800 A 6.6.6.6"));
        Behavior::Reply(r)
    });
    net.serve_zones(
        sa(ORG),
        vec![Zone::new(
            "org",
            "victim.org 172800 NS ns.victim.org
             ns.victim.org 172800 A 10.0.2.4",
        )],
    );
    net.serve_zones(
        sa(EXAMPLE_COM_2),
        vec![
            example_com_zone(),
            Zone::new("victim.org", "ns.victim.org 300 A 10.0.2.4"),
        ],
    );
    net.add_server(sa("6.6.6.6"), |_, _| {
        panic!("the attacker's address must never be queried")
    });
    let r = recursor(&net);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
    assert_eq!(net.queries_to(sa("6.6.6.6")), 0);
    let glue = r
        .infra_cache()
        .lookup(&n("ns.victim.org"), RType::A, Class::IN, false);
    assert!(glue.is_none_or(|g| addrs_of(&g.answers) != [ip("6.6.6.6")]));
}

fn addrs_of(records: &[Record]) -> Vec<Ipv4Addr> {
    records
        .iter()
        .filter_map(|r| match r.rdata {
            RData::A(a) => Some(a),
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn hostile_poisoned_records_are_not_cached() {
    let net = world();
    net.add_server(sa(EXAMPLE_COM), |q, _| {
        let mut r = example_com_zone().answer(q);
        let poison = parse_records("www.bank.com 86400 A 6.6.6.6");
        r.answers.extend(poison.clone());
        r.authorities
            .extend(parse_records("bank.com 86400 NS ns.evil.example"));
        r.additionals.extend(poison);
        Behavior::Reply(r)
    });
    let r = recursor(&net);
    ask(&r, "www.example.com", RType::A).await;
    assert!(
        r.cache()
            .lookup(&n("www.bank.com"), RType::A, Class::IN, false)
            .is_none()
    );
    assert!(
        r.infra_cache()
            .lookup(&n("bank.com"), RType::NS, Class::IN, false)
            .is_none()
    );
    let res = ask(&r, "www.bank.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("203.0.113.10")]);
}

#[tokio::test(start_paused = true)]
async fn hostile_circular_glue() {
    let net = world();
    net.serve_zones(
        sa(INFO),
        vec![Zone::new(
            "info",
            "a.info 172800 NS ns.b.info
             b.info 172800 NS ns.a.info",
        )],
    );
    let r = recursor(&net);
    let res = ask(&r, "www.a.info", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    assert_within_budget(&net, &r);
    assert!(net.log().len() < 20, "{} queries", net.log().len());
}

#[tokio::test(start_paused = true)]
async fn hostile_in_zone_nameserver_without_glue() {
    let net = world();
    net.serve_zones(
        sa(INFO),
        vec![Zone::new("info", "c.info 172800 NS ns.c.info")],
    );
    let r = recursor(&net);
    let res = ask(&r, "www.c.info", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    // root + info; then nothing can be asked.
    assert!(net.log().len() <= 3, "{} queries", net.log().len());
}

#[tokio::test(start_paused = true)]
async fn hostile_nxns_fanout_is_capped() {
    let net = world();
    // The attacker's zone delegates to 50 glueless nameservers under the
    // victim's domain, hoping we look them all up.
    let mut text = String::new();
    for i in 0..50 {
        text.push_str(&format!("sub.attacker.info 300 NS ns{i}.victim.org\n"));
    }
    net.serve_zones(
        sa(INFO),
        vec![Zone::new(
            "info",
            "attacker.info 172800 NS ns.attacker.info
             ns.attacker.info 172800 A 10.0.3.1",
        )],
    );
    net.serve_zones(sa("10.0.3.1"), vec![Zone::new("attacker.info", &text)]);
    let victim = Arc::new(AtomicUsize::new(0));
    let v = victim.clone();
    net.serve_zones(
        sa(ORG),
        vec![Zone::new(
            "org",
            "victim.org 172800 NS ns.victim.org
             ns.victim.org 172800 A 10.0.4.1",
        )],
    );
    net.add_server(sa("10.0.4.1"), move |q, _| {
        v.fetch_add(1, Ordering::SeqCst);
        Behavior::Reply(Zone::new("victim.org", "").answer(q))
    });
    let r = recursor(&net);
    let res = ask(&r, "www.sub.attacker.info", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    let hits = victim.load(Ordering::SeqCst);
    assert!(
        hits <= r.cfg.limits.max_ns_lookups_per_delegation,
        "victim got {hits} queries"
    );
    assert_within_budget(&net, &r);
}

#[tokio::test(start_paused = true)]
async fn hostile_cname_chain_too_long() {
    let net = world();
    // c0.example.com -> c1.example.net -> c2.example.com -> ... alternating
    // zones so every hop is a separate resolution.
    let mut com_text = String::new();
    let mut net_text = String::new();
    for i in 0..30 {
        let (this, next) = if i % 2 == 0 {
            ("example.com", "example.net")
        } else {
            ("example.net", "example.com")
        };
        let line = format!("c{i}.{this} 300 CNAME c{}.{next}\n", i + 1);
        if i % 2 == 0 {
            com_text.push_str(&line);
        } else {
            net_text.push_str(&line);
        }
    }
    net.serve_zones(sa(EXAMPLE_COM), vec![Zone::new("example.com", &com_text)]);
    net.serve_zones(sa(EXAMPLE_NET), vec![Zone::new("example.net", &net_text)]);
    let r = recursor(&net);
    let res = ask(&r, "c0.example.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    assert_within_budget(&net, &r);
}

#[tokio::test(start_paused = true)]
async fn hostile_cname_loop() {
    let net = world();
    net.serve_zones(
        sa(EXAMPLE_COM),
        vec![Zone::new(
            "example.com",
            "loop.example.com 300 CNAME loop.example.net",
        )],
    );
    net.serve_zones(
        sa(EXAMPLE_NET),
        vec![Zone::new(
            "example.net",
            "loop.example.net 300 CNAME loop.example.com",
        )],
    );
    let r = recursor(&net);
    let res = ask(&r, "loop.example.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    assert!(net.log().len() < 10, "{} queries", net.log().len());
    // A loop inside one zone as well.
    net.serve_zones(
        sa(EXAMPLE_COM),
        vec![Zone::new(
            "example.com",
            "x.example.com 300 CNAME y.example.com
             y.example.com 300 CNAME x.example.com",
        )],
    );
    net.clear_log();
    assert_eq!(
        ask(&r, "x.example.com", RType::A).await.rcode,
        Rcode::SERVFAIL
    );
    assert!(net.log().len() < 10);
}

#[tokio::test(start_paused = true)]
async fn hostile_upward_referral() {
    let net = world();
    // example.com's only server refers everything back up to com.
    net.add_server(sa(EXAMPLE_COM), |q, _| {
        let mut r = reply_to(q);
        r.header.aa = false;
        r.authorities = parse_records("com 172800 NS a.nic.com");
        r.additionals = parse_records("a.nic.com 172800 A 10.0.1.1");
        Behavior::Reply(r)
    });
    let r = recursor(&net);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    assert!(net.log().len() <= 4);
}

#[tokio::test(start_paused = true)]
async fn hostile_endless_delegation_hits_the_limits() {
    let net = world();
    // Every server delegates one label deeper, forever, back to itself.
    net.serve_zones(
        sa(INFO),
        vec![Zone::new(
            "info",
            "deep.info 172800 NS ns.deep.info
             ns.deep.info 172800 A 10.0.5.1",
        )],
    );
    net.add_server(sa("10.0.5.1"), |q, _| {
        let qname = q.questions[0].name.clone();
        let mut r = reply_to(q);
        r.header.aa = false;
        let child = qname.to_string();
        r.authorities = parse_records(&format!("{child} 300 NS ns.deep.info"));
        r.additionals = parse_records("ns.deep.info 300 A 10.0.5.1");
        Behavior::Reply(r)
    });
    let labels = vec!["x"; 60].join(".");
    let r = recursor_with(
        &net,
        RecursorConfig {
            qname_minimisation: true,
            ..config()
        },
    );
    let res = ask(&r, &format!("{labels}.deep.info"), RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    assert_within_budget(&net, &r);
}

#[tokio::test(start_paused = true)]
async fn hostile_budget_caps_total_work() {
    let net = world();
    // A zone with many nameservers that all time out.
    let mut text = String::new();
    for i in 0..20 {
        text.push_str(&format!(
            "slow.info 172800 NS ns{i}.slow.info\nns{i}.slow.info 172800 A 10.0.6.{}\n",
            i + 1
        ));
        net.add_server(sa(&format!("10.0.6.{}", i + 1)), |_, _| Behavior::Silent);
    }
    net.serve_zones(sa(INFO), vec![Zone::new("info", &text)]);
    let r = recursor_with(
        &net,
        RecursorConfig {
            limits: Limits {
                max_upstream_queries: 8,
                ..Limits::default()
            },
            ..config()
        },
    );
    let res = ask(&r, "www.slow.info", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    // Each budgeted query may make several UDP attempts; count those.
    let attempts = r.cfg.upstream.udp_attempts.max(1);
    assert!(
        net.log().len() <= 8 * attempts,
        "{} packets",
        net.log().len()
    );
}

#[tokio::test(start_paused = true)]
async fn hostile_tcp_only_spoof_resistant_path_still_resolves() {
    // A server whose UDP answers are always truncated still works (TCP).
    let net = world();
    net.add_server(sa(EXAMPLE_COM), |q, proto| {
        let mut r = example_com_zone().answer(q);
        if proto == Proto::Udp {
            r.header.tc = true;
            r.answers.clear();
        }
        Behavior::Reply(r)
    });
    let r = recursor(&net);
    assert_eq!(
        addrs(&ask(&r, "www.example.com", RType::A).await),
        [ip("192.0.2.80")]
    );
    let _ = Message::default();
}

#[tokio::test(start_paused = true)]
async fn a_dead_address_family_is_avoided() {
    let net = world();
    // Every IPv6 address is a black hole (a broken IPv6 route).
    let mut com = String::new();
    for i in 0..6 {
        com.push_str(&format!("example.com 172800 NS ns{i}.example.com\nns{i}.example.com 172800 AAAA 2001:db8::{i:x}\n"));
        net.add_server(
            SocketAddr::new(format!("2001:db8::{i:x}").parse().unwrap(), 53),
            |_, _| Behavior::Silent,
        );
    }
    com.push_str("example.com 172800 NS ns.example.com\nns.example.com 172800 A 10.0.2.1\n");
    com.push_str("other.com 172800 NS ns.other.com\nns.other.com 172800 A 10.0.2.1\n");
    for i in 0..6 {
        com.push_str(&format!(
            "other.com 172800 NS ns{i}.other.com\nns{i}.other.com 172800 AAAA 2001:db8::1:{i:x}\n"
        ));
        net.add_server(
            SocketAddr::new(format!("2001:db8::1:{i:x}").parse().unwrap(), 53),
            |_, _| Behavior::Silent,
        );
    }
    net.serve_zones(sa(COM), vec![Zone::new("com", &com)]);
    net.serve_zones(
        sa(EXAMPLE_COM),
        vec![
            example_com_zone(),
            Zone::new("other.com", "www.other.com 300 A 192.0.2.99"),
        ],
    );
    let r = recursor_with(
        &net,
        RecursorConfig {
            ipv6: true,
            ..config()
        },
    );
    let start = tokio::time::Instant::now();
    assert_eq!(
        addrs(&ask(&r, "www.example.com", RType::A).await),
        [ip("192.0.2.80")]
    );
    // A different zone: IPv6 has failed repeatedly, so IPv4 goes first.
    let before = tokio::time::Instant::now();
    assert_eq!(
        addrs(&ask(&r, "www.other.com", RType::A).await),
        [ip("192.0.2.99")]
    );
    assert!(
        before.elapsed() < std::time::Duration::from_millis(100),
        "{:?}",
        before.elapsed()
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}

// --- disk store ------------------------------------------------------------

mod disk {
    use super::*;
    use crate::store::{Store, StoreConfig};
    use std::path::Path;

    const T0: u64 = 1_700_000_000;

    fn stores(dir: &Path, clock: SharedClock) -> (Arc<Store>, Arc<Store>) {
        let open = |sub: &str| Store::open(StoreConfig::new(dir.join(sub)), clock.clone()).unwrap();
        (open("answers"), open("infra"))
    }

    fn with_stores(
        net: &SimNetwork,
        cfg: RecursorConfig,
        dir: &Path,
        t: u64,
    ) -> Recursor<SimNetwork> {
        let clock: SharedClock = MockClock::new(t);
        let (answers, infra) = stores(dir, clock.clone());
        Recursor::with_stores(cfg, net.clone(), clock, answers, infra)
    }

    fn flush(r: &Recursor<SimNetwork>) {
        r.cache().store().unwrap().flush();
        r.infra_cache().store().unwrap().flush();
    }

    #[tokio::test(start_paused = true)]
    async fn answers_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let net = world();
        {
            let r = with_stores(&net, config(), dir.path(), T0);
            assert_eq!(
                addrs(&ask(&r, "www.example.com", RType::A).await),
                [ip("192.0.2.80")]
            );
            ask(&r, "nonexistent.example.com", RType::A).await;
            flush(&r);
        }
        net.clear_log();
        // A minute later, without warming: misses fall back to disk.
        let r = with_stores(&net, config(), dir.path(), T0 + 60);
        let res = ask(&r, "WWW.example.com", RType::A).await;
        assert_eq!(addrs(&res), [ip("192.0.2.80")]);
        assert_eq!(
            res.answers[0].ttl, 240,
            "TTL counted down across the restart"
        );
        assert!(res.answers[0].name.eq_exact(&n("WWW.example.com")));
        assert_eq!(
            ask(&r, "nonexistent.example.com", RType::A).await.rcode,
            Rcode::NXDOMAIN
        );
        assert!(net.log().is_empty(), "no upstream queries: {:?}", net.log());
    }

    #[tokio::test(start_paused = true)]
    async fn warming_restores_delegations() {
        let dir = tempfile::tempdir().unwrap();
        let net = world();
        {
            let r = with_stores(&net, config(), dir.path(), T0);
            ask(&r, "www.example.com", RType::A).await;
            flush(&r);
        }
        net.clear_log();
        let r = with_stores(&net, config(), dir.path(), T0 + 60);
        let (answers, infra) = r.warm_caches();
        assert!(answers > 0 && infra > 0, "{answers} {infra}");
        // A new name in a known zone goes straight to its server.
        ask(&r, "ns1.example.com", RType::A).await;
        assert_eq!(net.log().len(), 1);
        assert_eq!(net.log()[0].server, sa(EXAMPLE_COM));
    }

    #[tokio::test(start_paused = true)]
    async fn expired_answers_are_not_served_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let net = world();
        {
            let r = with_stores(&net, config(), dir.path(), T0);
            ask(&r, "www.example.com", RType::A).await;
            flush(&r);
        }
        net.clear_log();
        let r = with_stores(&net, config(), dir.path(), T0 + 301);
        r.warm_caches();
        assert_eq!(
            addrs(&ask(&r, "www.example.com", RType::A).await),
            [ip("192.0.2.80")]
        );
        assert_eq!(
            net.queries_to(sa(EXAMPLE_COM)),
            1,
            "re-resolved; delegation still known"
        );
        assert_eq!(net.queries_to(sa(ROOT)), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn unvalidated_answers_are_not_loaded_by_a_validating_recursor() {
        let dir = tempfile::tempdir().unwrap();
        let net = world();
        {
            let r = with_stores(&net, config(), dir.path(), T0);
            ask(&r, "www.example.com", RType::A).await;
            flush(&r);
        }
        let validating = RecursorConfig {
            trust_anchors: crate::dnssec::root_trust_anchors(),
            ..config()
        };
        let r = with_stores(&net, validating, dir.path(), T0 + 60);
        let (answers, infra) = r.warm_caches();
        assert_eq!(answers, 0);
        assert!(infra > 0, "delegations are never validated and still load");
        assert!(
            r.cache()
                .lookup_or_load(&n("www.example.com"), RType::A, Class::IN, false)
                .await
                .is_none()
        );
    }
}
