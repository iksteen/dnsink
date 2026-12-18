//! DNSSEC validation end to end, over a signed simulated hierarchy:
//!
//! - `.` (KSK + ZSK, NSEC) delegates `com` and `net` with DS, `test`
//!   without (an unsigned TLD).
//! - `com` (CSK, NSEC3 opt-out) delegates `example.com` with DS and
//!   `insecure.com` without (opt-out: no NSEC3 for it).
//! - `net` (KSK + ZSK, NSEC) delegates `example.net` with DS.
//! - `example.com` (KSK + ZSK, NSEC) and `example.net` (CSK, NSEC3 with a
//!   salt) hold the data, including wildcards and an empty non-terminal.

use std::net::{Ipv4Addr, SocketAddr};

use super::*;
use crate::clock::MockClock;
use crate::server::{ResolveOptions, Resolver};
use crate::sim::{Behavior, DenialKind, SignOptions, SigningKey, SimNetwork, Zone, make_rrsig};
use crate::wire::Message;
use crate::wire::rdata::Dnskey;

const ROOT: &str = "10.0.0.1";
const COM: &str = "10.0.1.1";
const NET: &str = "10.0.1.2";
const TEST: &str = "10.0.1.3";
const EXAMPLE_COM: &str = "10.0.2.1";
const EXAMPLE_NET: &str = "10.0.2.2";
const INSECURE_COM: &str = "10.0.2.3";
const UNSIGNED_TEST: &str = "10.0.2.4";

fn sa(ip: &str) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), 53)
}

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn nsec3(iterations: u16, salt: &[u8], opt_out: bool) -> SignOptions {
    SignOptions {
        denial: DenialKind::Nsec3 {
            iterations,
            salt: salt.to_vec(),
            opt_out,
        },
        ..SignOptions::default()
    }
}

/// Add DS records for the KSKs (or CSKs) of `child` to `parent`.
fn delegate_ds(parent: &mut Zone, child: &str, keys: &[SigningKey]) {
    let owner = n(child);
    for k in keys.iter().filter(|k| k.dnskey.flags & 1 != 0) {
        parent.records.push(Record {
            name: owner.clone(),
            class: Class::IN,
            ttl: 86400,
            rdata: RData::Ds(Box::new(k.ds(&owner))),
        });
    }
}

fn example_com_text() -> &'static str {
    "example.com 3600 NS ns1.example.com
     ns1.example.com 3600 A 10.0.2.1
     www.example.com 300 A 192.0.2.80
     alias.example.com 300 CNAME www.example.com
     out.example.com 300 CNAME www.example.net
     *.wild.example.com 300 A 192.0.2.42
     a.sub.example.com 300 A 192.0.2.5"
}

struct World {
    net: SimNetwork,
    anchors: Vec<crate::wire::rdata::Ds>,
    example_com_keys: Vec<SigningKey>,
    /// Signed zones as served, for tests that tamper with them.
    com: Zone,
}

fn example_com(keys: &[SigningKey], opts: &SignOptions) -> Zone {
    let mut z = Zone::new("example.com", example_com_text());
    z.sign(keys, opts);
    z
}

fn example_net(opts: &SignOptions) -> (Zone, Vec<SigningKey>) {
    let keys = vec![SigningKey::ecdsa_p256(257)];
    let mut z = Zone::new(
        "example.net",
        "example.net 3600 NS ns1.example.net
         ns1.example.net 3600 A 10.0.2.2
         www.example.net 300 A 198.51.100.80
         *.wild.example.net 300 A 198.51.100.42",
    );
    z.sign(&keys, opts);
    (z, keys)
}

fn build_world(example_net_opts: SignOptions) -> World {
    build_world_with(example_net_opts, |_| {})
}

/// `ds_tweak` changes the DS records com holds for example.com.
fn build_world_with(
    example_net_opts: SignOptions,
    ds_tweak: fn(&mut crate::wire::rdata::Ds),
) -> World {
    let net = SimNetwork::new();

    let example_com_keys = vec![SigningKey::ed25519(257), SigningKey::ed25519(256)];
    let ex_com = example_com(&example_com_keys, &SignOptions::default());
    let (ex_net, ex_net_keys) = example_net(&example_net_opts);
    let insecure = Zone::new("insecure.com", "www.insecure.com 300 A 203.0.113.5");
    let unsigned_test = Zone::new("unsigned.test", "www.unsigned.test 300 A 203.0.113.9");

    let com_keys = vec![SigningKey::ecdsa_p256(257)];
    let mut com = Zone::new(
        "com",
        "example.com 172800 NS ns1.example.com
         ns1.example.com 172800 A 10.0.2.1
         insecure.com 172800 NS ns1.insecure.com
         ns1.insecure.com 172800 A 10.0.2.3",
    );
    delegate_ds(&mut com, "example.com", &example_com_keys);
    for rec in &mut com.records {
        if let RData::Ds(ds) = &mut rec.rdata {
            ds_tweak(ds);
        }
    }
    com.sign(&com_keys, &nsec3(0, &[], true));

    let net_keys = vec![SigningKey::ed25519(257), SigningKey::ed25519(256)];
    let mut net_zone = Zone::new(
        "net",
        "example.net 172800 NS ns1.example.net
         ns1.example.net 172800 A 10.0.2.2",
    );
    delegate_ds(&mut net_zone, "example.net", &ex_net_keys);
    net_zone.sign(&net_keys, &SignOptions::default());

    let test = Zone::new(
        "test",
        "unsigned.test 172800 NS ns1.unsigned.test
         ns1.unsigned.test 172800 A 10.0.2.4",
    );

    let root_keys = vec![SigningKey::ed25519(257), SigningKey::ed25519(256)];
    let mut root = Zone::new(
        ".",
        "com 172800 NS a.nic.com
         a.nic.com 172800 A 10.0.1.1
         net 172800 NS a.nic.net
         a.nic.net 172800 A 10.0.1.2
         test 172800 NS a.nic.test
         a.nic.test 172800 A 10.0.1.3",
    );
    delegate_ds(&mut root, "com", &com_keys);
    delegate_ds(&mut root, "net", &net_keys);
    root.sign(&root_keys, &SignOptions::default());

    net.serve_zones(sa(ROOT), vec![root]);
    net.serve_zones(sa(COM), vec![com.clone()]);
    net.serve_zones(sa(NET), vec![net_zone]);
    net.serve_zones(sa(TEST), vec![test]);
    net.serve_zones(sa(EXAMPLE_COM), vec![ex_com]);
    net.serve_zones(sa(EXAMPLE_NET), vec![ex_net]);
    net.serve_zones(sa(INSECURE_COM), vec![insecure]);
    net.serve_zones(sa(UNSIGNED_TEST), vec![unsigned_test]);
    World {
        net,
        anchors: vec![root_keys[0].ds(&Name::root())],
        example_com_keys,
        com,
    }
}

fn world() -> World {
    build_world(nsec3(3, &[0xab, 0xcd], false))
}

fn recursor(w: &World) -> Recursor<SimNetwork> {
    let cfg = RecursorConfig {
        root_hints: vec![(n("a.root.test"), ROOT.parse().unwrap())],
        ipv6: false,
        trust_anchors: w.anchors.clone(),
        ..RecursorConfig::default()
    };
    // Inside every signature's validity window (1.6e9 ..= 1.8e9).
    Recursor::new(cfg, w.net.clone(), MockClock::new(1_700_000_000))
}

async fn ask_with(
    r: &Recursor<SimNetwork>,
    name: &str,
    qtype: RType,
    opts: ResolveOptions,
) -> Resolution {
    let q = Question {
        name: n(name),
        qtype,
        qclass: Class::IN,
    };
    r.resolve(&q, opts).await
}

async fn ask(r: &Recursor<SimNetwork>, name: &str, qtype: RType) -> Resolution {
    ask_with(r, name, qtype, ResolveOptions::default()).await
}

async fn ask_do(r: &Recursor<SimNetwork>, name: &str, qtype: RType) -> Resolution {
    let opts = ResolveOptions {
        dnssec_ok: true,
        ..ResolveOptions::default()
    };
    ask_with(r, name, qtype, opts).await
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

fn assert_secure(res: &Resolution, what: &str) {
    assert_ne!(
        res.rcode,
        Rcode::SERVFAIL,
        "{what}: {:?}",
        res.extended_error
    );
    assert!(res.authenticated, "{what} should be secure");
}

fn assert_bogus(res: &Resolution, code: u16, what: &str) {
    assert_eq!(res.rcode, Rcode::SERVFAIL, "{what} should be bogus");
    assert_eq!(
        res.extended_error.as_ref().map(|e| e.code),
        Some(code),
        "{what}: {:?}",
        res.extended_error
    );
}

// --- secure, insecure ----------------------------------------------------

#[tokio::test(start_paused = true)]
async fn secure_answer_from_the_root_anchor() {
    let w = world();
    let r = recursor(&w);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_secure(&res, "www.example.com");
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
    assert_eq!(res.answers.len(), 1, "no RRSIG without DO");
    let res = ask_do(&r, "www.example.com", RType::A).await;
    assert_secure(&res, "with DO");
    assert!(
        res.answers.iter().any(|a| a.rtype() == RType::RRSIG),
        "RRSIGs for DO clients"
    );
    assert!(r.signature_checks() > 0);
}

#[tokio::test(start_paused = true)]
async fn secure_results_are_cached_with_their_state() {
    let w = world();
    let r = recursor(&w);
    ask(&r, "www.example.com", RType::A).await;
    w.net.clear_log();
    let checks = r.signature_checks();
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_secure(&res, "cached");
    assert!(w.net.log().is_empty());
    assert_eq!(r.signature_checks(), checks, "no crypto for cache hits");
    // Another name in the zone reuses the cached keys.
    ask(&r, "alias.example.com", RType::A).await;
    assert_eq!(w.net.log().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn secure_cnames_within_and_across_zones() {
    let w = world();
    let r = recursor(&w);
    let res = ask(&r, "alias.example.com", RType::A).await;
    assert_secure(&res, "alias");
    assert_eq!(addrs(&res), [ip("192.0.2.80")]);
    let res = ask(&r, "out.example.com", RType::A).await;
    assert_secure(&res, "out -> example.net");
    assert_eq!(addrs(&res), [ip("198.51.100.80")]);
}

#[tokio::test(start_paused = true)]
async fn secure_denial_nsec() {
    let w = world();
    let r = recursor(&w);
    let res = ask(&r, "nope.example.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::NXDOMAIN);
    assert_secure(&res, "NXDOMAIN");
    let res = ask(&r, "www.example.com", RType::AAAA).await;
    assert_eq!(res.rcode, Rcode::NOERROR);
    assert!(res.answers.is_empty());
    assert_secure(&res, "NODATA");
    let res = ask(&r, "sub.example.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::NOERROR);
    assert_secure(&res, "empty non-terminal");
}

#[tokio::test(start_paused = true)]
async fn secure_denial_nsec3() {
    let w = world();
    let r = recursor(&w);
    let res = ask(&r, "nope.example.net", RType::A).await;
    assert_eq!(res.rcode, Rcode::NXDOMAIN);
    assert_secure(&res, "NXDOMAIN");
    let res = ask(&r, "www.example.net", RType::AAAA).await;
    assert!(res.answers.is_empty());
    assert_secure(&res, "NODATA");
    let res = ask(&r, "deep.nope.example.net", RType::A).await;
    assert_eq!(res.rcode, Rcode::NXDOMAIN);
    assert_secure(&res, "NXDOMAIN below a non-existent name");
}

#[tokio::test(start_paused = true)]
async fn secure_wildcards() {
    let w = world();
    let r = recursor(&w);
    let res = ask(&r, "foo.wild.example.com", RType::A).await;
    assert_secure(&res, "NSEC wildcard");
    assert_eq!(addrs(&res), [ip("192.0.2.42")]);
    let res = ask(&r, "x.y.wild.example.net", RType::A).await;
    assert_secure(&res, "NSEC3 wildcard");
    assert_eq!(addrs(&res), [ip("198.51.100.42")]);
    let res = ask_do(&r, "bar.wild.example.com", RType::A).await;
    assert!(
        res.authorities.iter().any(|a| a.rtype() == RType::NSEC),
        "proof for DO clients"
    );
}

#[tokio::test(start_paused = true)]
async fn secure_dnskey_and_ds_queries() {
    let w = world();
    let r = recursor(&w);
    let res = ask(&r, "example.com", RType::DNSKEY).await;
    assert_secure(&res, "DNSKEY");
    assert_eq!(res.answers.len(), 2);
    let res = ask(&r, "example.com", RType::DS).await;
    assert_secure(&res, "DS");
    let res = ask(&r, ".", RType::DNSKEY).await;
    assert_secure(&res, "root DNSKEY");
}

#[tokio::test(start_paused = true)]
async fn insecure_delegations_are_insecure_not_bogus() {
    let w = world();
    let r = recursor(&w);
    // com proves no DS for insecure.com with NSEC3 opt-out.
    let res = ask(&r, "www.insecure.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("203.0.113.5")]);
    assert!(!res.authenticated);
    // The root proves no DS for test with NSEC.
    let res = ask(&r, "www.unsigned.test", RType::A).await;
    assert_eq!(addrs(&res), [ip("203.0.113.9")]);
    assert!(!res.authenticated);
    let res = ask(&r, "nope.unsigned.test", RType::A).await;
    assert_eq!(res.rcode, Rcode::NXDOMAIN);
}

#[tokio::test(start_paused = true)]
async fn cold_validation_fits_the_budget() {
    let w = world();
    let r = recursor(&w);
    ask(&r, "out.example.com", RType::A).await;
    let sent = w.net.log().len();
    assert!(sent <= 20, "{sent} upstream queries");
}

// --- bogus ---------------------------------------------------------------

/// Serve example.com with `tamper` applied to every response.
fn tamper_example_com(w: &World, tamper: impl Fn(&mut Message) + Send + Sync + 'static) {
    let z = example_com(&w.example_com_keys, &SignOptions::default());
    w.net.add_server(sa(EXAMPLE_COM), move |q, _| {
        let mut r = z.answer(q);
        tamper(&mut r);
        Behavior::Reply(r)
    });
}

fn strip_rrsigs(r: &mut Message) {
    r.answers.retain(|a| a.rtype() != RType::RRSIG);
    r.authorities.retain(|a| a.rtype() != RType::RRSIG);
}

#[tokio::test(start_paused = true)]
async fn hostile_stripped_signatures_are_bogus_not_insecure() {
    let w = world();
    tamper_example_com(&w, strip_rrsigs);
    let r = recursor(&w);
    assert_bogus(
        &ask(&r, "www.example.com", RType::A).await,
        10,
        "stripped RRSIGs",
    );
}

#[tokio::test(start_paused = true)]
async fn hostile_forged_data_fails_the_signature() {
    let w = world();
    tamper_example_com(&w, |r| {
        for a in &mut r.answers {
            if let RData::A(_) = a.rdata {
                a.rdata = RData::A("6.6.6.6".parse().unwrap());
            }
        }
    });
    let r = recursor(&w);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_bogus(&res, 6, "forged A");
    // Bogus data is never served, and is cached only briefly.
    let entry = r.cache().get(&n("www.example.com"), RType::A, Class::IN);
    assert!(entry.is_none_or(|e| e.ttl() <= 60));
}

#[tokio::test(start_paused = true)]
async fn hostile_checking_disabled_returns_bogus_data() {
    let w = world();
    tamper_example_com(&w, |r| {
        for a in &mut r.answers {
            if let RData::A(_) = a.rdata {
                a.rdata = RData::A("6.6.6.6".parse().unwrap());
            }
        }
    });
    let r = recursor(&w);
    let opts = ResolveOptions {
        checking_disabled: true,
        ..ResolveOptions::default()
    };
    let res = ask_with(&r, "www.example.com", RType::A, opts).await;
    assert_eq!(
        addrs(&res),
        [ip("6.6.6.6")],
        "CD: the client validates itself"
    );
    assert!(!res.authenticated);
}

#[tokio::test(start_paused = true)]
async fn hostile_expired_signatures() {
    let w = world();
    let opts = SignOptions {
        inception: 1_500_000_000,
        expiration: 1_600_000_000,
        ..SignOptions::default()
    };
    let z = example_com(&w.example_com_keys, &opts);
    w.net.serve_zones(sa(EXAMPLE_COM), vec![z]);
    let r = recursor(&w);
    assert_bogus(&ask(&r, "www.example.com", RType::A).await, 7, "expired");
}

/// Give example.com more nameservers, each serving a copy whose signatures
/// expired (a server the zone's operator forgot to update).
fn add_stale_example_com_servers(w: &World, ips: &[&str]) {
    let mut com = w.com.clone();
    for (i, addr) in ips.iter().enumerate() {
        com.records.extend(crate::sim::parse_records(&format!(
            "example.com 172800 NS stale{i}.example.com
             stale{i}.example.com 172800 A {addr}"
        )));
        let stale = SignOptions {
            inception: 1_500_000_000,
            expiration: 1_600_000_000,
            ..SignOptions::default()
        };
        w.net
            .serve_zones(sa(addr), vec![example_com(&w.example_com_keys, &stale)]);
    }
    w.net.serve_zones(sa(COM), vec![com]);
}

#[tokio::test(start_paused = true)]
async fn bogus_answer_from_one_server_is_retried_at_another() {
    // Like sba.gov: one of its servers serves expired signatures. The
    // server asked first is random; validation failures must move on.
    let w = world();
    add_stale_example_com_servers(&w, &["10.0.2.9"]);
    let r = recursor(&w);
    for (name, qtype) in [
        ("www.example.com", RType::A),
        ("alias.example.com", RType::A),
        ("a.sub.example.com", RType::A),
        ("x.wild.example.com", RType::A),
        ("y.wild.example.com", RType::A),
        ("www.example.com", RType::AAAA),
        ("nothing.example.com", RType::A),
        ("example.com", RType::MX),
    ] {
        let res = ask(&r, name, qtype).await;
        assert!(
            res.rcode != Rcode::SERVFAIL && res.authenticated,
            "{name} {qtype:?}: {:?} {:?}",
            res.rcode,
            res.extended_error
        );
    }
}

#[tokio::test(start_paused = true)]
async fn hostile_bogus_retries_are_bounded() {
    let w = world();
    let stale = [
        "10.0.2.9",
        "10.0.2.10",
        "10.0.2.11",
        "10.0.2.12",
        "10.0.2.13",
    ];
    add_stale_example_com_servers(&w, &stale);
    // The good server goes silent: every answer left is bogus.
    w.net.add_server(sa(EXAMPLE_COM), |_, _| Behavior::Silent);
    let r = recursor(&w);
    assert_bogus(&ask(&r, "www.example.com", RType::A).await, 7, "all stale");
    let asked = w
        .net
        .log()
        .iter()
        .filter(|s| stale.contains(&s.server.ip().to_string().as_str()))
        .filter(|s| s.query.questions[0].name == n("www.example.com"))
        .count();
    assert!(asked <= 3, "{asked} servers asked for the bogus answer");
}

#[tokio::test(start_paused = true)]
async fn bogus_answer_stands_when_the_other_servers_fail() {
    // The retry elsewhere times out: the client still learns why.
    let w = world();
    let mut com = w.com.clone();
    com.records.extend(crate::sim::parse_records(
        "example.com 172800 NS ns2.example.com
         ns2.example.com 172800 A 10.0.2.9",
    ));
    w.net.serve_zones(sa(COM), vec![com]);
    w.net.add_server(sa("10.0.2.9"), |_, _| Behavior::Silent);
    let stale = SignOptions {
        inception: 1_500_000_000,
        expiration: 1_600_000_000,
        ..SignOptions::default()
    };
    let z = example_com(&w.example_com_keys, &stale);
    w.net.serve_zones(sa(EXAMPLE_COM), vec![z]);
    let r = recursor(&w);
    assert_bogus(&ask(&r, "www.example.com", RType::A).await, 7, "expired");
}

/// Like fitgirl-repacks.site: insecure.com's only nameserver is
/// ns.example.com, glueless, and example.com's signatures have expired.
/// example.com also has a second server, which is silent.
fn bogus_nameserver_world() -> World {
    let w = world();
    let mut com = w.com.clone();
    com.records.retain(|r| {
        !(r.name == n("insecure.com") || r.name == n("ns1.insecure.com"))
            || r.rtype() == RType::NSEC3
    });
    com.records.extend(crate::sim::parse_records(
        "insecure.com 172800 NS ns.example.com
         example.com 172800 NS ns2.example.com
         ns2.example.com 172800 A 10.0.2.9",
    ));
    w.net.serve_zones(sa(COM), vec![com]);
    w.net.add_server(sa("10.0.2.9"), |_, _| Behavior::Silent);
    let stale = SignOptions {
        inception: 1_500_000_000,
        expiration: 1_600_000_000,
        ..SignOptions::default()
    };
    let mut z = Zone::new(
        "example.com",
        &format!(
            "{}\n ns.example.com 300 A {INSECURE_COM}",
            example_com_text()
        ),
    );
    z.sign(&w.example_com_keys, &stale);
    w.net.serve_zones(sa(EXAMPLE_COM), vec![z]);
    w
}

#[tokio::test(start_paused = true)]
async fn bogus_nameserver_addresses_are_refused_by_default() {
    let w = bogus_nameserver_world();
    let r = recursor(&w);
    let res = ask(&r, "www.insecure.com", RType::A).await;
    assert_eq!(res.rcode, Rcode::SERVFAIL);
    assert_eq!(w.net.queries_to(sa(INSECURE_COM)), 0, "never asked");
}

#[tokio::test(start_paused = true)]
async fn bogus_nameserver_addresses_are_a_last_resort_when_allowed() {
    let w = bogus_nameserver_world();
    let mut cfg = recursor(&w).cfg.clone();
    cfg.bogus_nameserver_fallback = true;
    let r = Recursor::new(cfg, w.net.clone(), MockClock::new(1_700_000_000));
    let started = tokio::time::Instant::now();
    let res = ask(&r, "www.insecure.com", RType::A).await;
    assert_eq!(addrs(&res), [ip("203.0.113.5")]);
    // The silent server costs one short timeout, the first time: retries
    // made with a bogus answer in hand skip servers that look dead.
    assert!(
        started.elapsed() <= Duration::from_millis(900),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(w.net.queries_to(sa("10.0.2.9")), 1);
    assert!(!res.authenticated, "insecure.com is unsigned");
    // The address itself is still bogus, and served as such (from the
    // cache, which keeps the state but not the reason).
    assert_bogus(&ask(&r, "ns.example.com", RType::A).await, 6, "bogus");
}

#[tokio::test(start_paused = true)]
async fn hostile_forged_nxdomain_without_proof() {
    let w = world();
    tamper_example_com(&w, |r| {
        if r.questions[0].name == n("www.example.com")
            && r.header.rcode == 0
            && !r.answers.is_empty()
        {
            r.answers.clear();
            r.header.rcode = Rcode::NXDOMAIN.0 as u8;
        }
        r.authorities.retain(|a| {
            a.rtype() != RType::NSEC
                && !matches!(&a.rdata, RData::Rrsig(s) if s.type_covered == RType::NSEC)
        });
    });
    let r = recursor(&w);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_bogus(&res, 12, "NXDOMAIN without NSEC");
}

#[tokio::test(start_paused = true)]
async fn hostile_proof_from_wrong_place_is_rejected() {
    // An NXDOMAIN proved with the NSEC of a different (existing) name.
    let w = world();
    let z = example_com(&w.example_com_keys, &SignOptions::default());
    let www_nsec: Vec<Record> = z
        .records
        .iter()
        .filter(|rec| {
            rec.name == n("www.example.com")
                && (rec.rtype() == RType::NSEC
                    || matches!(&rec.rdata, RData::Rrsig(s) if s.type_covered == RType::NSEC))
        })
        .cloned()
        .collect();
    w.net.add_server(sa(EXAMPLE_COM), move |q, _| {
        let mut r = z.answer(q);
        if r.questions[0].name == n("nope.example.com") {
            r.authorities.retain(|a| {
                a.rtype() == RType::SOA
                    || matches!(&a.rdata, RData::Rrsig(s) if s.type_covered == RType::SOA)
            });
            r.authorities.extend(www_nsec.clone());
        }
        Behavior::Reply(r)
    });
    let r = recursor(&w);
    assert_bogus(
        &ask(&r, "nope.example.com", RType::A).await,
        12,
        "wrong NSEC",
    );
}

#[tokio::test(start_paused = true)]
async fn hostile_wildcard_answer_without_proof() {
    let w = world();
    tamper_example_com(&w, |r| {
        if !r.answers.is_empty() {
            r.authorities.clear();
        }
    });
    let r = recursor(&w);
    assert_bogus(
        &ask(&r, "foo.wild.example.com", RType::A).await,
        12,
        "wildcard without NSEC",
    );
}

#[tokio::test(start_paused = true)]
async fn hostile_fake_insecure_delegation() {
    // The com server hides example.com's DS: in referrals and when asked.
    let w = world();
    let com = w.com.clone();
    w.net.add_server(sa(COM), move |q, _| {
        let mut r = com.answer(q);
        let is_ds = |a: &Record| {
            a.rtype() == RType::DS
                || matches!(&a.rdata, RData::Rrsig(s) if s.type_covered == RType::DS)
        };
        r.authorities.retain(|a| !is_ds(a));
        if r.answers.iter().any(is_ds) {
            r.answers.clear();
            r.authorities = com
                .records
                .iter()
                .filter(|a| a.rtype() == RType::SOA)
                .cloned()
                .collect();
            r.authorities.extend(com.sigs(&n("com"), RType::SOA));
        }
        Behavior::Reply(r)
    });
    let r = recursor(&w);
    let res = ask(&r, "www.example.com", RType::A).await;
    assert_bogus(&res, 12, "a missing DS needs proof: bogus, not insecure");
}

#[tokio::test(start_paused = true)]
async fn hostile_ds_does_not_match_any_key() {
    let mut w = world();
    // example.com re-keyed without updating the DS in com.
    w.example_com_keys = vec![SigningKey::ed25519(257), SigningKey::ed25519(256)];
    w.net.serve_zones(
        sa(EXAMPLE_COM),
        vec![example_com(&w.example_com_keys, &SignOptions::default())],
    );
    let r = recursor(&w);
    assert_bogus(
        &ask(&r, "www.example.com", RType::A).await,
        9,
        "DS mismatch",
    );
}

#[tokio::test(start_paused = true)]
async fn hostile_nsec3_iterations_above_limit_are_insecure() {
    let w = build_world(nsec3(500, &[1, 2, 3, 4], false));
    let r = recursor(&w);
    let res = ask(&r, "nope.example.net", RType::A).await;
    assert_eq!(res.rcode, Rcode::NXDOMAIN, "answered, not SERVFAIL");
    assert!(!res.authenticated, "too many iterations: insecure");
    // Positive answers in the zone are still secure.
    assert_secure(
        &ask(&r, "www.example.net", RType::A).await,
        "positive answer",
    );
}

#[tokio::test(start_paused = true)]
async fn hostile_keytrap_end_to_end() {
    // example.com publishes many keys sharing the ZSK's tag and the www
    // RRset carries many bogus signatures that all name that tag.
    let w = world();
    let keys = &w.example_com_keys;
    let zsk = &keys[1];
    let mut z = Zone::new("example.com", example_com_text());
    let tag = zsk.tag();
    let mut colliding: Vec<Dnskey> = Vec::new();
    let pk = zsk.dnskey.public_key.to_vec();
    // Bytes at odd RDATA offsets (odd key indices) add to the tag: move
    // value between two of them, in whichever direction has room.
    'outer: for (a, b) in [(1, 3), (5, 7), (9, 11), (13, 15), (17, 19)] {
        for d in (-40i16..=40).filter(|d| *d != 0) {
            let (Ok(y), Ok(x)) = (
                u8::try_from(i16::from(pk[a]) + d),
                u8::try_from(i16::from(pk[b]) - d),
            ) else {
                continue;
            };
            let mut k = zsk.dnskey.clone();
            let mut bytes = pk.clone();
            bytes[a] = y;
            bytes[b] = x;
            k.public_key = bytes.into();
            if crate::dnssec::crypto::key_tag(&k) == tag && !colliding.contains(&k) {
                colliding.push(k);
                if colliding.len() == 30 {
                    break 'outer;
                }
            }
        }
    }
    assert!(colliding.len() >= 20, "{}", colliding.len());
    for k in &colliding {
        z.records.push(Record {
            name: n("example.com"),
            class: Class::IN,
            ttl: 3600,
            rdata: RData::Dnskey(Box::new(k.clone())),
        });
    }
    z.sign(keys, &SignOptions::default());
    let www: Vec<Record> = z
        .records
        .iter()
        .filter(|r| r.name == n("www.example.com") && r.rtype() == RType::A)
        .cloned()
        .collect();
    let mut bad = make_rrsig(&www, &n("example.com"), zsk, &SignOptions::default());
    if let RData::Rrsig(s) = &mut bad.rdata {
        let mut sig = s.signature.to_vec();
        sig[0] ^= 0xff;
        s.signature = sig.into();
    }
    let real: Vec<Record> = z.sigs(&n("www.example.com"), RType::A);
    z.records
        .retain(|r| !(r.name == n("www.example.com") && r.rtype() == RType::RRSIG));
    for _ in 0..40 {
        z.records.push(bad.clone());
    }
    z.records.extend(real);
    w.net.serve_zones(sa(EXAMPLE_COM), vec![z]);

    let r = recursor(&w);
    let res = ask(&r, "www.example.com", RType::A).await;
    let checks = r.signature_checks() as usize;
    let limits = DnssecLimits::default();
    assert!(
        checks <= limits.max_validations,
        "{checks} signature checks"
    );
    assert_bogus(&res, 6, "the real signature is beyond the caps");
}

#[tokio::test(start_paused = true)]
async fn unsupported_ds_algorithm_or_digest_makes_the_zone_insecure() {
    for tweak in [
        (|ds: &mut crate::wire::rdata::Ds| ds.algorithm = 253) as fn(&mut crate::wire::rdata::Ds),
        |ds| ds.digest_type = 3,
    ] {
        let w = build_world_with(nsec3(3, &[0xab, 0xcd], false), tweak);
        let r = recursor(&w);
        let res = ask(&r, "www.example.com", RType::A).await;
        assert_eq!(
            addrs(&res),
            [ip("192.0.2.80")],
            "RFC 4035 5.2: treated as unsigned"
        );
        assert!(!res.authenticated);
    }
}
