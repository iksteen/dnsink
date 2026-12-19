use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use super::reload::{Live, Reloaded};
use super::*;
use crate::blocking::BlockAnswer;
use crate::clock::MockClock;
use crate::overrides::DEFAULT_TTL;
use crate::server::tls::EncryptedLimits;
use crate::server::{Handler, Resolution, ResolveOptions, Resolver, Transport};
use crate::wire::{Class, Header, Message, Name, Question, RData, RType, Rcode};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn err(text: &str) -> String {
    match Config::parse(text) {
        Ok(_) => panic!("accepted: {text}"),
        Err(e) => e.to_string(),
    }
}

// --- defaults ------------------------------------------------------------

#[test]
fn defaults_match_the_design() {
    let c = Config::default();
    assert_eq!(
        c.listen,
        [Listen::EachV4(53), Listen::Addr("[::]:53".parse().unwrap())]
    );
    assert_eq!(c.overrides.default_ttl(), 5);
    assert_eq!(DEFAULT_TTL, 5);
    assert!(c.overrides.is_empty());
    assert_eq!(c.server.max_udp_payload, 1232);
    assert_eq!(c.acl, AccessList::default());
    for ip in [
        "127.0.0.1",
        "::1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "fd00::1",
        "169.254.1.1",
        "fe80::1",
    ] {
        assert!(c.acl.allows(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["100.64.0.1", "8.8.8.8", "2001:db8::1"] {
        assert!(!c.acl.allows(ip.parse().unwrap()), "{ip}");
    }
    assert_eq!(c.server.rate_limit.ipv4_prefix, 32);
    // Single hosts: an IPv6 LAN is one /64.
    assert_eq!(c.server.rate_limit.ipv6_prefix, 128);
    assert_eq!(c.recursor.limits, Limits::default());
    assert_eq!(c.recursor.dnssec_limits, DnssecLimits::default());
    assert_eq!(c.recursor.dnssec_limits.max_nsec3_iterations, 50);
    assert!(!c.recursor.bogus_nameserver_fallback, "strict by default");
    assert_eq!(c.recursor.trust_anchors, root_trust_anchors());
    assert_eq!(c.recursor.cache.max_bytes, 32 << 20);
    assert!(c.stores.is_none(), "memory-only by default");
    assert!(c.cookie_secret.is_none());
    assert_eq!(c.cookie_rotation, Duration::from_secs(86_400));
}

// --- a full config ---------------------------------------------------------

const FULL: &str = r#"
[server]
listen = ["192.168.1.2:53", "[fd00::2]:53", "127.0.0.1:5353"]
max_udp_payload = 1400
tcp_idle_timeout = "30s"

[server.rate_limit]
rate = 50
burst = 200
ipv4_prefix = 24

[server.cookies]
secret = "000102030405060708090a0b0c0d0e0f"

[access]
allow = ["private", "100.64.0.0/10"]

[overrides]
ttl = "10s"

[overrides.names]
"nas.home.lan" = "192.168.1.10"
"printer.home.lan" = ["192.168.1.20", "fd00::20"]
"**.ads.example" = "nxdomain"
"git.home.lan" = "CNAME nas.home.lan"
"mail.home.lan" = ["MX 10 mx.home.lan", "TXT v=spf1 -all"]
"tv.home.lan" = { records = ["192.168.1.30"], ttl = "1m" }

[recursor]
qname_minimisation = false
ipv6 = false
max_upstream_queries = 120
udp_timeout = "800ms"

[dnssec]
max_validations = 32
bogus_nameserver_fallback = true

[cache]
memory = "16MiB"
max_ttl = "6h"
dir = "/var/cache/dnsink"
disk = "128MiB"
"#;

#[test]
fn full_config() {
    let c = Config::parse(FULL).unwrap();
    assert_eq!(c.listen.len(), 3);
    assert_eq!(c.server.max_udp_payload, 1400);
    assert_eq!(c.tcp.idle_timeout, Duration::from_secs(30));
    assert_eq!(c.server.rate_limit.rate, 50.0);
    assert_eq!(c.server.rate_limit.ipv4_prefix, 24);
    assert_eq!(
        c.server.rate_limit.slip,
        RateLimitConfig::default().slip,
        "unset keys keep defaults"
    );
    assert_eq!(c.cookie_secret, Some(core::array::from_fn(|i| i as u8)));
    assert!(c.acl.allows("100.64.1.1".parse().unwrap()));
    assert!(c.acl.allows("192.168.1.1".parse().unwrap()));
    assert!(!c.acl.allows("8.8.8.8".parse().unwrap()));

    let q = |name: &str, qtype| {
        c.overrides
            .answer(&Question {
                name: n(name),
                qtype,
                qclass: Class::IN,
            })
            .unwrap()
    };
    let a = q("nas.home.lan", RType::A);
    assert_eq!(a.answers[0].rdata, RData::A(Ipv4Addr::new(192, 168, 1, 10)));
    assert_eq!(a.answers[0].ttl, 10);
    assert_eq!(
        q("printer.home.lan", RType::AAAA).answers[0].rdata,
        RData::Aaaa("fd00::20".parse::<Ipv6Addr>().unwrap())
    );
    assert_eq!(q("x.y.ads.example", RType::A).rcode, Rcode::NXDOMAIN);
    assert_eq!(
        q("git.home.lan", RType::A).cname_target,
        Some(n("nas.home.lan"))
    );
    assert_eq!(q("mail.home.lan", RType::TXT).answers.len(), 1);
    assert_eq!(q("tv.home.lan", RType::A).answers[0].ttl, 60);

    assert!(!c.recursor.qname_minimisation);
    assert!(!c.recursor.ipv6);
    assert_eq!(c.recursor.limits.max_upstream_queries, 120);
    assert_eq!(c.recursor.upstream.udp_timeout, Duration::from_millis(800));
    assert_eq!(c.recursor.dnssec_limits.max_validations, 32);
    assert!(c.recursor.bogus_nameserver_fallback);
    assert_eq!(c.recursor.cache.max_bytes, 16 << 20);
    assert_eq!(c.recursor.cache.max_ttl, 21_600);
    let (answers, infra) = c.stores.unwrap();
    assert_eq!(answers.dir, PathBuf::from("/var/cache/dnsink/answers"));
    assert_eq!(answers.max_bytes, 128 << 20);
    assert_eq!(infra.dir, PathBuf::from("/var/cache/dnsink/infra"));
    assert!(
        answers
            .tag
            .unwrap()
            .starts_with("anchors: 20326 8 2 e06d44b8")
    );
}

#[test]
fn override_order_follows_the_file() {
    // Equal specificity: the first one listed wins (rule 5). The keys are
    // deliberately not in alphabetical order.
    let c = Config::parse(
        r#"
        [overrides.names]
        "*.b.lan" = "10.0.0.2"
        "a.*.lan" = "10.0.0.1"
        "#,
    )
    .unwrap();
    let ans = c
        .overrides
        .answer(&Question {
            name: n("a.b.lan"),
            qtype: RType::A,
            qclass: Class::IN,
        })
        .unwrap();
    assert_eq!(ans.answers[0].rdata, RData::A(Ipv4Addr::new(10, 0, 0, 2)));
}

#[test]
fn trust_anchors() {
    let want = root_trust_anchors()[0].clone();
    for text in [
        "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
        ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
        ". 86400 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D 7C65D08458E880409BBC683457104237C7F8EC8D",
    ] {
        assert_eq!(parse_trust_anchor(text), Ok(want.clone()), "{text}");
    }
    assert!(parse_trust_anchor("example.com. IN DS 1 8 2 00").is_err());
    assert!(parse_trust_anchor("20326 8 2 xyz").is_err());
    assert!(parse_trust_anchor("20326 8").is_err());

    let c = Config::parse(
        r#"[dnssec]
        trust_anchors = [". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"]"#,
    )
    .unwrap();
    assert_eq!(c.recursor.trust_anchors, [want]);
    let off = Config::parse("[dnssec]\nvalidate = false\n[cache]\ndir = \"/tmp/x\"").unwrap();
    assert!(off.recursor.trust_anchors.is_empty());
    assert_eq!(off.stores.unwrap().0.tag.as_deref(), Some("validation off"));
}

// --- errors ------------------------------------------------------------------

#[test]
fn errors_name_the_problem() {
    let cases: &[(&str, &str)] = &[
        // TOML syntax and types, with the location.
        ("[server\n", "line 1"),
        ("[server]\nmax_udp_payload = \"big\"", "max_udp_payload"),
        // Typos are errors, not silently ignored.
        ("[server]\nlisten_on = []", "listen_on"),
        ("[cache]\nmemroy = \"1MiB\"", "memroy"),
        // Listeners.
        ("[server]\nlisten = []", "server.listen"),
        ("[server]\nlisten = [\"localhost:53\"]", "localhost:53"),
        ("[server]\nlisten = [\"::1:53\"]", "[::1]:53"),
        ("[server]\nlisten = [\"127.0.0.1\"]", "127.0.0.1"),
        (
            "[server]\nlisten = [\"127.0.0.1:53\", \"127.0.0.1:53\"]",
            "conflicts",
        ),
        (
            "[server]\nlisten = [\"0.0.0.0:53\", \"192.168.1.2:53\"]",
            "conflicts",
        ),
        (
            "[server]\nlisten = [\"*:53\", \"192.168.1.2:53\"]",
            "`192.168.1.2:53` conflicts with `*:53`",
        ),
        ("[server]\nlisten = [\"*:0\"]", "*:0"),
        ("[server]\nlisten = [\"*\"]", "server.listen"),
        ("[server]\nmax_udp_payload = 100", "server.max_udp_payload"),
        ("[server.rate_limit]\nrate = 0", "server.rate_limit.rate"),
        ("[server.rate_limit]\nipv4_prefix = 33", "ipv4_prefix"),
        (
            "[server.cookies]\nsecret = \"abcd\"",
            "server.cookies.secret",
        ),
        ("[server.cookies]\nrotate_every = \"10s\"", "rotate_every"),
        // CIDRs.
        ("[access]\nallow = [\"192.168.1.0/33\"]", "192.168.1.0/33"),
        ("[access]\nallow = [\"192.168.1/24\"]", "192.168.1/24"),
        ("[access]\nallow = [\"privat\"]", "privat"),
        ("[access]\nallow = []", "access.allow"),
        // Overrides.
        ("[overrides.names]\n\"fo*o.lan\" = \"10.0.0.1\"", "fo*o.lan"),
        ("[overrides.names]\n\"a.lan\" = \"10.0.0.300\"", "a.lan"),
        ("[overrides.names]\n\"a.lan\" = \"HINFO x y\"", "HINFO"),
        (
            "[overrides.names]\n\"a.lan\" = [\"CNAME b.lan\", \"10.0.0.1\"]",
            "CNAME",
        ),
        ("[overrides.names]\n\"a.lan\" = []", "no records"),
        ("[overrides.names]\n\"a.lan\" = 5", "a.lan"),
        (
            "[overrides.names]\n\"a.lan\" = { record = \"10.0.0.1\" }",
            "record",
        ),
        (
            "[overrides.names]\n\"a.lan\" = { records = \"10.0.0.1\", ttl = \"soon\" }",
            "a.lan",
        ),
        ("[overrides]\nttl = \"5 parsecs\"", "ttl"),
        // Recursor, DNSSEC, cache.
        (
            "[recursor]\nmax_upstream_queries = 0",
            "recursor.max_upstream_queries",
        ),
        ("[recursor]\nipv4 = false\nipv6 = false", "ipv4"),
        ("[dnssec]\ntrust_anchors = []", "dnssec.validate = false"),
        ("[dnssec]\ntrust_anchors = [\"com. DS 1 8 2 00\"]", "root"),
        ("[cache]\nmemory = \"1KiB\"", "cache.memory"),
        ("[cache]\ndisk = \"1GiB\"", "cache.dir"),
        ("[cache]\ndir = \"/x\"\ndisk = \"100KiB\"", "cache.disk"),
        ("[cache]\nmin_ttl = \"2d\"", "min_ttl"),
    ];
    for (text, needle) in cases {
        let e = err(text);
        assert!(
            e.contains(needle),
            "{text:?}: error {e:?} should mention {needle:?}"
        );
    }
}

mod hostile {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn hostile_config_never_panics(text in "\\PC{0,200}") {
            let _ = Config::parse(&text);
        }

        #[test]
        fn hostile_override_values_never_panic(
            pattern in "[a-z*?.]{0,20}",
            value in "\\PC{0,40}",
        ) {
            let text = format!("[overrides.names]\n{:?} = {:?}\n", pattern, value);
            let _ = Config::parse(&text);
        }
    }
}

// --- reload ------------------------------------------------------------------

/// A resolver that can be held up, to have a query in flight during a
/// reload.
struct Gate(tokio::sync::Semaphore);

impl Resolver for Arc<Gate> {
    async fn resolve(&self, q: &Question, _: ResolveOptions) -> Resolution {
        let _permit = self.0.acquire().await.unwrap();
        let mut res = Resolution::rcode(Rcode::NOERROR);
        res.answers.push(crate::wire::Record {
            name: q.name.clone(),
            class: Class::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(203, 0, 113, 1)),
        });
        res
    }
}

type Started = (Arc<Live<Arc<Gate>>>, Arc<Handler<Arc<Gate>>>, Arc<Gate>);

fn start(text: &str) -> Started {
    let gate = Arc::new(Gate(tokio::sync::Semaphore::new(1)));
    let cfg = Config::parse(text).unwrap();
    let handler = Arc::new(Handler::new(
        cfg.server.clone(),
        cfg.acl.clone(),
        cfg.overrides.clone(),
        gate.clone(),
        MockClock::new(1_700_000_000),
    ));
    let live = Arc::new(Live::new(None, text.into(), cfg, handler.clone()));
    (live, handler, gate)
}

fn query(name: &str) -> Vec<u8> {
    Message {
        header: Header {
            id: 7,
            rd: true,
            ..Header::default()
        },
        questions: vec![Question {
            name: n(name),
            qtype: RType::A,
            qclass: Class::IN,
        }],
        ..Message::default()
    }
    .to_wire(512)
}

async fn ask(h: &Handler<Arc<Gate>>, name: &str, from: &str) -> Message {
    let resp = h
        .handle(&query(name), from.parse().unwrap(), Transport::Udp)
        .await
        .unwrap();
    Message::parse(&resp).unwrap()
}

fn first_a(m: &Message) -> Option<Ipv4Addr> {
    m.answers.iter().find_map(|r| match r.rdata {
        RData::A(a) => Some(a),
        _ => None,
    })
}

const V1: &str = r#"
[overrides.names]
"nas.lan" = "192.168.1.10"
"#;

const V2: &str = r#"
[access]
allow = ["private", "100.64.0.0/10"]

[overrides.names]
"nas.lan" = "192.168.1.11"
"new.lan" = "192.168.1.12"
"#;

#[tokio::test]
async fn reload_swaps_acl_and_overrides() {
    let (live, h, _) = start(V1);
    assert_eq!(
        first_a(&ask(&h, "nas.lan", "192.168.1.50").await),
        Some(Ipv4Addr::new(192, 168, 1, 10))
    );
    assert_eq!(
        ask(&h, "nas.lan", "100.64.0.5").await.rcode(),
        Rcode::REFUSED
    );

    assert_eq!(
        live.apply_text(V2).unwrap(),
        Reloaded::Applied {
            restart_needed: vec![]
        }
    );
    assert_eq!(
        first_a(&ask(&h, "nas.lan", "192.168.1.50").await),
        Some(Ipv4Addr::new(192, 168, 1, 11))
    );
    assert_eq!(
        first_a(&ask(&h, "new.lan", "100.64.0.5").await),
        Some(Ipv4Addr::new(192, 168, 1, 12))
    );
    assert_eq!(live.apply_text(V2).unwrap(), Reloaded::Unchanged);
}

#[tokio::test]
async fn a_bad_reload_keeps_the_running_config() {
    let (live, h, _) = start(V1);
    for bad in [
        "[overrides.names]\n\"fo*o\" = \"1.2.3.4\"",
        "[server\n",
        "[access]\nallow = []",
    ] {
        assert!(live.apply_text(bad).is_err());
        assert_eq!(
            first_a(&ask(&h, "nas.lan", "192.168.1.50").await),
            Some(Ipv4Addr::new(192, 168, 1, 10))
        );
    }
    // A good one still applies afterwards.
    assert!(matches!(live.apply_text(V2), Ok(Reloaded::Applied { .. })));
}

#[tokio::test]
async fn queries_in_flight_keep_their_snapshot() {
    let (live, h, gate) = start(V1);
    let held = gate.0.acquire().await.unwrap();
    // A client the new config refuses is mid-resolution when it lands.
    let in_flight = tokio::spawn({
        let h = h.clone();
        async move { ask(&h, "upstream.example", "192.168.1.50").await }
    });
    tokio::task::yield_now().await;
    live.apply_text("[access]\nallow = [\"10.0.0.0/8\"]")
        .unwrap();
    drop(held);
    let resp = in_flight.await.unwrap();
    assert_eq!(resp.rcode(), Rcode::NOERROR, "finished under the old ACL");
    assert_eq!(first_a(&resp), Some(Ipv4Addr::new(203, 0, 113, 1)));
    assert_eq!(
        ask(&h, "upstream.example", "192.168.1.50").await.rcode(),
        Rcode::REFUSED
    );
}

#[tokio::test]
async fn restart_only_changes_are_reported_until_restarted() {
    let (live, _, _) = start(V1);
    let changed =
        format!("{V1}\n[recursor]\nipv6 = false\n[server]\nlisten = [\"127.0.0.1:5353\"]\n");
    assert_eq!(
        live.apply_text(&changed).unwrap(),
        Reloaded::Applied {
            restart_needed: vec!["server", "recursor"]
        }
    );
    assert!(live.config().recursor.ipv6, "still the running value");
    // Editing something else later still reports them.
    let changed2 = changed.replace("192.168.1.10", "192.168.1.99");
    assert_eq!(
        live.apply_text(&changed2).unwrap(),
        Reloaded::Applied {
            restart_needed: vec!["server", "recursor"]
        }
    );
    // Rate limits and cookies are not restart-only.
    let (fresh, _, _) = start(V1);
    let rl = format!(
        "{V1}\n[server.rate_limit]\nrate = 5\n[server.cookies]\nsecret = \"00112233445566778899aabbccddeeff\"\n"
    );
    assert_eq!(
        fresh.apply_text(&rl).unwrap(),
        Reloaded::Applied {
            restart_needed: vec![]
        }
    );
}

#[tokio::test]
async fn cookie_secret_from_config_and_rotation_on_change() {
    let s1 = "[server.cookies]\nsecret = \"000102030405060708090a0b0c0d0e0f\"\n";
    let (live, h, _) = start(s1);
    assert_eq!(
        h.cookies().current_secret(),
        core::array::from_fn(|i| i as u8),
        "used from the start"
    );
    live.apply_text(&s1.replace("0f\"", "ff\"")).unwrap();
    let mut want: [u8; 16] = core::array::from_fn(|i| i as u8);
    want[15] = 0xff;
    assert_eq!(h.cookies().current_secret(), want, "rotated in");
}

#[tokio::test]
async fn rate_limit_reload() {
    let (live, h, _) = start("[server.rate_limit]\nrate = 1\nburst = 1\nslip = 0\n");
    let from = "192.168.1.50";
    let q = query("nas.lan");
    assert!(
        h.handle(&q, from.parse().unwrap(), Transport::Udp)
            .await
            .is_some()
    );
    assert!(
        h.handle(&q, from.parse().unwrap(), Transport::Udp)
            .await
            .is_none(),
        "limited"
    );
    live.apply_text("[server.rate_limit]\nrate = 1000\nburst = 1000\n")
        .unwrap();
    assert!(
        h.handle(&q, from.parse().unwrap(), Transport::Udp)
            .await
            .is_some()
    );
}

#[tokio::test]
async fn file_changes_are_picked_up() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dnsink.toml");
    std::fs::write(&path, V1).unwrap();
    let cfg = Config::load(&path).unwrap();
    let gate = Arc::new(Gate(tokio::sync::Semaphore::new(1)));
    let h = Arc::new(Handler::new(
        cfg.server.clone(),
        cfg.acl.clone(),
        cfg.overrides.clone(),
        gate,
        MockClock::new(1_700_000_000),
    ));
    let live = Arc::new(Live::new(Some(path.clone()), V1.into(), cfg, h.clone()));
    let task = tokio::spawn(live.clone().run(Duration::from_millis(20)));
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Replace the file the way editors do: write elsewhere, rename over.
    let tmp = dir.path().join("dnsink.toml.new");
    std::fs::write(&tmp, V2).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    let mut ok = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if first_a(&ask(&h, "nas.lan", "192.168.1.50").await)
            == Some(Ipv4Addr::new(192, 168, 1, 11))
        {
            ok = true;
            break;
        }
    }
    task.abort();
    assert!(ok, "reloaded after the file changed");
}

#[test]
fn blocking_section() {
    let b = Config::default().blocking;
    assert!(b.lists.sources.is_empty());
    assert_eq!(b.lists.refresh, Duration::from_secs(86_400));
    assert_eq!(b.rules.answer, BlockAnswer::Null);
    let cfg = Config::parse(
        r#"
[blocking]
lists = ["https://lists.example/a.txt", "/etc/dnsink/my.txt"]
allow = ["??.needed.example", "one.example"]
answer = "nxdomain"
refresh = "12h"
[cache]
dir = "/var/cache/dnsink"
"#,
    )
    .unwrap();
    let b = &cfg.blocking;
    assert_eq!(b.lists.sources.len(), 2);
    assert_eq!(b.lists.refresh, Duration::from_secs(43_200));
    assert_eq!(b.rules.answer, BlockAnswer::Nxdomain);
    for (name, allowed) in [
        ("needed.example", true),
        ("a.needed.example", true),
        ("one.example", true),
        ("a.one.example", false),
    ] {
        assert_eq!(b.rules.allows(&n(name)), allowed, "{name}");
    }
    assert_eq!(cfg.lists_dir(), Some("/var/cache/dnsink/lists".into()));

    for (text, expected) in [
        ("lists = [\"http://x.example/a\"]", "use https"),
        ("lists = [\"my.txt\"]", "blocking.lists: `my.txt`"),
        ("lists = [\"/a\", \"/a\"]", "twice"),
        ("allow = [\"a*.example\"]", "blocking.allow: `a*.example`"),
        ("answer = \"drop\"", "blocking.answer"),
        ("refresh = \"5m\"", "at least 1h"),
        ("list = [\"/a\"]", "unknown field"),
    ] {
        let e = err(&format!("[blocking]\n{text}"));
        assert!(e.contains(expected), "{text}: {e}");
    }
}

#[tokio::test]
async fn blocking_changes_on_reload() {
    let (live, h, _) = start("");
    let (tx, mut rx) = tokio::sync::watch::channel(live.config().blocking.lists);
    let Ok(live) = Arc::try_unwrap(live) else {
        panic!("shared");
    };
    let live = live.with_blocklists(tx);
    let v1 = "[blocking]\nlists = [\"/a\"]\nallow = [\"x.example\"]\n";
    let applied = Ok(Reloaded::Applied {
        restart_needed: vec![],
    });
    assert_eq!(live.apply_text(v1).map_err(|e| e.to_string()), applied);
    assert!(rx.has_changed().unwrap());
    assert_eq!(
        rx.borrow_and_update().sources,
        [crate::blocking::Source::File("/a".into())]
    );
    assert!(h.policy().blocking.allows(&n("x.example")));
    // A change elsewhere doesn't bother the updater.
    let v2 = format!("{v1}[overrides]\nttl = 9\n");
    assert_eq!(live.apply_text(&v2).map_err(|e| e.to_string()), applied);
    assert!(!rx.has_changed().unwrap());
    // A bad list refuses the whole file.
    assert!(live.apply_text("[blocking]\nlists = [\"nope\"]\n").is_err());
    assert!(!rx.has_changed().unwrap());
    assert!(h.policy().blocking.allows(&n("x.example")));
}

#[test]
fn example_config_is_valid_and_its_examples_too() {
    let example = include_str!("../../dnsink.example.toml");
    Config::parse(example).unwrap();
    // Uncomment every setting: the documented values must parse, and the
    // commented defaults must be the real defaults.
    let mut uncommented = String::new();
    let mut seen = std::collections::HashSet::new();
    let mut in_anchors = false;
    for line in example.lines() {
        let l = line.strip_prefix("# ").unwrap_or(line);
        let starts_like_key = l.starts_with(|c: char| c.is_ascii_lowercase() || c == '"');
        // The cookie secret is a placeholder: no shared secret by example.
        let is_setting =
            (starts_like_key && l.contains(" = ") && !l.starts_with("secret")) || in_anchors;
        if l.starts_with("trust_anchors = [") && !l.ends_with(']') {
            in_anchors = true;
        }
        if in_anchors && l.starts_with(']') {
            in_anchors = false;
        }
        if is_setting && line != l {
            // Keep the first of alternative values for one key.
            let key = l.split(" = ").next().unwrap().to_string();
            if l.contains(" = ") && !in_anchors && !seen.insert(key) {
                continue;
            }
            uncommented.push_str(l);
        } else {
            uncommented.push_str(line);
        }
        uncommented.push('\n');
    }
    let all = Config::parse(&uncommented).unwrap_or_else(|e| panic!("{e}\n{uncommented}"));
    let d = Config::default();
    assert_eq!(all.listen, d.listen);
    assert_eq!(all.server.rate_limit, d.server.rate_limit);
    assert_eq!(all.recursor.limits, d.recursor.limits);
    assert_eq!(all.recursor.dnssec_limits, d.recursor.dnssec_limits);
    assert_eq!(all.recursor.trust_anchors, d.recursor.trust_anchors);
    assert_eq!(all.recursor.cache, d.recursor.cache);
    assert_eq!(all.acl, d.acl);
    assert_eq!(all.overrides.default_ttl(), 5);
    assert_eq!(all.overrides.len(), 8);
    assert_eq!(all.blocking.lists.refresh, d.blocking.lists.refresh);
    assert_eq!(all.blocking.lists.sources.len(), 2);
    assert_eq!(all.blocking.rules.answer, d.blocking.rules.answer);
    let tls = all.tls.unwrap();
    assert_eq!(tls.limits, EncryptedLimits::default());
    assert_eq!(tls.doh_config.path, "/dns-query");
    assert_eq!(
        (tls.dot.len(), tls.doq.len(), tls.doh.len(), tls.doh3.len()),
        (2, 2, 2, 2)
    );
}

// --- encrypted transports ------------------------------------------------------

const TLS: &str = r#"
[tls]
cert = "/etc/dnsink/cert.pem"
key = "/etc/dnsink/key.pem"
dot = ["0.0.0.0:853"]
doq = ["0.0.0.0:853"]
doh = ["0.0.0.0:443", "[::]:443"]
doh3 = ["0.0.0.0:443"]
idle_timeout = "1m"
max_connections_per_client = 8
"#;

#[test]
fn tls_section() {
    assert!(Config::default().tls.is_none());
    let c = Config::parse(TLS).unwrap();
    let t = c.tls.unwrap();
    assert_eq!(t.cert, PathBuf::from("/etc/dnsink/cert.pem"));
    assert_eq!(t.dot.len(), 1);
    assert_eq!(t.doh.len(), 2);
    assert_eq!(t.doh_config.path, "/dns-query");
    assert_eq!(
        t.doh_config.alt_svc.as_deref(),
        Some("h3=\":443\"; ma=86400")
    );
    assert_eq!(t.limits.idle_timeout, Duration::from_secs(60));
    assert_eq!(t.limits.max_connections_per_client, 8);
    assert_eq!(
        t.limits.handshake_timeout,
        EncryptedLimits::default().handshake_timeout
    );
    // DoH only, no plain DNS.
    let only = Config::parse(
        "[server]\nlisten = []\n[tls]\ncert = \"c\"\nkey = \"k\"\ndoh = [\"127.0.0.1:443\"]\n",
    )
    .unwrap();
    assert!(only.listen.is_empty());
    assert!(
        only.tls.unwrap().doh_config.alt_svc.is_none(),
        "no HTTP/3 to advertise"
    );
}

#[test]
fn tls_errors() {
    let cases: &[(&str, &str)] = &[
        ("[tls]\ndot = [\"0.0.0.0:853\"]", "tls.cert and tls.key"),
        ("[tls]\ncert = \"c\"\ndot = [\"0.0.0.0:853\"]", "tls.key"),
        ("[tls]\nkey = \"k\"", "tls.cert"),
        (
            "[tls]\ncert = \"c\"\nkey = \"k\"\ndot = [\"0.0.0.0:53\"]",
            "conflicts",
        ),
        (
            "[tls]\ncert = \"c\"\nkey = \"k\"\ndoq = [\"[::]:53\"]",
            "UDP",
        ),
        (
            "[tls]\ncert = \"c\"\nkey = \"k\"\ndot = [\"127.0.0.1:853\"]\ndoh = [\"0.0.0.0:853\"]",
            "tls.doh",
        ),
        (
            "[tls]\ncert = \"c\"\nkey = \"k\"\ndoh_path = \"dns-query\"",
            "tls.doh_path",
        ),
        (
            "[tls]\ncert = \"c\"\nkey = \"k\"\ndot = [\"853\"]",
            "tls.dot",
        ),
        (
            "[tls]\ncert = \"c\"\nkey = \"k\"\nmax_connections = 0",
            "tls.max_connections",
        ),
        ("[server]\nlisten = []", "no addresses"),
    ];
    for (text, needle) in cases {
        let e = err(text);
        assert!(
            e.contains(needle),
            "{text:?}: error {e:?} should mention {needle:?}"
        );
    }
}

struct CertFiles {
    _dir: tempfile::TempDir,
    cert: PathBuf,
    key: PathBuf,
}

fn cert_files(name: &str) -> CertFiles {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    CertFiles {
        _dir: dir,
        cert,
        key,
    }
}

fn tls_text(f: &CertFiles, port: u16) -> String {
    format!(
        "[tls]\ncert = {:?}\nkey = {:?}\ndot = [\"127.0.0.1:{port}\"]\n",
        f.cert.display().to_string(),
        f.key.display().to_string()
    )
}

#[tokio::test]
async fn certificates_reload_with_the_config() {
    use crate::server::tls::CertStore;
    let (a, b) = (cert_files("a.test"), cert_files("b.test"));
    let text = tls_text(&a, 853);
    let cfg = Config::parse(&text).unwrap();
    let store = CertStore::load(&a.cert, &a.key).unwrap();
    let gate = Arc::new(Gate(tokio::sync::Semaphore::new(1)));
    let h = Arc::new(Handler::new(
        cfg.server.clone(),
        cfg.acl.clone(),
        cfg.overrides.clone(),
        gate,
        MockClock::new(1_700_000_000),
    ));
    let live = Live::new(None, text.clone(), cfg, h).with_certs(Some(store.clone()));
    let leaf = |s: &CertStore| s.current().cert[0].clone();
    let a_leaf = leaf(&store);

    // A new path: loaded; no restart needed.
    assert_eq!(
        live.apply_text(&tls_text(&b, 853)).unwrap(),
        Reloaded::Applied {
            restart_needed: vec![]
        }
    );
    let b_leaf = leaf(&store);
    assert_ne!(a_leaf, b_leaf);

    // A broken certificate: the whole reload is refused.
    std::fs::write(&a.cert, "not a certificate").unwrap();
    let broken = tls_text(&a, 853).replace("dot", "doh");
    assert!(live.apply_text(&broken).is_err());
    assert_eq!(leaf(&store), b_leaf, "still serving B");

    // Renewal in place: the files change, the paths don't.
    let renewed = rcgen::generate_simple_self_signed(vec!["b.test".to_string()]).unwrap();
    std::fs::write(&b.cert, renewed.cert.pem()).unwrap();
    std::fs::write(&b.key, renewed.signing_key.serialize_pem()).unwrap();
    live.reload_certs().unwrap();
    assert_ne!(leaf(&store), b_leaf);

    // Listener changes need a restart.
    assert_eq!(
        live.apply_text(&tls_text(&b, 8853)).unwrap(),
        Reloaded::Applied {
            restart_needed: vec!["tls"]
        }
    );
}
