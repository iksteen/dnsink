//! Load generator for dnsink.
//!
//! ```sh
//! cargo run --release --features test-util --example bench -- [options]
//! ```
//!
//! By default it runs dnsink in-process, on its own runtime, against a
//! simulated DNS hierarchy (root, four TLDs and `--zones` zones, each on
//! its own server, answering after `--latency`). With `--server` it loads
//! a dnsink that is already running instead, for example one resolving
//! on the real internet, with names from `--names`.
//!
//! Every client has its own UDP socket and, against a loopback server,
//! its own source address (127.1.x.y), so the per-client rate limiter
//! sees a LAN of separate hosts. Only Linux assigns all of 127.0.0.0/8 to
//! loopback: elsewhere every client is 127.0.0.1, and the simulated
//! server's per-client limits are lifted. Clients send at a fixed rate (open loop)
//! and pick names from a Zipf distribution, like real traffic: a few
//! names are very popular, most are rare.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dnsink::clock::SystemClock;
use dnsink::config::Config;
use dnsink::recursor::{Recursor, RecursorConfig};
use dnsink::server::{Handler, bind, udp};
use dnsink::sim::{SignOptions, SigningKey, SimNetwork, Zone};
use dnsink::wire::{Class, Edns, Header, Message, Name, Question, RData, RType, Record};
use rand::RngExt;
use tokio::net::UdpSocket;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "\
usage: bench [options]

  --clients N        simulated clients, each its own address (200)
  --rate Q           queries per second per client (20)
  --duration S       seconds of load (20)
  --timeout MS       a query unanswered this long counts as lost (2000)
  --zipf S           Zipf exponent of name popularity (1.0)
  --nx F             fraction of queries for names that don't exist (0.05)
  --aaaa F           fraction of AAAA queries; the rest are A (0.3)

in-process dnsink on a simulated network (the default):
  --zones N          zones in the simulated hierarchy (500)
  --names N          names per zone (40)
  --latency MS       upstream round trip per query (20)
  --dnssec           sign every zone and validate
  --threads N        worker threads of the dnsink runtime (4)
  --cache-mb N       answer cache budget (32)

an external dnsink:
  --server ADDR      e.g. 127.0.0.1:53
  --names-file PATH  one name per line, most popular first; `rank,name`
                     lines (the Tranco list) are accepted";

struct Opts {
    clients: usize,
    rate: f64,
    duration: Duration,
    timeout: Duration,
    zipf: f64,
    nx: f64,
    aaaa: f64,
    zones: usize,
    names: usize,
    latency: Duration,
    dnssec: bool,
    threads: usize,
    cache_mb: usize,
    server: Option<SocketAddr>,
    names_file: Option<String>,
}

fn parse_opts() -> Result<Opts, String> {
    let mut o = Opts {
        clients: 200,
        rate: 20.0,
        duration: Duration::from_secs(20),
        timeout: Duration::from_millis(2000),
        zipf: 1.0,
        nx: 0.05,
        aaaa: 0.3,
        zones: 500,
        names: 40,
        latency: Duration::from_millis(20),
        dnssec: false,
        threads: 4,
        cache_mb: 32,
        server: None,
        names_file: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or(format!("{a} needs a value"));
        let num = |v: String| v.parse::<f64>().map_err(|e| format!("{a}: {e}"));
        match a.as_str() {
            "--clients" => o.clients = num(val()?)? as usize,
            "--rate" => o.rate = num(val()?)?,
            "--duration" => o.duration = Duration::from_secs_f64(num(val()?)?),
            "--timeout" => o.timeout = Duration::from_secs_f64(num(val()?)? / 1000.0),
            "--zipf" => o.zipf = num(val()?)?,
            "--nx" => o.nx = num(val()?)?,
            "--aaaa" => o.aaaa = num(val()?)?,
            "--zones" => o.zones = num(val()?)? as usize,
            "--names" => o.names = num(val()?)? as usize,
            "--latency" => o.latency = Duration::from_secs_f64(num(val()?)? / 1000.0),
            "--dnssec" => o.dnssec = true,
            "--threads" => o.threads = num(val()?)? as usize,
            "--cache-mb" => o.cache_mb = num(val()?)? as usize,
            "--server" => o.server = Some(val()?.parse().map_err(|e| format!("{a}: {e}"))?),
            "--names-file" => o.names_file = Some(val()?),
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    if o.clients == 0 || o.clients > 60_000 {
        return Err("--clients must be 1..=60000".into());
    }
    if o.server.is_some() != o.names_file.is_some() {
        return Err("--server and --names-file go together".into());
    }
    Ok(o)
}

fn main() {
    let opts = match parse_opts() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("bench: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    let (target, names, sim) = match (&opts.server, &opts.names_file) {
        (Some(addr), Some(path)) => {
            let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
                eprintln!("bench: {path}: {e}");
                std::process::exit(2);
            });
            let names: Vec<String> = text
                .lines()
                .map(|l| l.rsplit(',').next().unwrap().trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            (*addr, names, None)
        }
        _ => {
            let (addr, names, sim) = start_sim(&opts);
            (addr, names, Some(sim))
        }
    };
    if names.is_empty() {
        eprintln!("bench: no names to query");
        std::process::exit(2);
    }
    let queries = Arc::new(QueryGen::new(names, &opts));

    let clients = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let total = clients.block_on(run_clients(&opts, target, queries));
    report(&opts, &total, sim.as_ref());
}

// ---- in-process dnsink on a simulated hierarchy ---------------------------

struct Sim {
    net: SimNetwork,
    recursor: Arc<Recursor<SimNetwork>>,
    /// Keeps dnsink's runtime alive until the report is printed.
    _runtime: tokio::runtime::Runtime,
}

const TLDS: [&str; 4] = ["com", "net", "org", "nl"];

fn sa(ip: Ipv4Addr) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(ip), 53)
}

fn zone_server(i: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 1, (i / 250) as u8, (i % 250 + 1) as u8)
}

/// Builds the hierarchy, starts dnsink on its own runtime and returns its
/// UDP address and the names that exist.
fn start_sim(o: &Opts) -> (SocketAddr, Vec<String>, Sim) {
    let started = Instant::now();
    let net = SimNetwork::new();
    net.set_logging(false);
    net.set_latency(o.latency);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let sign_opts = SignOptions {
        inception: now - 86_400,
        expiration: now + 30 * 86_400,
        ..SignOptions::default()
    };
    let key = |flags| SigningKey::ecdsa_p256(flags);

    let mut names = Vec::new();
    let mut tld_text: Vec<String> = vec![String::new(); TLDS.len()];
    let mut tld_ds: Vec<Vec<(Name, SigningKey)>> = vec![Vec::new(); TLDS.len()];
    for z in 0..o.zones {
        let t = z % TLDS.len();
        let origin = format!("zone{z}.{}", TLDS[t]);
        let ip = zone_server(z);
        let mut text = format!("{origin} 3600 NS ns1.{origin}\nns1.{origin} 3600 A {ip}\n");
        for h in 0..o.names {
            // A mix of TTLs, so popular short-lived names expire and are
            // fetched again during the run.
            let ttl = [30, 300, 300, 3600][h % 4];
            let host = format!("h{h}.{origin}");
            text += &format!("{host} {ttl} A 192.0.2.{}\n", h % 250 + 1);
            if h % 2 == 0 {
                text += &format!("{host} {ttl} AAAA 2001:db8::{h:x}\n");
            }
            names.push(host.clone());
            if h % 10 == 9 {
                let alias = format!("www{h}.{origin}");
                text += &format!("{alias} {ttl} CNAME {host}\n");
                names.push(alias);
            }
        }
        let mut zone = Zone::new(&origin, &text);
        if o.dnssec {
            let k = key(257);
            zone.sign(std::slice::from_ref(&k), &sign_opts);
            tld_ds[t].push((origin.parse().unwrap(), k));
        }
        net.serve_zones(sa(ip), vec![zone]);
        tld_text[t] += &format!("{origin} 172800 NS ns1.{origin}\nns1.{origin} 172800 A {ip}\n");
    }

    let mut root_text = String::from(". 518400 NS a.root.bench\na.root.bench 518400 A 10.0.0.1\n");
    let mut root_ds = Vec::new();
    for (t, tld) in TLDS.iter().enumerate() {
        let ip = Ipv4Addr::new(10, 0, 1, t as u8 + 1);
        root_text += &format!("{tld} 172800 NS a.nic.{tld}\na.nic.{tld} 172800 A {ip}\n");
        let mut zone = Zone::new(tld, &tld_text[t]);
        if o.dnssec {
            for (child, k) in &tld_ds[t] {
                zone.records.push(ds_record(child, k));
            }
            let k = key(257);
            zone.sign(std::slice::from_ref(&k), &sign_opts);
            root_ds.push((tld.parse::<Name>().unwrap(), k));
        }
        net.serve_zones(sa(ip), vec![zone]);
    }
    let mut root = Zone::new(".", &root_text);
    let mut anchors = Vec::new();
    if o.dnssec {
        for (child, k) in &root_ds {
            root.records.push(ds_record(child, k));
        }
        let k = key(257);
        root.sign(std::slice::from_ref(&k), &sign_opts);
        anchors.push(k.ds(&Name::root()));
    }
    let root_ip = Ipv4Addr::new(10, 0, 0, 1);
    net.serve_zones(sa(root_ip), vec![root]);

    let mut cfg = Config::default();
    cfg.server.rate_limit.rate = 1000.0;
    cfg.server.rate_limit.burst = 2000.0;
    if !OWN_LOOPBACK_ADDRS {
        cfg.server.rate_limit.rate = 1e9;
        cfg.server.rate_limit.burst = 1e9;
        cfg.udp.max_inflight_per_client = cfg.udp.max_inflight;
    }
    let mut recursor_cfg = RecursorConfig {
        root_hints: vec![("a.root.bench".parse().unwrap(), IpAddr::V4(root_ip))],
        ipv6: false,
        trust_anchors: anchors,
        ..RecursorConfig::default()
    };
    recursor_cfg.cache.max_bytes = o.cache_mb << 20;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(o.threads)
        .thread_name("dnsink")
        .enable_all()
        .build()
        .unwrap();
    let clock = SystemClock::shared();
    let recursor = Arc::new(Recursor::new(recursor_cfg, net.clone(), clock.clone()));
    let handler = Arc::new(Handler::new(
        cfg.server.clone(),
        cfg.acl.clone(),
        cfg.overrides.clone(),
        recursor.clone(),
        clock,
    ));
    let addr = runtime.block_on(async {
        assert!(recursor.prime().await, "priming the simulated root failed");
        let socket = bind::udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(udp::serve(Arc::new(socket), handler, cfg.udp.clone()));
        addr
    });
    eprintln!(
        "simulated {} zones, {} names{} in {:.1} s; dnsink on {addr} with {} threads",
        o.zones,
        names.len(),
        if o.dnssec { ", signed" } else { "" },
        started.elapsed().as_secs_f64(),
        o.threads,
    );
    let sim = Sim {
        net,
        recursor,
        _runtime: runtime,
    };
    (addr, names, sim)
}

fn ds_record(owner: &Name, key: &SigningKey) -> Record {
    Record {
        name: owner.clone(),
        class: Class::IN,
        ttl: 86_400,
        rdata: RData::Ds(Box::new(key.ds(owner))),
    }
}

// ---- query generation -----------------------------------------------------

struct QueryGen {
    names: Vec<String>,
    /// Cumulative Zipf weights over `names`.
    cdf: Vec<f64>,
    nx: f64,
    aaaa: f64,
}

impl QueryGen {
    fn new(names: Vec<String>, o: &Opts) -> QueryGen {
        // Popularity must not follow zone order, or the popular names would
        // all live in the first few zones.
        let mut names = names;
        let mut rng = rand::rng();
        for i in (1..names.len()).rev() {
            names.swap(i, rng.random_range(0..=i));
        }
        let mut sum = 0.0;
        let cdf = (0..names.len())
            .map(|k| {
                sum += 1.0 / ((k + 1) as f64).powf(o.zipf);
                sum
            })
            .collect();
        QueryGen {
            names,
            cdf,
            nx: o.nx,
            aaaa: o.aaaa,
        }
    }

    fn next(&self, id: u16) -> Vec<u8> {
        let mut rng = rand::rng();
        let total = *self.cdf.last().unwrap();
        let k = self
            .cdf
            .partition_point(|&c| c < rng.random::<f64>() * total);
        let base = &self.names[k.min(self.names.len() - 1)];
        let name = if rng.random::<f64>() < self.nx {
            format!("nx{:08x}.{base}", rng.random::<u32>())
        } else {
            base.clone()
        };
        let qtype = if rng.random::<f64>() < self.aaaa {
            RType::AAAA
        } else {
            RType::A
        };
        let Ok(name) = name.parse::<Name>() else {
            return self.next(id);
        };
        Message {
            header: Header {
                id,
                rd: true,
                ..Header::default()
            },
            questions: vec![Question {
                name,
                qtype,
                qclass: Class::IN,
            }],
            edns: Some(Edns::default()),
            ..Message::default()
        }
        .to_wire(512)
    }
}

// ---- clients ----------------------------------------------------------------

#[derive(Default)]
struct Stats {
    sent: u64,
    answered: u64,
    lost: u64,
    truncated: u64,
    rcodes: [u64; 16],
    /// Microseconds.
    latencies: Vec<u32>,
}

impl Stats {
    fn merge(&mut self, o: Stats) {
        self.sent += o.sent;
        self.answered += o.answered;
        self.lost += o.lost;
        self.truncated += o.truncated;
        for (a, b) in self.rcodes.iter_mut().zip(o.rcodes) {
            *a += b;
        }
        self.latencies.extend(o.latencies);
    }
}

/// Can a client bind any address in 127.0.0.0/8?
const OWN_LOOPBACK_ADDRS: bool = cfg!(target_os = "linux");

fn client_addr(i: usize, server: SocketAddr) -> SocketAddr {
    let ip = if OWN_LOOPBACK_ADDRS && server.ip().is_loopback() && server.is_ipv4() {
        IpAddr::V4(Ipv4Addr::new(127, 1, (i / 250) as u8, (i % 250 + 1) as u8))
    } else if server.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        "::".parse().unwrap()
    };
    SocketAddr::new(ip, 0)
}

async fn run_clients(o: &Opts, server: SocketAddr, queries: Arc<QueryGen>) -> Stats {
    eprintln!(
        "{} clients x {} q/s = {:.0} q/s for {} s ...",
        o.clients,
        o.rate,
        o.clients as f64 * o.rate,
        o.duration.as_secs_f64()
    );
    let start = tokio::time::Instant::now() + Duration::from_millis(200);
    let mut tasks = Vec::with_capacity(o.clients);
    for i in 0..o.clients {
        let socket = UdpSocket::bind(client_addr(i, server))
            .await
            .unwrap_or_else(|e| panic!("binding client {i}: {e}"));
        let queries = queries.clone();
        let period = Duration::from_secs_f64(1.0 / o.rate);
        // Spread the clients' first queries over one period.
        let first = start + period.mul_f64(i as f64 / o.clients as f64);
        let (duration, timeout) = (o.duration, o.timeout);
        tasks.push(tokio::spawn(async move {
            client(socket, server, queries, first, period, duration, timeout).await
        }));
    }
    let mut total = Stats::default();
    for t in tasks {
        total.merge(t.await.unwrap());
    }
    total
}

async fn client(
    socket: UdpSocket,
    server: SocketAddr,
    queries: Arc<QueryGen>,
    first: tokio::time::Instant,
    period: Duration,
    duration: Duration,
    timeout: Duration,
) -> Stats {
    let mut stats = Stats::default();
    let mut outstanding: HashMap<u16, Instant> = HashMap::new();
    let mut ticker = tokio::time::interval_at(first, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let stop_sending = first + duration;
    let mut next_id: u16 = rand::random();
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            t = ticker.tick(), if t_before(stop_sending) => {
                let _ = t;
                let now = Instant::now();
                outstanding.retain(|_, sent| {
                    let alive = now.duration_since(*sent) < timeout;
                    if !alive { stats.lost += 1; }
                    alive
                });
                next_id = next_id.wrapping_add(1);
                let q = queries.next(next_id);
                if socket.send_to(&q, server).await.is_ok() {
                    stats.sent += 1;
                    outstanding.insert(next_id, now);
                }
            }
            r = socket.recv_from(&mut buf) => {
                let Ok((n, _)) = r else { continue };
                if n < 12 { continue }
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                if let Some(sent) = outstanding.remove(&id) {
                    stats.answered += 1;
                    stats.latencies.push(sent.elapsed().as_micros().min(u32::MAX as u128) as u32);
                    stats.rcodes[(buf[3] & 0x0f) as usize] += 1;
                    if buf[2] & 0x02 != 0 { stats.truncated += 1; }
                }
            }
            _ = tokio::time::sleep_until(stop_sending + timeout), if !t_before(stop_sending) => break,
        }
        if !t_before(stop_sending) && outstanding.is_empty() {
            break;
        }
    }
    stats.lost += outstanding.len() as u64;
    stats
}

fn t_before(t: tokio::time::Instant) -> bool {
    tokio::time::Instant::now() < t
}

// ---- report -------------------------------------------------------------------

fn report(o: &Opts, s: &Stats, sim: Option<&Sim>) {
    let mut lat = s.latencies.clone();
    lat.sort_unstable();
    let pct = |p: f64| -> f64 {
        if lat.is_empty() {
            return 0.0;
        }
        let i = ((lat.len() as f64 * p).ceil() as usize).clamp(1, lat.len()) - 1;
        lat[i] as f64 / 1000.0
    };
    let secs = o.duration.as_secs_f64();
    println!("sent        {} ({:.0} q/s)", s.sent, s.sent as f64 / secs);
    println!(
        "answered    {} ({:.3}%), lost {}, truncated {}",
        s.answered,
        100.0 * s.answered as f64 / s.sent.max(1) as f64,
        s.lost,
        s.truncated
    );
    let names = [
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
    ];
    let rcodes: Vec<String> = s
        .rcodes
        .iter()
        .enumerate()
        .filter(|(_, n)| **n > 0)
        .map(|(i, n)| format!("{} {n}", names.get(i).copied().unwrap_or("other")))
        .collect();
    println!("rcodes      {}", rcodes.join(", "));
    println!(
        "latency ms  p50 {:.2}  p90 {:.2}  p99 {:.2}  p99.9 {:.2}  max {:.2}",
        pct(0.5),
        pct(0.9),
        pct(0.99),
        pct(0.999),
        pct(1.0)
    );
    if let Some(sim) = sim {
        let upstream = sim.net.queries_sent();
        println!(
            "upstream    {upstream} queries ({:.3} per client query)",
            upstream as f64 / s.sent.max(1) as f64
        );
        let (c, i) = (sim.recursor.cache(), sim.recursor.infra_cache());
        println!(
            "cache       {} entries, {:.1} MiB; infra {} entries, {:.1} MiB",
            c.len(),
            c.bytes() as f64 / 1048576.0,
            i.len(),
            i.bytes() as f64 / 1048576.0
        );
        if o.dnssec {
            println!("signatures  {} verified", sim.recursor.signature_checks());
        }
    }
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let field = |k: &str| {
            status
                .lines()
                .find(|l| l.starts_with(k))
                .map(|l| l[k.len()..].trim().to_string())
                .unwrap_or_default()
        };
        println!(
            "memory      rss {}, peak {} (bench process, clients included)",
            field("VmRSS:"),
            field("VmHWM:")
        );
    } else if let Ok(out) = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
    {
        let rss = String::from_utf8_lossy(&out.stdout);
        println!(
            "memory      rss {} kB (bench process, clients included)",
            rss.trim()
        );
    }
}
