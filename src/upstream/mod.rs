//! Outgoing queries to authoritative servers, hardened against off-path
//! spoofing (cache poisoning):
//!
//! - query IDs come from a CSPRNG;
//! - every query uses a fresh socket on a random source port;
//! - query names use 0x20 case randomization, verified on the way back;
//! - a response must match server address, port, ID and question;
//! - a burst of mismatched packets, a 0x20 or cookie mismatch on an
//!   otherwise matching packet, or TC all move the query to TCP;
//! - DNS cookies (client side) are sent and checked.

pub mod net;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use rand::RngExt;
use thiserror::Error;
use tokio::time::{Instant, timeout, timeout_at};

use crate::server::acl::canonical;
use crate::wire::{
    DEFAULT_EDNS_UDP_SIZE, Edns, EdnsOption, Header, Message, Name, Question, Rcode,
};
use net::{Network, UdpChannel};

#[derive(Debug, Clone)]
pub struct UpstreamConfig {
    /// How long one UDP attempt waits for a matching response.
    pub udp_timeout: Duration,
    pub tcp_timeout: Duration,
    /// UDP attempts (each with a new socket, port and ID) before giving up.
    pub udp_attempts: usize,
    /// Mismatched packets tolerated in one attempt before switching to TCP.
    pub spoof_threshold: usize,
    pub udp_payload: u16,
    pub use_0x20: bool,
    pub use_cookies: bool,
    /// Upper bound on servers whose state (RTT, quirks, cookies) is kept.
    pub max_servers: usize,
}

impl Default for UpstreamConfig {
    fn default() -> UpstreamConfig {
        UpstreamConfig {
            udp_timeout: Duration::from_millis(1500),
            tcp_timeout: Duration::from_secs(4),
            udp_attempts: 2,
            spoof_threshold: 3,
            udp_payload: DEFAULT_EDNS_UDP_SIZE,
            use_0x20: true,
            use_cookies: true,
            max_servers: 10_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QueryOptions {
    pub dnssec_ok: bool,
}

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("timed out")]
    Timeout,
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("malformed or mismatched response")]
    BadResponse,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub message: Message,
    pub via_tcp: bool,
}

/// What the client knows about one server.
#[derive(Debug, Clone)]
struct ServerState {
    srtt: Option<Duration>,
    /// Server does not echo the query name's case: no 0x20 for it.
    no_0x20: bool,
    /// Server chokes on EDNS.
    no_edns: bool,
    client_cookie: [u8; 8],
    server_cookie: Option<Box<[u8]>>,
    last_used: Instant,
}

impl ServerState {
    fn new() -> ServerState {
        ServerState {
            srtt: None,
            no_0x20: false,
            no_edns: false,
            client_cookie: rand::rng().random(),
            server_cookie: None,
            last_used: Instant::now(),
        }
    }
}

const MAX_SRTT: Duration = Duration::from_secs(10);

/// A query prepared for sending.
struct Prepared {
    id: u16,
    question: Question,
    bytes: Vec<u8>,
    used_0x20: bool,
    client_cookie: Option<[u8; 8]>,
    expect_server_cookie: bool,
    edns: bool,
}

enum Check {
    Ok(Message),
    /// Not a response to this query: ignore it, but count it.
    Mismatch,
    /// Right server, port, ID and question, but the 0x20 case or the
    /// cookie is wrong: either a lucky spoof or a quirky server.
    Suspicious(Suspicion),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suspicion {
    Case,
    MissingCookie,
}

enum UdpOutcome {
    Answer(Message),
    Truncated,
    SpoofSuspected,
    Suspicious(Suspicion),
    Timeout,
}

pub struct UpstreamClient<N> {
    net: N,
    cfg: UpstreamConfig,
    servers: Mutex<HashMap<SocketAddr, ServerState>>,
}

impl<N: Network> UpstreamClient<N> {
    pub fn new(net: N, cfg: UpstreamConfig) -> UpstreamClient<N> {
        UpstreamClient {
            net,
            cfg,
            servers: Mutex::new(HashMap::new()),
        }
    }

    /// Smoothed round-trip time to `server`, if it has answered before.
    pub fn srtt(&self, server: SocketAddr) -> Option<Duration> {
        self.servers
            .lock()
            .expect("upstream state lock")
            .get(&server)
            .and_then(|s| s.srtt)
    }

    /// Mark `server` as slow or broken (it failed or answered uselessly),
    /// so selection prefers other servers.
    /// A penalised server ranks at least as badly as one that timed out.
    pub fn penalize(&self, server: SocketAddr) {
        self.with_state(server, |s| {
            let doubled = s.srtt.unwrap_or(Duration::ZERO) * 2;
            s.srtt = Some(doubled.max(self.cfg.udp_timeout).min(MAX_SRTT));
        });
    }

    fn with_state<T>(&self, server: SocketAddr, f: impl FnOnce(&mut ServerState) -> T) -> T {
        let mut map = self.servers.lock().expect("upstream state lock");
        if !map.contains_key(&server) && map.len() >= self.cfg.max_servers.max(1) {
            // Evict the least recently used server.
            if let Some(oldest) = map.iter().min_by_key(|(_, s)| s.last_used).map(|(k, _)| *k) {
                map.remove(&oldest);
            }
        }
        let state = map.entry(server).or_insert_with(ServerState::new);
        state.last_used = Instant::now();
        f(state)
    }

    /// Send `q` to `server` (iteratively: RD=0) and return the matching
    /// response.
    pub async fn query(
        &self,
        server: SocketAddr,
        q: &Question,
        opts: QueryOptions,
    ) -> Result<Response, UpstreamError> {
        let mut attempts = 0;
        let mut retried_cookie = false;
        let mut retried_edns = false;
        loop {
            let prepared = self.prepare(server, q, opts);
            let started = Instant::now();
            let outcome = self.udp_attempt(server, &prepared).await?;
            let msg = match outcome {
                UdpOutcome::Answer(msg) => msg,
                UdpOutcome::Timeout => {
                    self.with_state(server, |s| {
                        s.srtt = Some((s.srtt.unwrap_or(self.cfg.udp_timeout) * 2).min(MAX_SRTT));
                    });
                    attempts += 1;
                    if attempts >= self.cfg.udp_attempts.max(1) {
                        return Err(UpstreamError::Timeout);
                    }
                    continue;
                }
                UdpOutcome::Suspicious(why) => {
                    if why == Suspicion::MissingCookie {
                        self.note_suspicion(server, why);
                    }
                    // A wrong case over UDP proves nothing (it may be a
                    // spoof); the TCP answer decides.
                    return self.tcp(server, &prepared).await;
                }
                UdpOutcome::Truncated | UdpOutcome::SpoofSuspected => {
                    return self.tcp(server, &prepared).await;
                }
            };
            self.record_rtt(server, started.elapsed());
            self.learn_cookie(server, &prepared, &msg);

            if msg.rcode() == Rcode::BADCOOKIE && !retried_cookie {
                // We now hold a fresh server cookie: try once more.
                retried_cookie = true;
                continue;
            }
            if msg.rcode() == Rcode::FORMERR && prepared.edns && msg.edns.is_none() && !retried_edns
            {
                self.with_state(server, |s| s.no_edns = true);
                retried_edns = true;
                continue;
            }
            return Ok(Response {
                message: msg,
                via_tcp: false,
            });
        }
    }

    fn prepare(&self, server: SocketAddr, q: &Question, opts: QueryOptions) -> Prepared {
        let mut rng = rand::rng();
        let id: u16 = rng.random();
        let (no_0x20, no_edns, client_cookie, server_cookie) = self.with_state(server, |s| {
            (
                s.no_0x20,
                s.no_edns,
                s.client_cookie,
                s.server_cookie.clone(),
            )
        });
        let used_0x20 = self.cfg.use_0x20 && !no_0x20;
        let name: Name = if used_0x20 {
            q.name.randomize_case(&mut rng)
        } else {
            q.name.clone()
        };
        let question = Question {
            name,
            qtype: q.qtype,
            qclass: q.qclass,
        };
        let use_cookie = self.cfg.use_cookies && !no_edns;
        let edns = (!no_edns).then(|| Edns {
            udp_size: self.cfg.udp_payload,
            dnssec_ok: opts.dnssec_ok,
            options: if use_cookie {
                let mut data = client_cookie.to_vec();
                if let Some(sc) = &server_cookie {
                    data.extend_from_slice(sc);
                }
                vec![EdnsOption {
                    code: EdnsOption::COOKIE,
                    data: data.into(),
                }]
            } else {
                Vec::new()
            },
            ..Edns::default()
        });
        let msg = Message {
            header: Header {
                id,
                ..Header::default()
            },
            questions: vec![question.clone()],
            edns: edns.clone(),
            ..Message::default()
        };
        Prepared {
            id,
            question,
            bytes: msg.to_wire(512),
            used_0x20,
            client_cookie: use_cookie.then_some(client_cookie),
            expect_server_cookie: use_cookie && server_cookie.is_some(),
            edns: edns.is_some(),
        }
    }

    /// Bind a socket on a random unprivileged port.
    async fn bind(&self, server: SocketAddr) -> io::Result<N::Udp> {
        let mut last_err = None;
        for _ in 0..16 {
            let port: u16 = rand::rng().random_range(1024..=65535);
            match self.net.bind_udp(port, server).await {
                Ok(sock) => return Ok(sock),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::ErrorKind::AddrInUse.into()))
    }

    async fn udp_attempt(
        &self,
        server: SocketAddr,
        p: &Prepared,
    ) -> Result<UdpOutcome, UpstreamError> {
        let mut sock = self.bind(server).await?;
        sock.send(&p.bytes).await?;
        let deadline = Instant::now() + self.cfg.udp_timeout;
        let mut mismatches = 0;
        loop {
            let (pkt, from) = match timeout_at(deadline, sock.recv()).await {
                Err(_) => return Ok(UdpOutcome::Timeout),
                Ok(Err(e)) => return Err(e.into()),
                Ok(Ok(r)) => r,
            };
            let same_source =
                canonical(from.ip()) == canonical(server.ip()) && from.port() == server.port();
            let check = if same_source {
                check(p, &pkt, true)
            } else {
                Check::Mismatch
            };
            match check {
                Check::Ok(msg) if msg.header.tc => return Ok(UdpOutcome::Truncated),
                Check::Ok(msg) => return Ok(UdpOutcome::Answer(msg)),
                Check::Suspicious(why) => return Ok(UdpOutcome::Suspicious(why)),
                Check::Mismatch => {
                    mismatches += 1;
                    if mismatches >= self.cfg.spoof_threshold.max(1) {
                        tracing::info!(%server, "possible spoofing attempt, retrying over TCP");
                        return Ok(UdpOutcome::SpoofSuspected);
                    }
                }
            }
        }
    }

    async fn tcp(&self, server: SocketAddr, p: &Prepared) -> Result<Response, UpstreamError> {
        let started = Instant::now();
        let raw = timeout(
            self.cfg.tcp_timeout,
            self.net.tcp_exchange(server, &p.bytes),
        )
        .await
        .map_err(|_| UpstreamError::Timeout)??;
        // TCP can't be spoofed off-path: case and cookie quirks are
        // tolerated here, and recorded.
        let msg = match check(p, &raw, false) {
            Check::Ok(msg) => msg,
            Check::Suspicious(why) => {
                self.note_suspicion(server, why);
                Message::parse(&raw).map_err(|_| UpstreamError::BadResponse)?
            }
            Check::Mismatch => return Err(UpstreamError::BadResponse),
        };
        self.record_rtt(server, started.elapsed());
        self.learn_cookie(server, p, &msg);
        Ok(Response {
            message: msg,
            via_tcp: true,
        })
    }

    fn record_rtt(&self, server: SocketAddr, sample: Duration) {
        self.with_state(server, |s| {
            s.srtt = Some(match s.srtt {
                None => sample,
                Some(srtt) => (srtt * 7 + sample) / 8,
            });
        });
    }

    fn learn_cookie(&self, server: SocketAddr, p: &Prepared, msg: &Message) {
        if p.client_cookie.is_none() {
            return;
        }
        let cookie = msg.edns.as_ref().and_then(|e| e.option(EdnsOption::COOKIE));
        if let Some(c) = cookie.filter(|c| (16..=40).contains(&c.len())) {
            self.with_state(server, |s| s.server_cookie = Some(c[8..].into()));
        }
    }

    fn note_suspicion(&self, server: SocketAddr, why: Suspicion) {
        self.with_state(server, |s| match why {
            // Only called for TCP answers, which can't be spoofed off-path.
            Suspicion::Case => {
                if !s.no_0x20 {
                    tracing::debug!(%server, "server does not preserve case, disabling 0x20");
                }
                s.no_0x20 = true;
            }
            // Re-learn the cookie from scratch next time.
            Suspicion::MissingCookie => s.server_cookie = None,
        });
    }
}

/// Does `raw` answer the prepared query? `strict` (UDP) also demands the
/// exact 0x20 case and the expected cookie.
fn check(p: &Prepared, raw: &[u8], strict: bool) -> Check {
    let Ok(msg) = Message::parse(raw) else {
        return Check::Mismatch;
    };
    if !msg.header.qr || msg.header.id != p.id {
        return Check::Mismatch;
    }
    let Some(q) = msg.question() else {
        return Check::Mismatch;
    };
    if q.qtype != p.question.qtype || q.qclass != p.question.qclass || q.name != p.question.name {
        return Check::Mismatch;
    }
    if let Some(ours) = p.client_cookie {
        match msg.edns.as_ref().and_then(|e| e.option(EdnsOption::COOKIE)) {
            // A cookie that isn't ours: not an answer to our query.
            Some(c) if c.len() < 8 || c[..8] != ours => return Check::Mismatch,
            None if p.expect_server_cookie && strict => {
                return Check::Suspicious(Suspicion::MissingCookie);
            }
            _ => {}
        }
    }
    if p.used_0x20 && !q.name.eq_exact(&p.question.name) {
        return Check::Suspicious(Suspicion::Case);
    }
    Check::Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{Behavior, Proto, SimNetwork, SimPacket, answer, reply_to};
    use crate::wire::{Class, RData, RType, Record};
    use std::collections::HashSet;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SERVER: &str = "192.0.2.53:53";

    fn server() -> SocketAddr {
        SERVER.parse().unwrap()
    }

    fn q(name: &str) -> Question {
        Question {
            name: name.parse().unwrap(),
            qtype: RType::A,
            qclass: Class::IN,
        }
    }

    fn a_record(query: &Message, last: u8) -> Record {
        Record {
            name: query.questions[0].name.clone(),
            class: Class::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(198, 51, 100, last)),
        }
    }

    fn good(query: &Message) -> Message {
        answer(query, vec![a_record(query, 1)])
    }

    fn client(net: &SimNetwork) -> UpstreamClient<SimNetwork> {
        UpstreamClient::new(net.clone(), UpstreamConfig::default())
    }

    fn first_a(resp: &Response) -> RData {
        resp.message.answers[0].rdata.clone()
    }

    #[tokio::test(start_paused = true)]
    async fn plain_answer() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| Behavior::Reply(good(m)));
        let c = client(&net);
        let r = c
            .query(server(), &q("www.example.com"), QueryOptions::default())
            .await
            .unwrap();
        assert!(!r.via_tcp);
        assert_eq!(first_a(&r), RData::A(Ipv4Addr::new(198, 51, 100, 1)));
        let sent = &net.log()[0].query;
        assert!(!sent.header.rd, "iterative queries");
        assert_eq!(sent.edns.as_ref().unwrap().udp_size, 1232);
        assert!(c.srtt(server()).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn spoof_ids_and_ports_are_random() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| Behavior::Reply(good(m)));
        let c = client(&net);
        for _ in 0..200 {
            c.query(server(), &q("example.com"), QueryOptions::default())
                .await
                .unwrap();
        }
        let log = net.log();
        let ids: Vec<u16> = log.iter().map(|s| s.query.header.id).collect();
        let ports: Vec<u16> = log.iter().map(|s| s.local_port).collect();
        // 200 draws from 65536 values: a handful of collisions at most.
        assert!(ids.iter().collect::<HashSet<_>>().len() >= 190);
        assert!(ports.iter().collect::<HashSet<_>>().len() >= 190);
        assert!(ports.iter().all(|&p| p >= 1024));
        let sequential = |v: &[u16]| {
            v.windows(2)
                .filter(|w| w[1] == w[0].wrapping_add(1))
                .count()
        };
        assert!(sequential(&ids) < 3 && sequential(&ports) < 3);
    }

    #[tokio::test(start_paused = true)]
    async fn spoof_query_names_use_0x20() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| Behavior::Reply(good(m)));
        let c = client(&net);
        let name: Name = "www.example-domain.com".parse().unwrap();
        for _ in 0..10 {
            c.query(
                server(),
                &q("www.example-domain.com"),
                QueryOptions::default(),
            )
            .await
            .unwrap();
        }
        let variants: HashSet<String> = net
            .log()
            .iter()
            .map(|s| s.query.questions[0].name.to_string())
            .collect();
        assert!(variants.len() > 5, "case varies per query");
        assert!(net.log().iter().all(|s| s.query.questions[0].name == name));
    }

    #[tokio::test(start_paused = true)]
    async fn spoof_mismatched_packets_are_ignored() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| {
            let real = good(m);
            let mut wrong_id = real.clone();
            wrong_id.header.id ^= 1;
            let mut wrong_q = real.clone();
            wrong_q.questions[0].name = "evil.example".parse().unwrap();
            let mut not_response = real.clone();
            not_response.header.qr = false;
            let poison = |mut msg: Message| {
                msg.answers = vec![Record {
                    rdata: RData::A(Ipv4Addr::new(6, 6, 6, 6)),
                    ..msg.answers[0].clone()
                }];
                msg.to_wire(512)
            };
            Behavior::Packets(vec![
                SimPacket::new(poison(wrong_id)),
                SimPacket::new(poison(wrong_q)),
                // The real answer arrives later.
                SimPacket::new(real.to_wire(512)).after(Duration::from_millis(50)),
                SimPacket::new(poison(not_response)).after(Duration::from_millis(60)),
            ])
        });
        let c = client(&net);
        let r = c
            .query(server(), &q("www.example.com"), QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(first_a(&r), RData::A(Ipv4Addr::new(198, 51, 100, 1)));
        assert!(!r.via_tcp, "two mismatches stay under the threshold");
    }

    #[tokio::test(start_paused = true)]
    async fn spoof_wrong_source_address_or_port_is_ignored() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| {
            let mut poisoned = good(m);
            poisoned.answers[0].rdata = RData::A(Ipv4Addr::new(6, 6, 6, 6));
            Behavior::Packets(vec![
                SimPacket::new(poisoned.to_wire(512)).from("192.0.2.54:53".parse().unwrap()),
                SimPacket::new(poisoned.to_wire(512)).from("192.0.2.53:5353".parse().unwrap()),
                SimPacket::new(good(m).to_wire(512)).after(Duration::from_millis(10)),
            ])
        });
        let r = client(&net)
            .query(server(), &q("a.example"), QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(first_a(&r), RData::A(Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[tokio::test(start_paused = true)]
    async fn spoof_burst_moves_query_to_tcp() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, proto| {
            if proto == Proto::Tcp {
                return Behavior::Reply(good(m));
            }
            let mut packets = Vec::new();
            for i in 0..5u16 {
                let mut forged = good(m);
                forged.header.id = m.header.id.wrapping_add(i + 1);
                forged.answers[0].rdata = RData::A(Ipv4Addr::new(6, 6, 6, 6));
                packets.push(SimPacket::new(forged.to_wire(512)));
            }
            // The real answer would come too late.
            packets.push(SimPacket::new(good(m).to_wire(512)).after(Duration::from_millis(100)));
            Behavior::Packets(packets)
        });
        let r = client(&net)
            .query(server(), &q("bank.example"), QueryOptions::default())
            .await
            .unwrap();
        assert!(r.via_tcp);
        assert_eq!(first_a(&r), RData::A(Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[tokio::test(start_paused = true)]
    async fn spoof_wrong_case_retries_over_tcp() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, proto| {
            let mut forged = good(m);
            if proto == Proto::Udp {
                // A spoofer that guessed ID and port but not the case.
                forged.questions[0].name = forged.questions[0].name.to_lowercase();
                forged.answers[0].rdata = RData::A(Ipv4Addr::new(6, 6, 6, 6));
            }
            Behavior::Reply(forged)
        });
        let c = client(&net);
        // A name with letters so the random case almost surely differs.
        for _ in 0..3 {
            let r = c
                .query(
                    server(),
                    &q("www.example-domain.com"),
                    QueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(r.via_tcp);
            assert_eq!(first_a(&r), RData::A(Ipv4Addr::new(198, 51, 100, 1)));
        }
        // The TCP answers had the right case: a spoofer can't switch 0x20 off.
        assert!(net.log().iter().filter(|s| s.proto == Proto::Udp).all(|s| {
            let name = &s.query.questions[0].name;
            !name.eq_exact(&name.to_lowercase())
        }));
    }

    #[tokio::test(start_paused = true)]
    async fn case_insensitive_server_loses_0x20() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| {
            // A server that lowercases every name it echoes.
            let mut r = good(m);
            r.questions[0].name = r.questions[0].name.to_lowercase();
            Behavior::Reply(r)
        });
        let c = client(&net);
        let name = "www.example-domain.com";
        assert!(
            c.query(server(), &q(name), QueryOptions::default())
                .await
                .unwrap()
                .via_tcp
        );
        net.clear_log();
        let r = c
            .query(server(), &q(name), QueryOptions::default())
            .await
            .unwrap();
        assert!(
            !r.via_tcp,
            "plain UDP once the server is known not to preserve case"
        );
        assert!(
            net.log()[0].query.questions[0]
                .name
                .eq_exact(&name.parse().unwrap())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn truncated_answer_retries_over_tcp() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, proto| {
            let mut r = good(m);
            if proto == Proto::Udp {
                r.header.tc = true;
                r.answers.clear();
            }
            Behavior::Reply(r)
        });
        let r = client(&net)
            .query(server(), &q("big.example"), QueryOptions::default())
            .await
            .unwrap();
        assert!(r.via_tcp);
        assert_eq!(r.message.answers.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn timeouts_are_bounded() {
        let net = SimNetwork::new();
        net.add_server(server(), |_, _| Behavior::Silent);
        let c = client(&net);
        let started = Instant::now();
        let err = c
            .query(server(), &q("slow.example"), QueryOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout));
        assert_eq!(net.queries_to(server()), 2, "udp_attempts");
        assert_eq!(started.elapsed(), Duration::from_millis(3000));
        assert!(
            c.srtt(server()).unwrap() >= Duration::from_secs(3),
            "penalised"
        );

        // TCP is bounded as well.
        net.add_server(server(), |m, proto| match proto {
            Proto::Udp => {
                let mut r = good(m);
                r.header.tc = true;
                Behavior::Reply(r)
            }
            Proto::Tcp => Behavior::Silent,
        });
        let err = c
            .query(server(), &q("slow.example"), QueryOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout));
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_one_timeout_succeeds() {
        let net = SimNetwork::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = calls.clone();
        net.add_server(server(), move |m, _| {
            if calls2.fetch_add(1, Ordering::SeqCst) == 0 {
                Behavior::Silent
            } else {
                Behavior::Reply(good(m))
            }
        });
        let r = client(&net)
            .query(server(), &q("a.example"), QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(r.message.answers.len(), 1);
        let log = net.log();
        assert_ne!(
            log[0].query.header.id, log[1].query.header.id,
            "new ID per attempt"
        );
        assert_ne!(log[0].local_port, log[1].local_port, "new port per attempt");
    }

    /// A server that hands out a fixed server cookie and checks it.
    fn cookie_server(m: &Message, _: Proto) -> Behavior {
        let client_cookie = m
            .edns
            .as_ref()
            .and_then(|e| e.option(EdnsOption::COOKIE))
            .unwrap()[..8]
            .to_vec();
        let mut r = good(m);
        let mut data = client_cookie;
        data.extend_from_slice(&[0xaa; 16]);
        r.edns.as_mut().unwrap().options.push(EdnsOption {
            code: EdnsOption::COOKIE,
            data: data.into(),
        });
        Behavior::Reply(r)
    }

    #[tokio::test(start_paused = true)]
    async fn client_cookies_are_sent_and_remembered() {
        let net = SimNetwork::new();
        net.add_server(server(), cookie_server);
        let c = client(&net);
        c.query(server(), &q("a.example"), QueryOptions::default())
            .await
            .unwrap();
        c.query(server(), &q("b.example"), QueryOptions::default())
            .await
            .unwrap();
        let log = net.log();
        let cookie = |i: usize| {
            log[i]
                .query
                .edns
                .as_ref()
                .unwrap()
                .option(EdnsOption::COOKIE)
                .unwrap()
                .to_vec()
        };
        assert_eq!(cookie(0).len(), 8, "first contact: client cookie only");
        assert_eq!(cookie(1).len(), 24);
        assert_eq!(
            cookie(0)[..],
            cookie(1)[..8],
            "stable client cookie per server"
        );
        assert_eq!(cookie(1)[8..], [0xaa; 16]);
    }

    #[tokio::test(start_paused = true)]
    async fn spoof_foreign_client_cookie_is_ignored() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| {
            let mut forged = good(m);
            forged.answers[0].rdata = RData::A(Ipv4Addr::new(6, 6, 6, 6));
            forged.edns.as_mut().unwrap().options.push(EdnsOption {
                code: EdnsOption::COOKIE,
                data: vec![0x11; 24].into(),
            });
            Behavior::Packets(vec![
                SimPacket::new(forged.to_wire(512)),
                SimPacket::new(good(m).to_wire(512)).after(Duration::from_millis(5)),
            ])
        });
        let r = client(&net)
            .query(server(), &q("a.example"), QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(first_a(&r), RData::A(Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[tokio::test(start_paused = true)]
    async fn spoof_missing_cookie_from_cookie_server_goes_to_tcp() {
        let net = SimNetwork::new();
        net.add_server(server(), cookie_server);
        let c = client(&net);
        c.query(server(), &q("a.example"), QueryOptions::default())
            .await
            .unwrap();
        // Now a forged answer without the cookie races the real one.
        net.add_server(server(), |m, proto| match proto {
            Proto::Udp => {
                let mut forged = good(m);
                forged.questions[0].name = m.questions[0].name.clone();
                forged.answers[0].rdata = RData::A(Ipv4Addr::new(6, 6, 6, 6));
                Behavior::Reply(forged)
            }
            Proto::Tcp => cookie_server(m, proto),
        });
        let r = c
            .query(server(), &q("a.example"), QueryOptions::default())
            .await
            .unwrap();
        assert!(r.via_tcp);
        assert_eq!(first_a(&r), RData::A(Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[tokio::test(start_paused = true)]
    async fn badcookie_retries_once() {
        let net = SimNetwork::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = calls.clone();
        net.add_server(server(), move |m, p| {
            let Behavior::Reply(mut r) = cookie_server(m, p) else {
                unreachable!()
            };
            if calls2.fetch_add(1, Ordering::SeqCst) == 0 {
                r.answers.clear();
                r.set_rcode(Rcode::BADCOOKIE);
            }
            Behavior::Reply(r)
        });
        let r = client(&net)
            .query(server(), &q("a.example"), QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(r.message.rcode(), Rcode::NOERROR);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn edns_formerr_falls_back_to_plain_dns() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| {
            if m.edns.is_some() {
                let mut r = reply_to(m);
                r.edns = None;
                r.header.rcode = 1;
                Behavior::Reply(r)
            } else {
                Behavior::Reply(good(m))
            }
        });
        let c = client(&net);
        let r = c
            .query(server(), &q("old.example"), QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(r.message.answers.len(), 1);
        net.clear_log();
        c.query(server(), &q("old.example"), QueryOptions::default())
            .await
            .unwrap();
        assert_eq!(net.log().len(), 1, "remembered: no EDNS attempt first");
        assert!(net.log()[0].query.edns.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn random_port_retries_when_in_use() {
        let net = SimNetwork::new();
        net.add_server(server(), |m, _| Behavior::Reply(good(m)));
        // Occupy most of the port space: the client must keep trying.
        for port in 1024..=60000 {
            net.occupy_port(port);
        }
        let c = client(&net);
        let mut ok = 0;
        for _ in 0..20 {
            ok += c
                .query(server(), &q("a.example"), QueryOptions::default())
                .await
                .is_ok() as usize;
        }
        assert!(ok >= 10, "{ok} of 20 found a free port");
        assert!(net.log().iter().all(|s| s.local_port > 60000));
    }

    #[tokio::test(start_paused = true)]
    async fn server_state_is_bounded() {
        let net = SimNetwork::new();
        let c = UpstreamClient::new(
            net.clone(),
            UpstreamConfig {
                max_servers: 4,
                ..UpstreamConfig::default()
            },
        );
        for i in 0..10u8 {
            let addr: SocketAddr = format!("192.0.2.{}:53", i + 1).parse().unwrap();
            net.add_server(addr, |m, _| Behavior::Reply(good(m)));
            c.query(addr, &q("a.example"), QueryOptions::default())
                .await
                .unwrap();
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert!(c.servers.lock().unwrap().len() <= 4);
    }
}
