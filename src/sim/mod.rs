//! A simulated network of DNS servers for tests.
//!
//! Servers are closures from a query to a [`Behavior`]. Behaviors can be
//! hostile: spoofed source addresses, wrong IDs, extra packets, delays and
//! silence. Every query sent is logged for assertions. Use with paused
//! tokio time (`#[tokio::test(start_paused = true)]`) to make timeouts
//! instant and deterministic.

mod sign;
mod zone;

pub use sign::{DenialKind, SignOptions, Signed, SigningKey, make_rrsig};
pub use zone::{Zone, parse_records};

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::sync::MutexExt;
use crate::upstream::net::{Network, UdpChannel};
use crate::wire::{DEFAULT_EDNS_UDP_SIZE, Header, Message, Record};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

/// One datagram a simulated server (or attacker) sends back.
#[derive(Debug, Clone)]
pub struct SimPacket {
    /// Source address; `None` means the server's own address.
    pub from: Option<SocketAddr>,
    pub delay: Duration,
    pub bytes: Vec<u8>,
}

impl SimPacket {
    pub fn new(bytes: Vec<u8>) -> SimPacket {
        SimPacket {
            from: None,
            delay: Duration::ZERO,
            bytes,
        }
    }

    pub fn from(mut self, addr: SocketAddr) -> SimPacket {
        self.from = Some(addr);
        self
    }

    pub fn after(mut self, delay: Duration) -> SimPacket {
        self.delay = delay;
        self
    }
}

/// What a simulated server does with a query.
pub enum Behavior {
    /// Answer with this message (serialized under the query's UDP size
    /// limit over UDP, truncating like a real server).
    Reply(Message),
    /// Send exactly these packets (over TCP, the first one is the answer).
    Packets(Vec<SimPacket>),
    /// Never answer.
    Silent,
}

pub type ServerFn = Arc<dyn Fn(&Message, Proto) -> Behavior + Send + Sync>;

/// A query that reached a simulated server.
#[derive(Debug, Clone)]
pub struct Sent {
    pub server: SocketAddr,
    pub proto: Proto,
    /// The client's source port (0 for TCP).
    pub local_port: u16,
    pub query: Message,
}

struct State {
    servers: HashMap<SocketAddr, ServerFn>,
    log: Vec<Sent>,
    logging: bool,
    queries: u64,
    latency: Duration,
    bound: HashSet<u16>,
}

impl Default for State {
    fn default() -> State {
        State {
            servers: HashMap::new(),
            log: Vec::new(),
            logging: true,
            queries: 0,
            latency: Duration::ZERO,
            bound: HashSet::new(),
        }
    }
}

#[derive(Clone, Default)]
pub struct SimNetwork {
    state: Arc<Mutex<State>>,
}

impl SimNetwork {
    pub fn new() -> SimNetwork {
        SimNetwork::default()
    }

    pub fn add_server<F>(&self, addr: SocketAddr, f: F)
    where
        F: Fn(&Message, Proto) -> Behavior + Send + Sync + 'static,
    {
        self.state.locked().servers.insert(addr, Arc::new(f));
    }

    pub fn log(&self) -> Vec<Sent> {
        self.state.locked().log.clone()
    }

    pub fn queries_to(&self, addr: SocketAddr) -> usize {
        self.state
            .locked()
            .log
            .iter()
            .filter(|s| s.server == addr)
            .count()
    }

    pub fn clear_log(&self) {
        self.state.locked().log.clear();
    }

    /// Stop (or resume) logging queries, for long runs such as load tests
    /// where the log would grow without bound. They are still counted.
    pub fn set_logging(&self, on: bool) {
        self.state.locked().logging = on;
    }

    /// Queries that reached any simulated server, logged or not.
    pub fn queries_sent(&self) -> u64 {
        self.state.locked().queries
    }

    /// Delay every `Behavior::Reply` by `latency`, like a network round
    /// trip. Explicit `Packets` keep their own delays.
    pub fn set_latency(&self, latency: Duration) {
        self.state.locked().latency = latency;
    }

    fn latency(&self) -> Duration {
        self.state.locked().latency
    }

    /// Mark a local port as taken, as if another process held it.
    pub fn occupy_port(&self, port: u16) {
        self.state.locked().bound.insert(port);
    }

    fn dispatch(
        &self,
        server: SocketAddr,
        proto: Proto,
        local_port: u16,
        raw: &[u8],
    ) -> Option<Behavior> {
        let query = Message::parse(raw).ok()?;
        let f = {
            let mut st = self.state.locked();
            st.queries += 1;
            if st.logging {
                st.log.push(Sent {
                    server,
                    proto,
                    local_port,
                    query: query.clone(),
                });
            }
            st.servers.get(&server)?.clone()
        };
        Some(f(&query, proto))
    }
}

/// UDP size limit a real server would apply to its answer.
fn udp_limit(query: &Message) -> usize {
    query.edns.as_ref().map_or(512, |e| {
        e.udp_size.clamp(512, DEFAULT_EDNS_UDP_SIZE) as usize
    })
}

pub struct SimUdp {
    net: SimNetwork,
    server: SocketAddr,
    local_port: u16,
    tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    rx: mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
}

impl Drop for SimUdp {
    fn drop(&mut self) {
        self.net.state.locked().bound.remove(&self.local_port);
    }
}

impl UdpChannel for SimUdp {
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let packets = match self
            .net
            .dispatch(self.server, Proto::Udp, self.local_port, data)
        {
            None | Some(Behavior::Silent) => return Ok(()),
            Some(Behavior::Reply(msg)) => {
                let limit = Message::parse(data).map_or(512, |q| udp_limit(&q));
                vec![SimPacket::new(msg.to_wire(limit)).after(self.net.latency())]
            }
            Some(Behavior::Packets(p)) => p,
        };
        for p in packets {
            let tx = self.tx.clone();
            let from = p.from.unwrap_or(self.server);
            tokio::spawn(async move {
                if !p.delay.is_zero() {
                    tokio::time::sleep(p.delay).await;
                }
                let _ = tx.send((p.bytes, from));
            });
        }
        Ok(())
    }

    async fn recv(&mut self) -> io::Result<(Vec<u8>, SocketAddr)> {
        match self.rx.recv().await {
            Some(p) => Ok(p),
            // Unreachable while we hold `tx`, but never resolve if it happens.
            None => std::future::pending().await,
        }
    }
}

impl Network for SimNetwork {
    type Udp = SimUdp;

    async fn bind_udp(&self, local_port: u16, server: SocketAddr) -> io::Result<SimUdp> {
        if !self.state.locked().bound.insert(local_port) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let (tx, rx) = mpsc::unbounded_channel();
        Ok(SimUdp {
            net: self.clone(),
            server,
            local_port,
            tx,
            rx,
        })
    }

    async fn tcp_exchange(&self, server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
        if !self.state.locked().servers.contains_key(&server) {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        match self.dispatch(server, Proto::Tcp, 0, query) {
            None | Some(Behavior::Silent) => std::future::pending().await,
            Some(Behavior::Reply(msg)) => {
                // A TCP exchange costs a handshake round trip on top.
                let latency = self.latency();
                if !latency.is_zero() {
                    tokio::time::sleep(latency * 2).await;
                }
                Ok(msg.to_wire(65535))
            }
            Some(Behavior::Packets(p)) => match p.into_iter().next() {
                Some(p) => {
                    tokio::time::sleep(p.delay).await;
                    Ok(p.bytes)
                }
                None => Err(io::ErrorKind::UnexpectedEof.into()),
            },
        }
    }
}

/// A response skeleton for `query`: same ID and question (case included),
/// QR and AA set, EDNS echoed.
pub fn reply_to(query: &Message) -> Message {
    Message {
        header: Header {
            id: query.header.id,
            qr: true,
            aa: true,
            opcode: query.header.opcode,
            ..Header::default()
        },
        questions: query.questions.clone(),
        edns: query.edns.as_ref().map(|_| crate::wire::Edns::default()),
        ..Message::default()
    }
}

/// [`reply_to`] with answer records.
pub fn answer(query: &Message, answers: Vec<Record>) -> Message {
    Message {
        answers,
        ..reply_to(query)
    }
}
