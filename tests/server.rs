//! End-to-end: real UDP and TCP listeners on localhost.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use dnsink::clock::SystemClock;
use dnsink::overrides::{Action, Override, OverrideSet};
use dnsink::server::acl::AccessList;
use dnsink::server::plain::Plain;
use dnsink::server::tcp::{self, TcpConfig};
use dnsink::server::udp::{self, UdpConfig};
use dnsink::server::{Handler, ServFail, ServerConfig};
use dnsink::wire::{Class, Header, Message, Name, Question, RData, RType, Rcode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

struct Server {
    udp: SocketAddr,
    tcp: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

async fn start(acl: AccessList, tcp_cfg: TcpConfig) -> Server {
    let overrides = OverrideSet::new(
        vec![Override {
            pattern: "*.lan".parse().unwrap(),
            action: Action::Records(vec![RData::A(Ipv4Addr::new(192, 168, 1, 7))]),
            ttl: None,
        }],
        5,
    )
    .unwrap();
    let handler = Arc::new(Handler::new(
        ServerConfig::default(),
        acl,
        Arc::new(overrides),
        ServFail,
        SystemClock::shared(),
    ));
    let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    Server {
        udp: udp_sock.local_addr().unwrap(),
        tcp: listener.local_addr().unwrap(),
        tasks: vec![
            tokio::spawn(udp::serve(udp_sock, handler.clone(), UdpConfig::default())),
            tokio::spawn(tcp::serve(listener, handler, tcp_cfg)),
        ],
    }
}

fn query(id: u16, name: &str) -> Vec<u8> {
    Message {
        header: Header {
            id,
            rd: true,
            ..Header::default()
        },
        questions: vec![Question {
            name: name.parse::<Name>().unwrap(),
            qtype: RType::A,
            qclass: Class::IN,
        }],
        ..Message::default()
    }
    .to_wire(512)
}

async fn udp_ask(server: SocketAddr, q: &[u8]) -> Message {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(q, server).await.unwrap();
    let mut buf = [0u8; 2048];
    let (len, _) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("udp response")
        .unwrap();
    Message::parse(&buf[..len]).unwrap()
}

async fn tcp_send(stream: &mut TcpStream, q: &[u8]) {
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(q);
    stream.write_all(&framed).await.unwrap();
}

async fn tcp_recv(stream: &mut TcpStream) -> Message {
    let len = timeout(Duration::from_secs(2), stream.read_u16())
        .await
        .unwrap()
        .unwrap();
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).await.unwrap();
    Message::parse(&buf).unwrap()
}

#[tokio::test]
async fn udp_override_and_servfail() {
    let s = start(AccessList::default(), TcpConfig::default()).await;
    let r = udp_ask(s.udp, &query(1, "nas.lan")).await;
    assert_eq!(r.header.id, 1);
    assert_eq!(r.rcode(), Rcode::NOERROR);
    assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(192, 168, 1, 7)));
    let r = udp_ask(s.udp, &query(2, "example.com")).await;
    assert_eq!(r.rcode(), Rcode::SERVFAIL);
}

#[tokio::test]
async fn tcp_pipelined_queries() {
    let s = start(AccessList::default(), TcpConfig::default()).await;
    let mut stream = TcpStream::connect(s.tcp).await.unwrap();
    // Several queries back to back in one write burst.
    for id in 1..=5 {
        tcp_send(&mut stream, &query(id, &format!("h{id}.lan"))).await;
    }
    let mut ids = Vec::new();
    for _ in 1..=5 {
        let r = tcp_recv(&mut stream).await;
        assert_eq!(r.rcode(), Rcode::NOERROR);
        ids.push(r.header.id);
    }
    ids.sort();
    assert_eq!(ids, [1, 2, 3, 4, 5]);
}

#[tokio::test]
async fn amplification_outsiders_are_refused() {
    // An allow-list without loopback: localhost is an outsider here.
    let acl = AccessList::new(["192.168.0.0/16".parse().unwrap()]);
    let s = start(acl, TcpConfig::default()).await;
    let r = udp_ask(s.udp, &query(7, "nas.lan")).await;
    assert_eq!(r.rcode(), Rcode::REFUSED);
    assert!(r.answers.is_empty());
    let mut stream = TcpStream::connect(s.tcp).await.unwrap();
    tcp_send(&mut stream, &query(8, "nas.lan")).await;
    assert_eq!(tcp_recv(&mut stream).await.rcode(), Rcode::REFUSED);
}

#[tokio::test]
async fn hostile_tcp_idle_connection_is_closed() {
    let cfg = TcpConfig {
        idle_timeout: Duration::from_millis(200),
        ..TcpConfig::default()
    };
    let s = start(AccessList::default(), cfg).await;
    let mut stream = TcpStream::connect(s.tcp).await.unwrap();
    // Send half a length prefix and stall (slowloris).
    stream.write_all(&[0]).await.unwrap();
    let mut buf = [0u8; 1];
    let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("server closes the connection")
        .unwrap_or(0);
    assert_eq!(n, 0);
}

#[tokio::test]
async fn hostile_tcp_per_client_connection_cap() {
    let cfg = TcpConfig {
        max_connections_per_client: 2,
        ..TcpConfig::default()
    };
    let s = start(AccessList::default(), cfg).await;
    let mut a = TcpStream::connect(s.tcp).await.unwrap();
    let mut b = TcpStream::connect(s.tcp).await.unwrap();
    tcp_send(&mut a, &query(1, "a.lan")).await;
    tcp_send(&mut b, &query(2, "b.lan")).await;
    tcp_recv(&mut a).await;
    tcp_recv(&mut b).await;
    // The third connection is accepted by the kernel but closed at once.
    let mut c = TcpStream::connect(s.tcp).await.unwrap();
    tcp_send(&mut c, &query(3, "c.lan")).await;
    let mut buf = [0u8; 2];
    let n = timeout(Duration::from_secs(2), c.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "third connection gets no answer");
    // Closing one frees a slot.
    drop(a);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut d = TcpStream::connect(s.tcp).await.unwrap();
    tcp_send(&mut d, &query(4, "d.lan")).await;
    assert_eq!(tcp_recv(&mut d).await.header.id, 4);
}

/// Never answers: every query waits upstream until the client gives up,
/// like a random-subdomain flood into a zone with silent nameservers.
struct Stall;

impl dnsink::server::Resolver for Stall {
    async fn resolve(
        &self,
        _: &Question,
        _: dnsink::server::ResolveOptions,
    ) -> dnsink::server::Resolution {
        std::future::pending().await
    }
}

#[tokio::test]
async fn hostile_slow_queries_from_one_client_dont_starve_the_others() {
    let overrides = OverrideSet::new(
        vec![Override {
            pattern: "*.lan".parse().unwrap(),
            action: Action::Records(vec![RData::A(Ipv4Addr::new(192, 168, 1, 7))]),
            ttl: None,
        }],
        5,
    )
    .unwrap();
    let handler = Arc::new(Handler::new(
        ServerConfig::default(),
        AccessList::default(),
        Arc::new(overrides),
        Stall,
        SystemClock::shared(),
    ));
    // Dual-stack, so 127.0.0.1 and ::1 are two clients: only Linux assigns
    // all of 127.0.0.0/8 to loopback.
    let sock = Arc::new(UdpSocket::bind("[::]:0").await.unwrap());
    let port = sock.local_addr().unwrap().port();
    let cfg = UdpConfig {
        max_inflight: 64,
        max_inflight_per_client: 16,
    };
    let task = tokio::spawn(udp::serve(sock, handler, cfg));

    // One client floods with queries that never resolve: far more than the
    // whole in-flight budget, but within its rate limit burst.
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..200u16 {
        let q = query(i, &format!("x{i}.stalled.example"));
        attacker.send_to(&q, ("127.0.0.1", port)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Another client still gets answers, here from an override.
    let client = UdpSocket::bind("[::1]:0").await.unwrap();
    let mut buf = [0u8; 512];
    let mut answered = 0;
    for i in 0..10 {
        let q = query(i, "nas.lan");
        client.send_to(&q, ("::1", port)).await.unwrap();
        if let Ok(Ok((n, _))) =
            timeout(Duration::from_millis(200), client.recv_from(&mut buf)).await
        {
            let m = Message::parse(&buf[..n]).unwrap();
            assert_eq!(m.rcode(), Rcode::NOERROR);
            answered += 1;
        }
    }
    task.abort();
    assert_eq!(
        answered, 10,
        "other clients keep their share of the in-flight budget"
    );
}

/// Several addresses don't multiply what one client may hold.
#[tokio::test]
async fn hostile_limits_are_shared_between_addresses() {
    let handler = Arc::new(Handler::new(
        ServerConfig::default(),
        AccessList::default(),
        Arc::new(OverrideSet::new(vec![], 5).unwrap()),
        ServFail,
        SystemClock::shared(),
    ));
    let tcp = TcpConfig {
        max_connections_per_client: 1,
        ..TcpConfig::default()
    };
    let plain = Plain::new(handler, &UdpConfig::default(), tcp);
    let mut tasks = tokio::task::JoinSet::new();
    let mut addrs = Vec::new();
    for _ in 0..2 {
        // Two ports stand in for two addresses, which macOS doesn't have.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        plain.listen(addr, &mut tasks).unwrap();
        addrs.push(addr);
    }
    let mut first = TcpStream::connect(addrs[0]).await.unwrap();
    tcp_send(&mut first, &query(1, "a.example")).await;
    assert_eq!(tcp_recv(&mut first).await.rcode(), Rcode::SERVFAIL);
    let mut second = TcpStream::connect(addrs[1]).await.unwrap();
    let closed = timeout(Duration::from_secs(2), second.read(&mut [0u8; 1]))
        .await
        .expect("closed at once");
    assert!(!matches!(closed, Ok(1..)), "over the shared limit");
}

/// A wildcard listener on a host with several addresses: clients ignore a
/// reply from any address but the one they asked. Linux only, because it
/// needs a second address and 127.0.0.2 always exists there.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_replies_come_from_the_address_that_was_asked() {
    let overrides = OverrideSet::new(
        vec![Override {
            pattern: "*.lan".parse().unwrap(),
            action: Action::Records(vec![RData::A(Ipv4Addr::new(192, 168, 1, 7))]),
            ttl: None,
        }],
        5,
    )
    .unwrap();
    let handler = Arc::new(Handler::new(
        ServerConfig::default(),
        AccessList::default(),
        Arc::new(overrides),
        Stall,
        SystemClock::shared(),
    ));
    let sock = Arc::new(dnsink::server::bind::udp("0.0.0.0:0".parse().unwrap()).unwrap());
    let port = sock.local_addr().unwrap().port();
    let task = tokio::spawn(udp::serve(sock, handler, UdpConfig::default()));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];
    for (id, asked) in ["127.0.0.1", "127.0.0.2", "127.9.8.7"].iter().enumerate() {
        let asked: SocketAddr = format!("{asked}:{port}").parse().unwrap();
        client
            .send_to(&query(id as u16, "nas.lan"), asked)
            .await
            .unwrap();
        let (_, from) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, asked);
    }
    task.abort();
}
