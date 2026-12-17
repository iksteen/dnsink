//! End-to-end: DoT, DoH over HTTP/1.1, HTTP/2 and HTTP/3, and DoQ, on
//! localhost with a self-signed certificate.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use dnsink::clock::SystemClock;
use dnsink::overrides::{Action, Override, OverrideSet};
use dnsink::server::acl::AccessList;
use dnsink::server::doh::{self, DohConfig};
use dnsink::server::tls::{self, CertStore, EncryptedLimits};
use dnsink::server::{Handler, ServFail, ServerConfig, bind, doq};
use dnsink::wire::{Class, Edns, EdnsOption, Header, Message, Name, Question, RData, RType};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const HOST: &str = "dnsink.test";
const NAS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 7);

struct Cert {
    der: CertificateDer<'static>,
    store_key: Arc<rustls::sign::CertifiedKey>,
}

fn make_cert() -> Cert {
    let ck = rcgen::generate_simple_self_signed(vec![HOST.to_string()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (c, k) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&c, ck.cert.pem()).unwrap();
    std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
    Cert {
        der: ck.cert.der().clone(),
        store_key: tls::load_certified_key(&c, &k).unwrap(),
    }
}

struct Server {
    dot: SocketAddr,
    doh: SocketAddr,
    doh3: SocketAddr,
    doq: SocketAddr,
    certs: Arc<CertStore>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn start(cert: &Cert, acl: AccessList, limits: EncryptedLimits) -> Server {
    let overrides = OverrideSet::new(
        vec![Override {
            pattern: "*.lan".parse().unwrap(),
            action: Action::Records(vec![RData::A(NAS)]),
            ttl: Some(42),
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
    let certs = CertStore::new(cert.store_key.clone());
    let dot = bind::tcp(local()).unwrap();
    let https = bind::tcp(local()).unwrap();
    let h3 = bind::udp_std(local()).unwrap();
    let q = bind::udp_std(local()).unwrap();
    let addrs = (
        dot.local_addr().unwrap(),
        https.local_addr().unwrap(),
        h3.local_addr().unwrap(),
        q.local_addr().unwrap(),
    );
    let cfg = Arc::new(DohConfig {
        alt_svc: Some(format!("h3=\":{}\"; ma=86400", addrs.2.port())),
        ..DohConfig::default()
    });
    let tasks = vec![
        tokio::spawn(tls::serve_dot(
            dot,
            certs.clone(),
            handler.clone(),
            limits.clone(),
        )),
        tokio::spawn(doh::serve_https(
            https,
            certs.clone(),
            handler.clone(),
            limits.clone(),
            cfg.clone(),
        )),
        tokio::spawn({
            let (c, h, l) = (certs.clone(), handler.clone(), limits.clone());
            async move { doh::serve_h3(h3, c, h, l, cfg).await.unwrap() }
        }),
        tokio::spawn({
            let (c, h, l) = (certs.clone(), handler.clone(), limits.clone());
            async move { doq::serve(q, c, h, l).await.unwrap() }
        }),
    ];
    Server {
        dot: addrs.0,
        doh: addrs.1,
        doh3: addrs.2,
        doq: addrs.3,
        certs,
        tasks,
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

fn first_a(m: &Message) -> Option<Ipv4Addr> {
    m.answers.iter().find_map(|r| match r.rdata {
        RData::A(a) => Some(a),
        _ => None,
    })
}

fn client_config(trust: &CertificateDer<'static>, alpn: &[u8]) -> rustls::ClientConfig {
    client_config_with(tls::provider(), trust, alpn)
}

fn client_config_with(
    provider: Arc<rustls::crypto::CryptoProvider>,
    trust: &CertificateDer<'static>,
    alpn: &[u8],
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trust.clone()).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg
}

async fn tls_connect(
    addr: SocketAddr,
    trust: &CertificateDer<'static>,
    alpn: &[u8],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config(trust, alpn)));
    let tcp = TcpStream::connect(addr).await?;
    connector
        .connect(ServerName::try_from(HOST).unwrap(), tcp)
        .await
}

async fn dot_ask(
    addr: SocketAddr,
    trust: &CertificateDer<'static>,
    q: &[u8],
) -> std::io::Result<Message> {
    let mut s = tls_connect(addr, trust, tls::ALPN_DOT).await?;
    s.write_all(&(q.len() as u16).to_be_bytes()).await?;
    s.write_all(q).await?;
    let len = s.read_u16().await? as usize;
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).await?;
    Ok(Message::parse(&buf).unwrap())
}

fn quic_client(trust: &CertificateDer<'static>, alpn: &[u8]) -> quinn::Endpoint {
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config(trust, alpn)).unwrap();
    let mut ep = quinn::Endpoint::client(local()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    ep
}

async fn doq_ask(
    addr: SocketAddr,
    trust: &CertificateDer<'static>,
    q: &[u8],
) -> Result<Message, String> {
    let ep = quic_client(trust, tls::ALPN_DOQ);
    let conn = ep
        .connect(addr, HOST)
        .unwrap()
        .await
        .map_err(|e| e.to_string())?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(q);
    send.write_all(&framed).await.map_err(|e| e.to_string())?;
    send.finish().unwrap();
    let data = match recv.read_to_end(70_000).await {
        Ok(d) => d,
        Err(e) => {
            // Report the application close code the server sent, if any.
            tokio::time::sleep(Duration::from_millis(50)).await;
            return Err(match conn.close_reason() {
                Some(quinn::ConnectionError::ApplicationClosed(c)) => {
                    format!("closed with code {}", c.error_code)
                }
                other => format!("{e} ({other:?})"),
            });
        }
    };
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    assert_eq!(len, data.len() - 2);
    Ok(Message::parse(&data[2..]).unwrap())
}

const T: Duration = Duration::from_secs(5);

#[tokio::test]
async fn dot_answers() {
    let cert = make_cert();
    let s = start(&cert, AccessList::default(), EncryptedLimits::default()).await;
    let m = timeout(T, dot_ask(s.dot, &cert.der, &query(7, "nas.lan")))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.header.id, 7);
    assert_eq!(first_a(&m), Some(NAS));
}

#[tokio::test]
async fn doq_answers_and_requires_id_zero() {
    let cert = make_cert();
    let s = start(&cert, AccessList::default(), EncryptedLimits::default()).await;
    let m = timeout(T, doq_ask(s.doq, &cert.der, &query(0, "nas.lan")))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.header.id, 0);
    assert_eq!(first_a(&m), Some(NAS));
    // RFC 9250 §4.2.1: a non-zero ID is a connection error.
    let err = timeout(T, doq_ask(s.doq, &cert.der, &query(1234, "nas.lan")))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err, format!("closed with code {}", doq::DOQ_PROTOCOL_ERROR));
}

async fn h2_client(
    s: &Server,
    trust: &CertificateDer<'static>,
) -> hyper::client::conn::http2::SendRequest<Full<Bytes>> {
    let tls = tls_connect(s.doh, trust, tls::ALPN_H2).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(tls::ALPN_H2));
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    sender
}

fn b64url(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

fn request(method: Method, uri: &str, ct: Option<&str>, body: Vec<u8>) -> Request<Full<Bytes>> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(ct) = ct {
        b = b.header("content-type", ct);
    }
    b.body(Full::new(Bytes::from(body))).unwrap()
}

#[tokio::test]
async fn doh_over_http2() {
    let cert = make_cert();
    let s = start(&cert, AccessList::default(), EncryptedLimits::default()).await;
    let mut c = h2_client(&s, &cert.der).await;
    let base = format!("https://{HOST}/dns-query");

    // GET with base64url, as in RFC 8484 §4.1.1.
    let get = request(
        Method::GET,
        &format!("{base}?dns={}", b64url(&query(0, "nas.lan"))),
        None,
        vec![],
    );
    let resp = c.send_request(get).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "application/dns-message");
    assert_eq!(resp.headers()["cache-control"], "max-age=42");
    assert!(
        resp.headers()["alt-svc"]
            .to_str()
            .unwrap()
            .starts_with("h3=")
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(first_a(&Message::parse(&body).unwrap()), Some(NAS));

    // POST.
    let post = request(
        Method::POST,
        &base,
        Some("application/dns-message"),
        query(0, "x.lan"),
    );
    let resp = c.send_request(post).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(first_a(&Message::parse(&body).unwrap()), Some(NAS));

    // Errors.
    let cases = [
        (
            request(Method::GET, &format!("https://{HOST}/other"), None, vec![]),
            StatusCode::NOT_FOUND,
        ),
        (
            request(Method::GET, &format!("{base}?dns=!!!"), None, vec![]),
            StatusCode::BAD_REQUEST,
        ),
        (
            request(Method::GET, &base, None, vec![]),
            StatusCode::BAD_REQUEST,
        ),
        (
            request(Method::POST, &base, Some("text/plain"), query(0, "x.lan")),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            request(Method::PUT, &base, None, vec![]),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            request(
                Method::POST,
                &base,
                Some("application/dns-message"),
                vec![0u8; 70_000],
            ),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        // A response, not a query: nothing to answer.
        (
            request(Method::POST, &base, Some("application/dns-message"), {
                let mut r = query(0, "x.lan");
                r[2] |= 0x80;
                r
            }),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (req, want) in cases {
        let what = format!("{} {}", req.method(), req.uri());
        let resp = c.send_request(req).await.unwrap();
        assert_eq!(resp.status(), want, "{what}");
    }
}

#[tokio::test]
async fn doh_over_http11() {
    let cert = make_cert();
    let s = start(&cert, AccessList::default(), EncryptedLimits::default()).await;
    let tls = tls_connect(s.doh, &cert.der, tls::ALPN_HTTP11)
        .await
        .unwrap();
    let (mut c, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/dns-query")
        .header("host", HOST)
        .header("content-type", "application/dns-message")
        .body(Full::new(Bytes::from(query(0, "nas.lan"))))
        .unwrap();
    let resp = c.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(first_a(&Message::parse(&body).unwrap()), Some(NAS));
}

#[tokio::test]
async fn doh_over_http3() {
    let cert = make_cert();
    let s = start(&cert, AccessList::default(), EncryptedLimits::default()).await;
    let ep = quic_client(&cert.der, tls::ALPN_H3);
    let conn = timeout(T, ep.connect(s.doh3, HOST).unwrap())
        .await
        .unwrap()
        .unwrap();
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    for method in [Method::GET, Method::POST] {
        let q = query(0, "nas.lan");
        let uri = match method {
            Method::GET => format!("https://{HOST}/dns-query?dns={}", b64url(&q)),
            _ => format!("https://{HOST}/dns-query"),
        };
        let req = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header("content-type", "application/dns-message")
            .body(())
            .unwrap();
        let mut stream = sender.send_request(req).await.unwrap();
        if method == Method::POST {
            stream.send_data(Bytes::from(q)).await.unwrap();
        }
        stream.finish().await.unwrap();
        let resp = timeout(T, stream.recv_response()).await.unwrap().unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{method}");
        assert_eq!(resp.headers()["cache-control"], "max-age=42");
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert_eq!(
            first_a(&Message::parse(&body).unwrap()),
            Some(NAS),
            "{method}"
        );
    }
}

#[tokio::test]
async fn outsiders_get_no_handshake() {
    let cert = make_cert();
    // An ACL that doesn't include localhost.
    let acl = AccessList::new(["10.0.0.0/8".parse().unwrap()]);
    let s = start(&cert, acl, EncryptedLimits::default()).await;
    assert!(
        timeout(T, dot_ask(s.dot, &cert.der, &query(1, "nas.lan")))
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        timeout(T, tls_connect(s.doh, &cert.der, tls::ALPN_H2))
            .await
            .unwrap()
            .is_err()
    );
    let err = timeout(T, doq_ask(s.doq, &cert.der, &query(0, "nas.lan")))
        .await
        .unwrap()
        .unwrap_err();
    assert!(err.to_lowercase().contains("refused"), "{err}");
}

#[tokio::test]
async fn certificates_are_swapped_without_restart() {
    let (a, b) = (make_cert(), make_cert());
    let s = start(&a, AccessList::default(), EncryptedLimits::default()).await;
    let q = query(3, "nas.lan");
    assert!(dot_ask(s.dot, &a.der, &q).await.is_ok());
    assert!(
        dot_ask(s.dot, &b.der, &q).await.is_err(),
        "B not served yet"
    );
    s.certs.set(b.store_key.clone());
    assert!(dot_ask(s.dot, &b.der, &q).await.is_ok(), "DoT serves B");
    assert!(
        doq_ask(s.doq, &b.der, &query(0, "nas.lan")).await.is_ok(),
        "DoQ serves B"
    );
    assert!(dot_ask(s.dot, &a.der, &q).await.is_err());
}

#[tokio::test]
async fn hostile_connection_limits_and_idle_timeout() {
    let cert = make_cert();
    let limits = EncryptedLimits {
        max_connections_per_client: 2,
        idle_timeout: Duration::from_millis(300),
        ..EncryptedLimits::default()
    };
    let s = start(&cert, AccessList::default(), limits).await;
    let _c1 = tls_connect(s.dot, &cert.der, tls::ALPN_DOT).await.unwrap();
    let _c2 = tls_connect(s.dot, &cert.der, tls::ALPN_DOT).await.unwrap();
    assert!(
        timeout(T, tls_connect(s.dot, &cert.der, tls::ALPN_DOT))
            .await
            .unwrap()
            .is_err(),
        "third connection from one client is dropped"
    );
    // Idle connections are closed, freeing the slots.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        dot_ask(s.dot, &cert.der, &query(1, "nas.lan"))
            .await
            .is_ok()
    );

    // A DoH connection that sends nothing is closed too.
    let tls = tls_connect(s.doh, &cert.der, tls::ALPN_H2).await.unwrap();
    let (_sender, conn) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(tls),
    )
    .await
    .unwrap();
    let closed = timeout(Duration::from_secs(3), conn).await;
    assert!(closed.is_ok(), "server closed the idle DoH connection");
}

#[tokio::test]
async fn hostile_slow_handshake_is_cut_off() {
    let cert = make_cert();
    let limits = EncryptedLimits {
        handshake_timeout: Duration::from_millis(200),
        max_connections_per_client: 1,
        ..EncryptedLimits::default()
    };
    let s = start(&cert, AccessList::default(), limits).await;
    // Connect but never send a ClientHello.
    let mut silent = TcpStream::connect(s.dot).await.unwrap();
    let mut buf = [0u8; 1];
    let n = timeout(T, silent.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "closed by the server");
    // Its slot is free again.
    assert!(
        dot_ask(s.dot, &cert.der, &query(1, "nas.lan"))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn post_quantum_key_exchange_is_negotiated() {
    let cert = make_cert();
    let s = start(&cert, AccessList::default(), EncryptedLimits::default()).await;
    for (addr, alpn) in [(s.dot, tls::ALPN_DOT), (s.doh, tls::ALPN_H2)] {
        let conn = tls_connect(addr, &cert.der, alpn).await.unwrap();
        let group = conn
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        assert_eq!(
            group,
            Some(rustls::NamedGroup::X25519MLKEM768),
            "{}",
            String::from_utf8_lossy(alpn)
        );
    }
    // A client without post-quantum support still gets in, classically.
    let mut classical = (*tls::provider()).clone();
    classical
        .kx_groups
        .retain(|g| g.name() != rustls::NamedGroup::X25519MLKEM768);
    let cfg = client_config_with(Arc::new(classical), &cert.der, tls::ALPN_DOT);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(s.dot).await.unwrap();
    let conn = connector
        .connect(ServerName::try_from(HOST).unwrap(), tcp)
        .await
        .unwrap();
    let group = conn
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name());
    let group = group.unwrap();
    assert!(
        [
            rustls::NamedGroup::X25519,
            rustls::NamedGroup::secp384r1,
            rustls::NamedGroup::secp256r1
        ]
        .contains(&group),
        "classical fallback, got {group:?}"
    );
}

#[tokio::test]
async fn spoof_quic_clients_validate_their_address_under_load() {
    // Threshold 0: every new QUIC client gets a Retry first. Real clients
    // complete it transparently, on DoQ and on HTTP/3.
    let cert = make_cert();
    let limits = EncryptedLimits {
        quic_retry_above_handshakes: 0,
        ..EncryptedLimits::default()
    };
    let s = start(&cert, AccessList::default(), limits).await;
    let m = timeout(T, doq_ask(s.doq, &cert.der, &query(0, "nas.lan")))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_a(&m), Some(NAS));
    let ep = quic_client(&cert.der, tls::ALPN_H3);
    let conn = timeout(T, ep.connect(s.doh3, HOST).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn padded_queries_get_padded_responses() {
    let cert = make_cert();
    let s = start(&cert, AccessList::default(), EncryptedLimits::default()).await;
    let mut q = Message::parse(&query(0, "nas.lan")).unwrap();
    q.edns = Some(Edns {
        options: vec![EdnsOption {
            code: EdnsOption::PADDING,
            data: vec![0; 90].into(),
        }],
        ..Edns::default()
    });
    let q = q.to_wire(512);
    for (what, m) in [
        ("dot", dot_ask(s.dot, &cert.der, &q).await.unwrap()),
        ("doq", doq_ask(s.doq, &cert.der, &q).await.unwrap()),
    ] {
        assert_eq!(first_a(&m), Some(NAS), "{what}");
        assert_eq!(
            m.to_wire(65535).len() % 468,
            0,
            "{what}: padded to 468-byte blocks"
        );
        let pad = m.edns.unwrap().option(EdnsOption::PADDING).map(<[u8]>::len);
        assert!(pad.is_some(), "{what}");
    }
}
