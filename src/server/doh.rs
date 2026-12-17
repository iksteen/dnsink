//! DNS over HTTPS (RFC 8484), over HTTP/1.1 and HTTP/2 (hyper, on TLS)
//! and HTTP/3 (h3, on QUIC).
//!
//! `GET <path>?dns=<base64url>` and `POST <path>` with an
//! `application/dns-message` body. Responses carry a `Cache-Control`
//! max-age of the smallest TTL in the answer (RFC 8484 §5.1) and, when
//! DoH over HTTP/3 is served, an `Alt-Svc` header pointing at it.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use http::header::{ALLOW, ALT_SVC, CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use super::tls::{ALPN_H2, ALPN_H3, ALPN_HTTP11, CertStore, EncryptedLimits, accept_tls};
use super::{Handler, Resolver, Transport, quic};
use crate::wire::Message;

pub const DNS_MESSAGE: &str = "application/dns-message";
/// DNS messages are at most this long.
const MAX_BODY: usize = u16::MAX as usize;
/// The longest path-and-query accepted (base64 of the largest message).
const MAX_URI: usize = 2 * MAX_BODY;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohConfig {
    /// Path the endpoint answers on.
    pub path: String,
    /// `Alt-Svc` value advertising HTTP/3, if served.
    pub alt_svc: Option<String>,
}

impl Default for DohConfig {
    fn default() -> DohConfig {
        DohConfig {
            path: "/dns-query".into(),
            alt_svc: None,
        }
    }
}

/// Decode unpadded base64url (RFC 4648 §5), as RFC 8484 GET requires.
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// The smallest TTL in a response, for `Cache-Control`.
fn min_ttl(resp: &[u8]) -> Option<u32> {
    let m = Message::parse(resp).ok()?;
    m.answers
        .iter()
        .chain(&m.authorities)
        .chain(&m.additionals)
        .map(|r| r.ttl)
        .min()
}

fn status(code: StatusCode) -> Response<Bytes> {
    let mut r = Response::new(Bytes::new());
    *r.status_mut() = code;
    r
}

/// Answer one DoH request. `body` is the (already size-limited) request
/// body; it is ignored for GET.
pub async fn respond<R: Resolver>(
    handler: &Handler<R>,
    cfg: &DohConfig,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Bytes,
    client: IpAddr,
) -> Response<Bytes> {
    if uri.path() != cfg.path {
        return status(StatusCode::NOT_FOUND);
    }
    let query = match *method {
        Method::GET => {
            let dns = uri
                .query()
                .unwrap_or("")
                .split('&')
                .find_map(|kv| kv.strip_prefix("dns="));
            match dns.and_then(base64url_decode) {
                Some(q) => Bytes::from(q),
                None => return status(StatusCode::BAD_REQUEST),
            }
        }
        Method::POST => {
            let ct = headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(DNS_MESSAGE)
            {
                return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            body
        }
        _ => {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, POST"));
            return r;
        }
    };
    let Some(resp) = handler.handle(&query, client, Transport::Stream).await else {
        return status(StatusCode::BAD_REQUEST);
    };
    let ttl = min_ttl(&resp);
    let mut r = Response::new(Bytes::from(resp));
    let h = r.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
    if let Some(ttl) = ttl
        && let Ok(v) = HeaderValue::from_str(&format!("max-age={ttl}"))
    {
        h.insert(CACHE_CONTROL, v);
    }
    if let Some(alt) = &cfg.alt_svc
        && let Ok(v) = HeaderValue::from_str(alt)
    {
        h.insert(ALT_SVC, v);
    }
    r
}

/// When a connection last had a request, and how many are in flight.
struct Activity {
    inflight: AtomicUsize,
    last: Mutex<Instant>,
}

impl Activity {
    fn touch(&self) {
        *self.last.lock().expect("activity lock") = Instant::now();
    }

    fn idle_for(&self) -> Option<Duration> {
        (self.inflight.load(Ordering::SeqCst) == 0)
            .then(|| self.last.lock().expect("activity lock").elapsed())
    }
}

/// Serve DoH over HTTP/1.1 and HTTP/2 on `listener` until aborted.
pub async fn serve_https<R: Resolver>(
    listener: TcpListener,
    certs: Arc<CertStore>,
    handler: Arc<Handler<R>>,
    limits: EncryptedLimits,
    cfg: Arc<DohConfig>,
) {
    let acceptor = TlsAcceptor::from(Arc::new(
        certs.server_config(&[ALPN_H2, ALPN_HTTP11], false),
    ));
    let h = handler.clone();
    let lim = limits.clone();
    accept_tls(
        listener,
        acceptor,
        handler,
        limits,
        "doh",
        move |tls, ip| {
            let handler = h.clone();
            let cfg = cfg.clone();
            let limits = lim.clone();
            async move {
                let activity = Arc::new(Activity {
                    inflight: AtomicUsize::new(0),
                    last: Mutex::new(Instant::now()),
                });
                let act = activity.clone();
                let request_timeout = limits.idle_timeout;
                let service = service_fn(move |req: Request<Incoming>| {
                    let handler = handler.clone();
                    let cfg = cfg.clone();
                    let act = act.clone();
                    async move {
                        act.inflight.fetch_add(1, Ordering::SeqCst);
                        let work = async {
                            let (parts, body) = req.into_parts();
                            if parts
                                .uri
                                .path_and_query()
                                .is_some_and(|pq| pq.as_str().len() > MAX_URI)
                            {
                                return status(StatusCode::URI_TOO_LONG);
                            }
                            let body = match Limited::new(body, MAX_BODY).collect().await {
                                Ok(b) => b.to_bytes(),
                                Err(_) => return status(StatusCode::PAYLOAD_TOO_LARGE),
                            };
                            respond(
                                &handler,
                                &cfg,
                                &parts.method,
                                &parts.uri,
                                &parts.headers,
                                body,
                                ip,
                            )
                            .await
                        };
                        let resp = tokio::time::timeout(request_timeout, work)
                            .await
                            .unwrap_or_else(|_| status(StatusCode::REQUEST_TIMEOUT));
                        act.touch();
                        act.inflight.fetch_sub(1, Ordering::SeqCst);
                        Ok::<_, Infallible>(resp.map(Full::new))
                    }
                });
                let mut builder =
                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(limits.handshake_timeout)
                    .max_buf_size(MAX_URI + 16 * 1024);
                builder
                    .http2()
                    .timer(TokioTimer::new())
                    .max_concurrent_streams(
                        limits.max_streams_per_connection.min(u32::MAX as usize) as u32,
                    );
                let conn = builder.serve_connection(TokioIo::new(tls), service);
                tokio::pin!(conn);
                let idle = limits.idle_timeout;
                let mut closing = false;
                loop {
                    tokio::select! {
                        _ = conn.as_mut() => break,
                        _ = tokio::time::sleep(idle / 4), if !closing => {
                            if activity.idle_for().is_some_and(|d| d >= idle) {
                                conn.as_mut().graceful_shutdown();
                                closing = true;
                            }
                        }
                        _ = tokio::time::sleep(idle), if closing => break,
                    }
                }
            }
        },
    )
    .await;
}

/// Serve DoH over HTTP/3 on `socket` until aborted.
pub async fn serve_h3<R: Resolver>(
    socket: std::net::UdpSocket,
    certs: Arc<CertStore>,
    handler: Arc<Handler<R>>,
    limits: EncryptedLimits,
    cfg: Arc<DohConfig>,
) -> std::io::Result<()> {
    // HTTP/3 needs unidirectional streams for control and QPACK.
    let endpoint = quic::endpoint(socket, &certs, ALPN_H3, &limits, 8)?;
    let h = handler.clone();
    let request_timeout = limits.idle_timeout;
    quic::accept(endpoint, handler, limits, "doh3", move |conn, ip| {
        let handler = h.clone();
        let cfg = cfg.clone();
        async move {
            let built = h3::server::builder()
                .max_field_section_size(16 * 1024)
                .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                .await;
            let mut h3conn = match built {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("doh3: connection setup with {ip} failed: {e}");
                    return;
                }
            };
            loop {
                let resolver = match h3conn.accept().await {
                    Ok(Some(r)) => r,
                    Ok(None) => break,
                    Err(e) => {
                        tracing::debug!("doh3: connection with {ip} ended: {e}");
                        break;
                    }
                };
                let handler = handler.clone();
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    let work = async {
                        let (req, mut stream) = resolver.resolve_request().await.ok()?;
                        let mut body = BytesMut::new();
                        while let Some(mut chunk) = stream.recv_data().await.ok()? {
                            if body.len() + chunk.remaining() > MAX_BODY {
                                let resp = status(StatusCode::PAYLOAD_TOO_LARGE);
                                let _ = stream.send_response(resp.map(|_| ())).await;
                                let _ = stream.finish().await;
                                return None;
                            }
                            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                        }
                        let (parts, ()) = req.into_parts();
                        let resp = respond(
                            &handler,
                            &cfg,
                            &parts.method,
                            &parts.uri,
                            &parts.headers,
                            body.freeze(),
                            ip,
                        )
                        .await;
                        let (head, data) = resp.into_parts();
                        stream
                            .send_response(Response::from_parts(head, ()))
                            .await
                            .ok()?;
                        if !data.is_empty() {
                            stream.send_data(data).await.ok()?;
                        }
                        stream.finish().await.ok()
                    };
                    let _ = tokio::time::timeout(request_timeout, work).await;
                });
            }
        }
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url() {
        // RFC 8484 §4.1.1 example query (www.example.com A).
        let q = base64url_decode("AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB").unwrap();
        let m = Message::parse(&q).unwrap();
        assert_eq!(m.questions[0].name.to_string(), "www.example.com.");
        assert_eq!(base64url_decode("-_8"), Some(vec![0xfb, 0xff]));
        for bad in ["A", "AAA=", "AA+A", "AA/A", "AA A"] {
            assert_eq!(base64url_decode(bad), None, "{bad}");
        }
    }

    mod hostile {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn hostile_base64url_never_panics(s in "\\PC{0,64}") {
                let _ = base64url_decode(&s);
            }
        }
    }
}
