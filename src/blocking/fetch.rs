//! A small HTTPS client for downloading blocklists.
//!
//! HTTPS only: over plain HTTP, anyone on the path could block names of
//! their choice (or, with exception rules, unblock them). Host names are
//! looked up through dnsink's own handler, overrides included but without
//! blocking, so it works when the system's resolver is dnsink itself and
//! a list can't cut off its own updates.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::server::tls::{ALPN_HTTP11, provider};
use crate::server::{Handler, Resolver};
use crate::wire::Name;

/// Largest list we download. The biggest public ones are under 20 MB.
pub const MAX_BODY: usize = 64 << 20;
const MAX_REDIRECTS: usize = 5;
/// Addresses tried for one host.
const MAX_ADDRESSES: usize = 6;
/// Per address, for TCP and the TLS handshake together.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Until the response headers are in.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
/// For the whole download, so a server can't keep it going forever.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(600);

/// What the server said identifies the version we have, for asking
/// whether there is a newer one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

impl Validators {
    fn from_headers(h: &HeaderMap) -> Validators {
        let get = |name| {
            let v: &HeaderValue = h.get(name)?;
            // `to_str` only passes printable ASCII: safe to store as a line.
            v.to_str().ok().map(str::to_string)
        };
        Validators {
            etag: get(header::ETAG),
            last_modified: get(header::LAST_MODIFIED),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Fetched {
    /// The version the validators describe is still current.
    NotModified,
    Body {
        body: Vec<u8>,
        validators: Validators,
    },
}

/// An `https` URL, split up.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Url {
    /// Without brackets if it's an IPv6 address.
    host: String,
    /// Host and port as written, for the `Host` header.
    authority: String,
    port: u16,
    /// With the query, starting with `/`.
    path: String,
}

impl Url {
    fn parse(s: &str) -> Result<Url, String> {
        let uri: Uri = s.parse().map_err(|e| format!("not a valid URL: {e}"))?;
        match uri.scheme_str() {
            Some("https") => {}
            Some("http") => return Err("plain http can be tampered with; use https".into()),
            _ => return Err("expected an https:// URL or an absolute path".into()),
        }
        let authority = uri.authority().ok_or("missing host name")?;
        if authority.as_str().contains('@') {
            return Err("a user name in the URL is not supported".into());
        }
        let host = authority.host().trim_matches(['[', ']']).to_string();
        ServerName::try_from(host.as_str()).map_err(|_| "invalid host name".to_string())?;
        Ok(Url {
            host,
            authority: authority.as_str().to_string(),
            port: authority.port_u16().unwrap_or(443),
            path: match uri.path_and_query() {
                Some(p) if p.as_str().starts_with('/') => p.as_str().to_string(),
                Some(p) => format!("/{p}"),
                None => "/".into(),
            },
        })
    }

    /// Where a `Location` header on this URL's response points.
    fn join(&self, location: &str) -> Result<Url, String> {
        let base = format!("https://{}", self.authority);
        let path = self.path.split('?').next().unwrap_or("/");
        let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
        let has_scheme = location
            .split_once("://")
            .is_some_and(|(s, _)| !s.contains(['/', '?', '#']));
        Url::parse(&if has_scheme {
            location.to_string()
        } else if location.starts_with("//") {
            format!("https:{location}")
        } else if location.starts_with('/') {
            format!("{base}{location}")
        } else if location.starts_with('?') {
            format!("{base}{path}{location}")
        } else {
            format!("{base}{dir}{location}")
        })
    }
}

/// Whether `url` is one we can download from.
pub fn check_url(url: &str) -> Result<(), String> {
    Url::parse(url).map(|_| ())
}

/// The certificate authorities browsers trust (Mozilla's list), built in:
/// the host's own store may not exist in a minimal container.
pub fn public_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

pub struct Fetcher<R> {
    handler: Arc<Handler<R>>,
    tls: TlsConnector,
}

impl<R: Resolver> Fetcher<R> {
    pub fn new(handler: Arc<Handler<R>>, roots: RootCertStore) -> Fetcher<R> {
        let mut tls = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("the provider supports TLS 1.2 and 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
        Fetcher {
            handler,
            tls: TlsConnector::from(Arc::new(tls)),
        }
    }

    /// Download `url`, unless `have` is still the current version.
    pub async fn fetch(&self, url: &str, have: &Validators) -> Result<Fetched, String> {
        timeout(TOTAL_TIMEOUT, self.follow(url, have))
            .await
            .map_err(|_| "the download took too long".to_string())?
    }

    async fn follow(&self, url: &str, have: &Validators) -> Result<Fetched, String> {
        let mut url = Url::parse(url)?;
        for _ in 0..=MAX_REDIRECTS {
            // Dropping `conn` closes the connection.
            let mut conn = JoinSet::new();
            let resp = self.request(&url, have, &mut conn).await?;
            match resp.status() {
                StatusCode::OK => return read_body(resp).await,
                StatusCode::NOT_MODIFIED => return Ok(Fetched::NotModified),
                StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT => {
                    let location = resp
                        .headers()
                        .get(header::LOCATION)
                        .and_then(|l| l.to_str().ok())
                        .ok_or("a redirect to nowhere")?;
                    url = url.join(location).map_err(|e| format!("redirected: {e}"))?;
                }
                status => return Err(format!("the server answered {status}")),
            }
        }
        Err("too many redirects".into())
    }

    async fn request(
        &self,
        url: &Url,
        have: &Validators,
        conn: &mut JoinSet<()>,
    ) -> Result<Response<Incoming>, String> {
        let stream = self.connect(url).await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| e.to_string())?;
        conn.spawn(async move {
            // Errors surface on the request or the body.
            let _ = connection.await;
        });
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(&url.path)
            .header(header::HOST, &url.authority)
            .header(header::USER_AGENT, "dnsink")
            .header(header::ACCEPT, "*/*");
        if let Some(etag) = &have.etag {
            req = req.header(header::IF_NONE_MATCH, etag);
        }
        if let Some(date) = &have.last_modified {
            req = req.header(header::IF_MODIFIED_SINCE, date);
        }
        let req = req.body(Empty::<Bytes>::new()).map_err(|e| e.to_string())?;
        timeout(RESPONSE_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| "no response in time".to_string())?
            .map_err(|e| e.to_string())
    }

    /// A TLS connection to the first address that works.
    async fn connect(
        &self,
        url: &Url,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
        let addrs = match url.host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => {
                let name: Name = url.host.parse().map_err(|_| "invalid host name")?;
                self.handler.addresses(&name).await
            }
        };
        let mut error = format!("can't find the address of {}", url.host);
        for ip in addrs.into_iter().take(MAX_ADDRESSES) {
            let name = ServerName::try_from(url.host.clone()).map_err(|_| "invalid host name")?;
            let addr = SocketAddr::new(ip, url.port);
            let attempt = async {
                let tcp = TcpStream::connect(addr).await?;
                self.tls.connect(name, tcp).await
            };
            match timeout(CONNECT_TIMEOUT, attempt).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => error = format!("can't connect to {addr}: {e}"),
                Err(_) => error = format!("can't connect to {addr}: timed out"),
            }
        }
        Err(error)
    }
}

async fn read_body(resp: Response<Incoming>) -> Result<Fetched, String> {
    let validators = Validators::from_headers(resp.headers());
    // We ask for no encoding; a server that compresses anyway would hand
    // us noise.
    if let Some(enc) = resp.headers().get(header::CONTENT_ENCODING)
        && enc != "identity"
    {
        return Err(format!("unsupported content encoding {enc:?}"));
    }
    let too_large = || format!("larger than {} MiB", MAX_BODY >> 20);
    let mut incoming = resp.into_body();
    let mut body = Vec::new();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.map_err(|e| format!("the download broke off: {e}"))?;
        if let Some(data) = frame.data_ref() {
            if body.len() + data.len() > MAX_BODY {
                return Err(too_large());
            }
            body.extend_from_slice(data);
        }
    }
    Ok(Fetched::Body { body, validators })
}

/// An HTTPS server on localhost that says whatever a test wants, known to
/// a handler as `lists.test`.
#[cfg(test)]
pub(super) mod testing {
    use super::*;
    use crate::clock::SystemClock;
    use crate::overrides::{Action, Override, OverrideSet};
    use crate::server::acl::AccessList;
    use crate::server::{ServFail, ServerConfig};
    use crate::sync::MutexExt;
    use crate::wire::RData;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Request head in, raw response out.
    type Script = Box<dyn FnMut(&str) -> Vec<u8> + Send>;

    pub struct Server {
        pub port: u16,
        pub roots: RootCertStore,
        pub requests: Arc<Mutex<Vec<String>>>,
        script: Arc<Mutex<Script>>,
        _task: JoinSet<()>,
    }

    impl Server {
        pub async fn start(script: impl FnMut(&str) -> Vec<u8> + Send + 'static) -> Server {
            let ck = rcgen::generate_simple_self_signed(vec!["lists.test".to_string()]).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(ck.cert.der().clone()).unwrap();
            let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der());
            let tls = rustls::ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![ck.cert.der().clone()], key.unwrap())
                .unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let script: Arc<Mutex<Script>> = Arc::new(Mutex::new(Box::new(script)));
            let requests: Arc<Mutex<Vec<String>>> = Arc::default();
            let mut task = JoinSet::new();
            task.spawn({
                let (script, requests) = (script.clone(), requests.clone());
                async move {
                    loop {
                        let (tcp, _) = listener.accept().await.unwrap();
                        let Ok(mut s) = tls.accept(tcp).await else {
                            continue;
                        };
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            match s.read_u8().await {
                                Ok(b) => head.push(b),
                                Err(_) => break,
                            }
                        }
                        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
                        requests.locked().push(head.clone());
                        let response = (script.locked())(&head);
                        let _ = s.write_all(&response).await;
                        let _ = s.shutdown().await;
                    }
                }
            });
            Server {
                port,
                roots,
                requests,
                script,
                _task: task,
            }
        }

        pub fn script(&self, script: impl FnMut(&str) -> Vec<u8> + Send + 'static) {
            *self.script.locked() = Box::new(script);
        }

        pub fn url(&self, path: &str) -> String {
            format!("https://lists.test:{}{path}", self.port)
        }
    }

    pub fn handler() -> Arc<Handler<ServFail>> {
        let overrides = OverrideSet::new(
            vec![Override {
                pattern: "*.test".parse().unwrap(),
                action: Action::Records(vec![RData::A([127, 0, 0, 1].into())]),
                ttl: None,
            }],
            5,
        );
        Arc::new(Handler::new(
            ServerConfig::default(),
            AccessList::default(),
            Arc::new(overrides.unwrap()),
            ServFail,
            SystemClock::shared(),
        ))
    }

    pub fn ok(extra: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n{extra}\r\n{body}",
            body.len()
        )
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Server, handler, ok};
    use super::*;
    use crate::sync::MutexExt;

    fn fetcher(s: &Server) -> Fetcher<crate::server::ServFail> {
        Fetcher::new(handler(), s.roots.clone())
    }

    async fn get(s: &Server) -> Result<Fetched, String> {
        fetcher(s).fetch(&s.url("/a"), &Validators::default()).await
    }

    #[test]
    fn urls() {
        let u = Url::parse("https://lists.example:8443/d/a.txt?x=1").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("lists.example", 8443));
        assert_eq!(u.path, "/d/a.txt?x=1");
        for (location, to) in [
            ("b.txt", "https://lists.example:8443/d/b.txt"),
            ("/b.txt", "https://lists.example:8443/b.txt"),
            ("?x=2", "https://lists.example:8443/d/a.txt?x=2"),
            ("//cdn.example/b", "https://cdn.example/b"),
            ("https://cdn.example", "https://cdn.example/"),
            (
                "/b?to=https://x.example",
                "https://lists.example:8443/b?to=https://x.example",
            ),
        ] {
            assert_eq!(u.join(location), Url::parse(to), "{location}");
        }
        assert!(u.join("http://cdn.example/b").is_err());
        let v6 = Url::parse("https://[2001:db8::1]/a").unwrap();
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.authority, "[2001:db8::1]");
    }

    #[tokio::test]
    async fn download_and_revalidate() {
        let s = Server::start(|req| {
            if req.contains("if-none-match: \"v1\"") {
                b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec()
            } else {
                ok(
                    "etag: \"v1\"\r\nlast-modified: Fri, 18 Dec 2026 21:10:17 GMT\r\n",
                    "ads.example\n",
                )
            }
        })
        .await;
        let Ok(Fetched::Body { body, validators }) = get(&s).await else {
            panic!("no body");
        };
        assert_eq!(body, b"ads.example\n");
        assert_eq!(validators.etag.as_deref(), Some("\"v1\""));
        let again = fetcher(&s).fetch(&s.url("/a"), &validators).await;
        assert_eq!(again, Ok(Fetched::NotModified));
        let reqs = s.requests.locked();
        assert!(reqs[0].starts_with("get /a http/1.1\r\n"), "{}", reqs[0]);
        assert!(reqs[0].contains(&format!("host: lists.test:{}\r\n", s.port)));
        assert!(!reqs[0].contains("if-none-match"));
        assert!(reqs[1].contains("if-modified-since: fri, 18 dec 2026 21:10:17 gmt\r\n"));
    }

    #[tokio::test]
    async fn redirects() {
        let s = Server::start(|req| {
            if req.starts_with("get /a ") {
                b"HTTP/1.1 302 Found\r\nlocation: /b\r\ncontent-length: 0\r\n\r\n".to_vec()
            } else {
                ok("", "x.example")
            }
        })
        .await;
        assert!(matches!(get(&s).await, Ok(Fetched::Body { .. })));
        s.script(|_| b"HTTP/1.1 302 Found\r\nlocation: /a\r\n\r\n".to_vec());
        assert_eq!(get(&s).await, Err("too many redirects".into()));
        s.script(|_| b"HTTP/1.1 301 Moved\r\nlocation: http://lists.test/a\r\n\r\n".to_vec());
        assert!(get(&s).await.unwrap_err().contains("plain http"));
    }

    #[tokio::test]
    async fn hostile_servers() {
        let s = Server::start(|_| b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec()).await;
        assert!(get(&s).await.unwrap_err().contains("404"));
        // Cut off halfway.
        s.script(|_| b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nads.example\n".to_vec());
        assert!(get(&s).await.unwrap_err().contains("broke off"));
        // Not HTTP at all.
        s.script(|_| b"SSH-2.0-OpenSSH\r\n".to_vec());
        assert!(get(&s).await.is_err());
        s.script(|_| ok("content-encoding: gzip\r\n", "??"));
        assert!(get(&s).await.unwrap_err().contains("encoding"));
        // Endless.
        s.script(|_| {
            let mut r = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
            r.resize(MAX_BODY + 1000, b'\n');
            r
        });
        assert_eq!(get(&s).await, Err("larger than 64 MiB".into()));
        // A certificate for another name, and one nobody vouches for.
        s.script(|_| ok("", "x.example"));
        let other = format!("https://other.test:{}/a", s.port);
        let f = fetcher(&s);
        assert!(f.fetch(&other, &Validators::default()).await.is_err());
        let f = Fetcher::new(handler(), public_roots());
        let e = f.fetch(&s.url("/a"), &Validators::default()).await;
        assert!(e.unwrap_err().contains("certificate"));
        // A host that doesn't resolve.
        let e = f
            .fetch("https://lists.example/a", &Validators::default())
            .await;
        assert!(e.unwrap_err().contains("can't find the address"));
    }
}
