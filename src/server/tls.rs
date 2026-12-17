//! TLS for the encrypted transports, and DNS over TLS (RFC 7858).
//!
//! All transports share one [`CertStore`]: a rustls certificate resolver
//! whose key can be swapped while running, so a renewed certificate
//! reaches DoT, DoH and DoQ alike without dropping connections. Each
//! transport gets its own rustls config for its ALPN protocols.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use super::acl::canonical;
use super::limits::ConnectionLimiter;
use super::tcp::{TcpConfig, serve_connection};
use super::{Handler, Resolver};

/// ALPN protocol ids.
pub const ALPN_DOT: &[u8] = b"dot";
pub const ALPN_DOQ: &[u8] = b"doq";
pub const ALPN_H3: &[u8] = b"h3";
pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Limits and timeouts for the encrypted transports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedLimits {
    pub handshake_timeout: Duration,
    /// Close a connection with no queries for this long.
    pub idle_timeout: Duration,
    /// Per transport listener.
    pub max_connections: usize,
    pub max_connections_per_client: usize,
    /// Concurrent queries (streams) on one connection.
    pub max_streams_per_connection: usize,
}

impl Default for EncryptedLimits {
    fn default() -> EncryptedLimits {
        EncryptedLimits {
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            max_connections: 512,
            max_connections_per_client: 32,
            max_streams_per_connection: 64,
        }
    }
}

/// rustls backed by ring, like the DNSSEC code. rustls deprecated this
/// provider because ring has no post-quantum key exchange; its
/// alternative, aws-lc-rs, needs a CMake C build that the static musl
/// targets avoid. Revisit when ring gains ML-KEM.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Load a PEM certificate chain and private key.
pub fn load_certified_key(cert: &Path, key: &Path) -> Result<Arc<CertifiedKey>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificates", cert.display()));
    }
    let key_der =
        PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    CertifiedKey::from_der(chain, key_der, &provider())
        .map(Arc::new)
        .map_err(|e| format!("{} / {}: {e}", cert.display(), key.display()))
}

/// The current certificate, swappable while serving.
pub struct CertStore(ArcSwap<CertifiedKey>);

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertStore")
    }
}

impl CertStore {
    pub fn new(key: Arc<CertifiedKey>) -> Arc<CertStore> {
        Arc::new(CertStore(ArcSwap::new(key)))
    }

    pub fn load(cert: &Path, key: &Path) -> Result<Arc<CertStore>, String> {
        Ok(CertStore::new(load_certified_key(cert, key)?))
    }

    /// Serve `key` for new handshakes from now on.
    pub fn set(&self, key: Arc<CertifiedKey>) {
        self.0.store(key);
    }

    pub fn current(&self) -> Arc<CertifiedKey> {
        self.0.load_full()
    }

    /// A rustls server config offering `alpn`. QUIC transports pass
    /// `tls13_only`, as QUIC requires.
    pub fn server_config(
        self: &Arc<Self>,
        alpn: &[&[u8]],
        tls13_only: bool,
    ) -> rustls::ServerConfig {
        let builder = rustls::ServerConfig::builder_with_provider(provider());
        let builder = if tls13_only {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .expect("ring supports the default protocol versions");
        let mut cfg = builder
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        cfg
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.load_full())
    }
}

/// Accept TCP connections, refuse outsiders before spending a handshake
/// on them, apply the connection limits, complete the TLS handshake in
/// time and hand the stream to `serve`.
pub async fn accept_tls<R, F, Fut>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    handler: Arc<Handler<R>>,
    limits: EncryptedLimits,
    what: &'static str,
    serve: F,
) where
    R: Resolver,
    F: Fn(TlsStream<TcpStream>, IpAddr) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let limiter = ConnectionLimiter::new(limits.max_connections, limits.max_connections_per_client);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("{what} accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let ip = canonical(peer.ip());
        if !handler.allows(ip) {
            tracing::debug!("{what}: refusing {peer} (not in access.allow)");
            continue;
        }
        let Some(permit) = limiter.try_acquire(ip) else {
            tracing::debug!("{what}: connection limit reached, rejecting {peer}");
            continue;
        };
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let serve = serve.clone();
        let handshake_timeout = limits.handshake_timeout;
        tokio::spawn(async move {
            match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => serve(tls, ip).await,
                Ok(Err(e)) => tracing::debug!("{what}: handshake with {peer} failed: {e}"),
                Err(_) => tracing::debug!("{what}: handshake with {peer} timed out"),
            }
            drop(permit);
        });
    }
}

/// Serve DNS over TLS on `listener` until the task is aborted.
pub async fn serve_dot<R: Resolver>(
    listener: TcpListener,
    certs: Arc<CertStore>,
    handler: Arc<Handler<R>>,
    limits: EncryptedLimits,
) {
    let acceptor = TlsAcceptor::from(Arc::new(certs.server_config(&[ALPN_DOT], false)));
    let cfg = TcpConfig {
        idle_timeout: limits.idle_timeout,
        max_connections: limits.max_connections,
        max_connections_per_client: limits.max_connections_per_client,
        max_inflight_per_connection: limits.max_streams_per_connection,
    };
    let h = handler.clone();
    accept_tls(
        listener,
        acceptor,
        handler,
        limits,
        "dot",
        move |tls, ip| {
            let handler = h.clone();
            let cfg = cfg.clone();
            async move {
                let (reader, writer) = tokio::io::split(tls);
                serve_connection(reader, writer, ip, handler, &cfg).await;
            }
        },
    )
    .await;
}
