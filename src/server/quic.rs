//! QUIC endpoints for DoQ and DoH over HTTP/3.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
    Connection, Endpoint, EndpointConfig, IdleTimeout, TokioRuntime, TransportConfig, VarInt,
};

use super::acl::canonical;
use super::limits::ConnectionLimiter;
use super::tls::{CertStore, EncryptedLimits};
use super::{Handler, Resolver};

/// A server endpoint on `socket` offering `alpn`. Early data (0-RTT) stays
/// off: it could be replayed.
pub fn endpoint(
    socket: std::net::UdpSocket,
    certs: &Arc<CertStore>,
    alpn: &[u8],
    limits: &EncryptedLimits,
    uni_streams: u32,
) -> io::Result<Endpoint> {
    let tls = certs.server_config(&[alpn], true);
    let crypto = QuicServerConfig::try_from(tls).map_err(|e| io::Error::other(e.to_string()))?;
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(
            limits.max_streams_per_connection.min(u32::MAX as usize) as u32,
        ))
        .max_concurrent_uni_streams(VarInt::from_u32(uni_streams))
        .max_idle_timeout(IdleTimeout::try_from(limits.idle_timeout).ok());
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(Arc::new(transport));
    Endpoint::new(
        EndpointConfig::default(),
        Some(server),
        socket,
        Arc::new(TokioRuntime),
    )
}

/// Whether to answer an Initial with a Retry instead of starting the
/// handshake: only under load, only once per client, and only where the
/// protocol allows it.
fn needs_retry(validated: bool, may_retry: bool, handshakes: usize, threshold: usize) -> bool {
    !validated && may_retry && handshakes >= threshold
}

/// Counts a handshake in progress until dropped.
struct Handshake(Arc<AtomicUsize>);

impl Handshake {
    fn start(count: &Arc<AtomicUsize>) -> Handshake {
        count.fetch_add(1, Ordering::Relaxed);
        Handshake(count.clone())
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Accept connections: refuse outsiders before the handshake, make
/// unvalidated clients retry under load, apply the connection limits, and
/// hand each established connection to `serve`.
pub async fn accept<R, F, Fut>(
    endpoint: Endpoint,
    handler: Arc<Handler<R>>,
    limits: EncryptedLimits,
    what: &'static str,
    serve: F,
) where
    R: Resolver,
    F: Fn(Connection, IpAddr) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let limiter = ConnectionLimiter::new(limits.max_connections, limits.max_connections_per_client);
    let handshakes = Arc::new(AtomicUsize::new(0));
    while let Some(incoming) = endpoint.accept().await {
        let peer = incoming.remote_address();
        let ip = canonical(peer.ip());
        if !handler.allows(ip) {
            tracing::debug!("{what}: refusing {peer} (not in access.allow)");
            incoming.refuse();
            continue;
        }
        // Until the address is validated, the ACL and the per-client limit
        // above and below trust a source address that may be spoofed.
        if needs_retry(
            incoming.remote_address_validated(),
            incoming.may_retry(),
            handshakes.load(Ordering::Relaxed),
            limits.quic_retry_above_handshakes,
        ) {
            tracing::debug!("{what}: busy, asking {peer} to validate its address");
            if incoming.retry().is_err() {
                tracing::debug!("{what}: can't send {peer} a retry");
            }
            continue;
        }
        let Some(permit) = limiter.try_acquire(ip) else {
            tracing::debug!("{what}: connection limit reached, refusing {peer}");
            incoming.refuse();
            continue;
        };
        let serve = serve.clone();
        let handshake_timeout = limits.handshake_timeout;
        let handshake = Handshake::start(&handshakes);
        tokio::spawn(async move {
            let done = tokio::time::timeout(handshake_timeout, incoming).await;
            drop(handshake);
            match done {
                Ok(Ok(conn)) => serve(conn, ip).await,
                Ok(Err(e)) => tracing::debug!("{what}: handshake with {peer} failed: {e}"),
                Err(_) => tracing::debug!("{what}: handshake with {peer} timed out"),
            }
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_only_unvalidated_clients_under_load() {
        assert!(!needs_retry(false, true, 3, 16), "not busy");
        assert!(needs_retry(false, true, 16, 16), "busy");
        assert!(!needs_retry(true, true, 100, 16), "already validated");
        assert!(
            !needs_retry(false, false, 100, 16),
            "a retry was already sent"
        );
        assert!(needs_retry(false, true, 0, 0), "threshold 0: always");
    }

    #[test]
    fn handshakes_are_counted_until_dropped() {
        let count = Arc::new(AtomicUsize::new(0));
        let a = Handshake::start(&count);
        let b = Handshake::start(&count);
        assert_eq!(count.load(Ordering::Relaxed), 2);
        drop(a);
        drop(b);
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }
}
