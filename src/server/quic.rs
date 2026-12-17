//! QUIC endpoints for DoQ and DoH over HTTP/3.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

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

/// Accept connections: refuse outsiders before the handshake, apply the
/// connection limits, and hand each established connection to `serve`.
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
    while let Some(incoming) = endpoint.accept().await {
        let peer = incoming.remote_address();
        let ip = canonical(peer.ip());
        if !handler.allows(ip) {
            tracing::debug!("{what}: refusing {peer} (not in access.allow)");
            incoming.refuse();
            continue;
        }
        let Some(permit) = limiter.try_acquire(ip) else {
            tracing::debug!("{what}: connection limit reached, refusing {peer}");
            incoming.refuse();
            continue;
        };
        let serve = serve.clone();
        let handshake_timeout = limits.handshake_timeout;
        tokio::spawn(async move {
            match tokio::time::timeout(handshake_timeout, incoming).await {
                Ok(Ok(conn)) => serve(conn, ip).await,
                Ok(Err(e)) => tracing::debug!("{what}: handshake with {peer} failed: {e}"),
                Err(_) => tracing::debug!("{what}: handshake with {peer} timed out"),
            }
            drop(permit);
        });
    }
}
