//! Plain DNS over UDP.

use std::sync::Arc;

use tokio::net::UdpSocket;

use super::acl::canonical;
use super::limits::ConnectionLimiter;
use super::{Handler, Resolver, Transport, pktinfo};

/// Queries larger than this are not legitimate; the excess is cut off and
/// the query then fails to parse.
const MAX_QUERY_LEN: usize = 4096;

#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// Queries processed concurrently; beyond this, new queries are dropped.
    pub max_inflight: usize,
    /// The share of `max_inflight` one client may hold. A query waiting on
    /// a silent nameserver holds its slot for seconds, so without this one
    /// client flooding random names would starve every other client.
    pub max_inflight_per_client: usize,
}

impl Default for UdpConfig {
    fn default() -> UdpConfig {
        UdpConfig {
            max_inflight: 1024,
            max_inflight_per_client: 64,
        }
    }
}

impl UdpConfig {
    pub fn limiter(&self) -> ConnectionLimiter {
        ConnectionLimiter::new(self.max_inflight, self.max_inflight_per_client)
    }
}

/// Serve queries on `socket` until the task is aborted. Sockets from
/// [`super::bind::udp`] reply from the address each query was sent to.
pub async fn serve<R: Resolver>(socket: Arc<UdpSocket>, handler: Arc<Handler<R>>, cfg: UdpConfig) {
    serve_limited(socket, handler, Arc::new(cfg.limiter())).await;
}

/// [`serve`] with a limit on queries in flight shared with other sockets.
pub async fn serve_limited<R: Resolver>(
    socket: Arc<UdpSocket>,
    handler: Arc<Handler<R>>,
    inflight: Arc<ConnectionLimiter>,
) {
    let mut buf = vec![0u8; MAX_QUERY_LEN];
    let mut receiver = pktinfo::Receiver::default();
    loop {
        let (len, peer, local) = match receiver.recv_from(&socket, &mut buf).await {
            Ok(r) => r,
            Err(e) => {
                // ICMP errors from earlier sends surface here; keep going.
                tracing::debug!("udp recv error: {e}");
                continue;
            }
        };
        let Some(permit) = inflight.try_acquire(canonical(peer.ip())) else {
            tracing::debug!("udp overloaded, dropping query from {peer}");
            continue;
        };
        let query = buf[..len].to_vec();
        let socket = socket.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            if let Some(resp) = handler.handle(&query, peer.ip(), Transport::Udp).await
                && let Err(e) = pktinfo::send_to(&socket, &resp, peer, local).await
            {
                tracing::debug!("udp send to {peer} failed: {e}");
            }
            drop(permit);
        });
    }
}
