//! Plain DNS over UDP.

use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use super::{Handler, Resolver, Transport};

/// Queries larger than this are not legitimate; the excess is cut off and
/// the query then fails to parse.
const MAX_QUERY_LEN: usize = 4096;

#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// Queries processed concurrently; beyond this, new queries are dropped.
    pub max_inflight: usize,
}

impl Default for UdpConfig {
    fn default() -> UdpConfig {
        UdpConfig { max_inflight: 1024 }
    }
}

/// Serve queries on `socket` until the task is aborted.
pub async fn serve<R: Resolver>(socket: Arc<UdpSocket>, handler: Arc<Handler<R>>, cfg: UdpConfig) {
    let inflight = Arc::new(Semaphore::new(cfg.max_inflight.max(1)));
    let mut buf = vec![0u8; MAX_QUERY_LEN];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                // ICMP errors from earlier sends surface here; keep going.
                tracing::debug!("udp recv error: {e}");
                continue;
            }
        };
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            tracing::debug!("udp overloaded, dropping query from {peer}");
            continue;
        };
        let query = buf[..len].to_vec();
        let socket = socket.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            if let Some(resp) = handler.handle(&query, peer.ip(), Transport::Udp).await
                && let Err(e) = socket.send_to(&resp, peer).await
            {
                tracing::debug!("udp send to {peer} failed: {e}");
            }
            drop(permit);
        });
    }
}
