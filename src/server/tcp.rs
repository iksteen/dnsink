//! Plain DNS over TCP (RFC 7766): length-prefixed messages, pipelined
//! queries answered as they complete.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;

use super::acl::canonical;
use super::limits::ConnectionLimiter;
use super::{Handler, Resolver, Transport};

#[derive(Debug, Clone)]
pub struct TcpConfig {
    /// Close a connection with no complete query for this long.
    pub idle_timeout: Duration,
    pub max_connections: usize,
    pub max_connections_per_client: usize,
    /// Queries processed concurrently on one connection.
    pub max_inflight_per_connection: usize,
}

impl Default for TcpConfig {
    fn default() -> TcpConfig {
        TcpConfig {
            idle_timeout: Duration::from_secs(10),
            max_connections: 256,
            max_connections_per_client: 16,
            max_inflight_per_connection: 32,
        }
    }
}

impl TcpConfig {
    pub fn limiter(&self) -> ConnectionLimiter {
        ConnectionLimiter::new(self.max_connections, self.max_connections_per_client)
    }
}

/// Accept connections on `listener` until the task is aborted.
pub async fn serve<R: Resolver>(listener: TcpListener, handler: Arc<Handler<R>>, cfg: TcpConfig) {
    let limiter = Arc::new(cfg.limiter());
    serve_limited(listener, handler, cfg, limiter).await;
}

/// [`serve`] with a limit on connections shared with other listeners.
pub async fn serve_limited<R: Resolver>(
    listener: TcpListener,
    handler: Arc<Handler<R>>,
    cfg: TcpConfig,
    limiter: Arc<ConnectionLimiter>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("tcp accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let ip = canonical(peer.ip());
        let Some(permit) = limiter.try_acquire(ip) else {
            tracing::debug!("tcp connection limit reached, rejecting {peer}");
            continue;
        };
        let _ = stream.set_nodelay(true);
        let handler = handler.clone();
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let (reader, writer) = stream.into_split();
            serve_connection(reader, writer, ip, handler, &cfg).await;
            drop(permit);
        });
    }
}

/// Serve one stream connection (plain TCP, or DoT over TLS).
pub async fn serve_connection<R, Rd, Wr>(
    mut reader: Rd,
    mut writer: Wr,
    client: IpAddr,
    handler: Arc<Handler<R>>,
    cfg: &TcpConfig,
) where
    R: Resolver,
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(cfg.max_inflight_per_connection.max(1));
    let write_task = tokio::spawn(async move {
        while let Some(resp) = rx.recv().await {
            let Ok(len) = u16::try_from(resp.len()) else {
                continue;
            };
            let mut framed = Vec::with_capacity(resp.len() + 2);
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(&resp);
            if writer.write_all(&framed).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let inflight = Arc::new(Semaphore::new(cfg.max_inflight_per_connection.max(1)));
    loop {
        // Both the length and the body must arrive within the idle timeout,
        // so a slow sender can't hold a connection slot forever.
        let read = async {
            let len = reader.read_u16().await? as usize;
            let mut msg = vec![0u8; len];
            reader.read_exact(&mut msg).await?;
            Ok::<_, std::io::Error>(msg)
        };
        let msg = match timeout(cfg.idle_timeout, read).await {
            Ok(Ok(msg)) if !msg.is_empty() => msg,
            _ => break,
        };
        // Wait for a slot rather than read ahead without bound.
        let Ok(permit) = inflight.clone().acquire_owned().await else {
            break;
        };
        let tx = tx.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            if let Some(resp) = handler.handle(&msg, client, Transport::Stream).await {
                let _ = tx.send(resp).await;
            }
            drop(permit);
        });
    }
    drop(tx);
    let _ = write_task.await;
}
