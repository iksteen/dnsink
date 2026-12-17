//! DNS over QUIC (RFC 9250): one query per bidirectional stream, each
//! message with a 2-byte length prefix, the client's FIN ending the query.
//! Message IDs must be 0 on the wire.

use std::net::IpAddr;
use std::sync::Arc;

use quinn::{Connection, RecvStream, SendStream, VarInt};

use super::tls::{ALPN_DOQ, CertStore, EncryptedLimits};
use super::{Handler, Resolver, Transport, quic};

/// RFC 9250 §8.4 error codes.
pub const DOQ_NO_ERROR: u32 = 0x0;
pub const DOQ_PROTOCOL_ERROR: u32 = 0x2;
pub const DOQ_REQUEST_CANCELLED: u32 = 0x3;

/// Serve DoQ on `socket` until the task is aborted.
pub async fn serve<R: Resolver>(
    socket: std::net::UdpSocket,
    certs: Arc<CertStore>,
    handler: Arc<Handler<R>>,
    limits: EncryptedLimits,
) -> std::io::Result<()> {
    // DoQ uses no unidirectional streams.
    let endpoint = quic::endpoint(socket, &certs, ALPN_DOQ, &limits, 0)?;
    let h = handler.clone();
    let idle = limits.idle_timeout;
    quic::accept(endpoint, handler, limits, "doq", move |conn, ip| {
        let handler = h.clone();
        async move {
            while let Ok((send, recv)) = conn.accept_bi().await {
                let handler = handler.clone();
                let conn = conn.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        tokio::time::timeout(idle, query(&conn, send, recv, ip, &handler)).await
                    {
                        tracing::debug!("doq: query from {ip} timed out: {e}");
                    }
                });
            }
            conn.close(VarInt::from_u32(DOQ_NO_ERROR), b"");
        }
    })
    .await;
    Ok(())
}

async fn query<R: Resolver>(
    conn: &Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    ip: IpAddr,
    handler: &Handler<R>,
) {
    let Ok(data) = recv.read_to_end(2 + u16::MAX as usize).await else {
        return;
    };
    let protocol_error = |why: &'static str| {
        tracing::debug!("doq: protocol error from {ip}: {why}");
        conn.close(VarInt::from_u32(DOQ_PROTOCOL_ERROR), why.as_bytes());
    };
    let Some((len, msg)) = data.split_first_chunk::<2>() else {
        return protocol_error("short message");
    };
    if u16::from_be_bytes(*len) as usize != msg.len() || msg.len() < 12 {
        return protocol_error("length prefix does not match the stream");
    }
    if msg[..2] != [0, 0] {
        return protocol_error("message id must be 0");
    }
    let Some(resp) = handler.handle(msg, ip, Transport::Stream).await else {
        let _ = send.reset(VarInt::from_u32(DOQ_REQUEST_CANCELLED));
        return;
    };
    let Ok(rlen) = u16::try_from(resp.len()) else {
        let _ = send.reset(VarInt::from_u32(DOQ_REQUEST_CANCELLED));
        return;
    };
    let mut framed = Vec::with_capacity(resp.len() + 2);
    framed.extend_from_slice(&rlen.to_be_bytes());
    framed.extend_from_slice(&resp);
    if send.write_all(&framed).await.is_ok() {
        let _ = send.finish();
        // Let the data reach the client before the stream is dropped.
        let _ = send.stopped().await;
    }
}
