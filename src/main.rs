use std::net::SocketAddr;
use std::sync::Arc;

use dnsink::clock::SystemClock;
use dnsink::overrides::OverrideSet;
use dnsink::recursor::{Recursor, RecursorConfig};
use dnsink::server::acl::AccessList;
use dnsink::server::tcp::{self, TcpConfig};
use dnsink::server::udp::{self, UdpConfig};
use dnsink::server::{Handler, ServerConfig};
use dnsink::upstream::net::RealNetwork;
use tokio::net::{TcpListener, UdpSocket};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Until configuration lands (phase 9): `dnsink [listen-addr]`.
const DEFAULT_LISTEN: &str = "127.0.0.1:5353";

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let listen: SocketAddr = std::env::args()
        .nth(1)
        .as_deref()
        .unwrap_or(DEFAULT_LISTEN)
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let clock = SystemClock::shared();
    let recursor = Arc::new(Recursor::new(
        RecursorConfig::default(),
        RealNetwork,
        clock.clone(),
    ));
    tokio::spawn({
        let recursor = recursor.clone();
        async move { recursor.prime().await }
    });
    let handler = Arc::new(Handler::new(
        ServerConfig::default(),
        AccessList::default(),
        Arc::new(OverrideSet::default()),
        recursor,
        clock,
    ));
    let udp_socket = Arc::new(UdpSocket::bind(listen).await?);
    let tcp_listener = TcpListener::bind(listen).await?;
    tracing::info!(
        "dnsink {} listening on {listen} (udp, tcp)",
        env!("CARGO_PKG_VERSION")
    );

    tokio::select! {
        _ = udp::serve(udp_socket, handler.clone(), UdpConfig::default()) => {}
        _ = tcp::serve(tcp_listener, handler, TcpConfig::default()) => {}
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    Ok(())
}
