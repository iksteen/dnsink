use std::net::SocketAddr;
use std::sync::Arc;

use dnsink::clock::SystemClock;
use dnsink::overrides::OverrideSet;
use dnsink::recursor::{Recursor, RecursorConfig};
use dnsink::server::acl::AccessList;
use dnsink::server::tcp::{self, TcpConfig};
use dnsink::server::udp::{self, UdpConfig};
use dnsink::server::{Handler, ServerConfig};
use dnsink::store::{Store, StoreConfig};
use dnsink::upstream::net::RealNetwork;
use tokio::net::{TcpListener, UdpSocket};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Until configuration lands (phase 9): `dnsink [listen-addr [cache-dir]]`.
/// Without a cache directory the cache lives in memory only.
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

    let cache_dir = std::env::args().nth(2).map(std::path::PathBuf::from);

    let clock = SystemClock::shared();
    let cfg = RecursorConfig::default();
    let mut stores = Vec::new();
    let recursor = match cache_dir {
        Some(dir) => {
            let open = |sub: &str, max_bytes: u64| {
                let cfg = StoreConfig {
                    max_bytes,
                    ..StoreConfig::new(dir.join(sub))
                };
                let clock = clock.clone();
                tokio::task::spawn_blocking(move || Store::open(cfg, clock))
            };
            let answers = open("answers", 64 << 20).await??;
            let infra = open("infra", 16 << 20).await??;
            stores = vec![answers.clone(), infra.clone()];
            let recursor = Arc::new(Recursor::with_stores(
                cfg,
                RealNetwork,
                clock.clone(),
                answers,
                infra,
            ));
            let (n_answers, n_infra) = tokio::task::spawn_blocking({
                let recursor = recursor.clone();
                move || recursor.warm_caches()
            })
            .await?;
            tracing::info!(
                "warmed caches from disk: {n_answers} answers, {n_infra} delegations and glue"
            );
            recursor
        }
        None => Arc::new(Recursor::new(cfg, RealNetwork, clock.clone())),
    };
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
    tokio::task::spawn_blocking(move || stores.iter().for_each(|s| s.flush())).await?;
    Ok(())
}
