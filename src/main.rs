use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use dnsink::clock::SystemClock;
use dnsink::config::reload::Live;
use dnsink::config::{self, Config};
use dnsink::recursor::Recursor;
use dnsink::server::tcp;
use dnsink::server::udp;
use dnsink::server::{Handler, bind};
use dnsink::store::Store;
use dnsink::upstream::net::RealNetwork;
use tokio::task::JoinSet;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// How often the config file is checked for changes.
const CONFIG_POLL: Duration = Duration::from_secs(2);

const USAGE: &str = "\
usage: dnsink [-c PATH] [--check]

  -c, --config PATH   config file (default: /etc/dnsink/dnsink.toml if it
                      exists, otherwise built-in defaults)
      --check         validate the config and exit
  -h, --help          show this help
  -V, --version       show the version

The config is reloaded on SIGHUP and when the file changes.";

struct Args {
    config: Option<PathBuf>,
    check: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        config: None,
        check: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-c" | "--config" => {
                args.config = Some(it.next().ok_or("--config needs a path")?.into());
            }
            "--check" => args.check = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("dnsink {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(args)
}

/// The config file to use, its text and the parsed config.
fn load(explicit: Option<PathBuf>) -> Result<(Option<PathBuf>, String, Config), String> {
    let path = explicit.or_else(|| {
        let default = PathBuf::from(config::DEFAULT_PATH);
        default.exists().then_some(default)
    });
    let Some(path) = path else {
        return Ok((None, String::new(), Config::default()));
    };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let cfg = Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((Some(path), text, cfg))
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("dnsink: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let (path, text, cfg) = match load(args.config) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("dnsink: {e}");
            return ExitCode::from(2);
        }
    };
    if args.check {
        let source = path
            .as_ref()
            .map_or("built-in defaults".into(), |p| p.display().to_string());
        println!(
            "{source}: ok ({} listeners, {} overrides, DNSSEC {})",
            cfg.listen.len(),
            cfg.overrides.len(),
            if cfg.recursor.trust_anchors.is_empty() {
                "off"
            } else {
                "on"
            },
        );
        return ExitCode::SUCCESS;
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dnsink: can't start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(path, text, cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(path: Option<PathBuf>, text: String, cfg: Config) -> Result<(), String> {
    match &path {
        Some(p) => tracing::info!("config: {}", p.display()),
        None => tracing::info!("no config file, using built-in defaults"),
    }
    let clock = SystemClock::shared();

    let mut stores: Vec<Arc<Store>> = Vec::new();
    let recursor = match cfg.stores.clone() {
        Some((answers_cfg, infra_cfg)) => {
            let open = |sc: dnsink::store::StoreConfig| {
                let clock = clock.clone();
                async move {
                    let dir = sc.dir.clone();
                    tokio::task::spawn_blocking(move || Store::open(sc, clock))
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|e| format!("disk cache {}: {e}", dir.display()))
                }
            };
            let answers = open(answers_cfg).await?;
            let infra = open(infra_cfg).await?;
            stores = vec![answers.clone(), infra.clone()];
            let recursor = Arc::new(Recursor::with_stores(
                cfg.recursor.clone(),
                RealNetwork,
                clock.clone(),
                answers,
                infra,
            ));
            let (n_answers, n_infra) = tokio::task::spawn_blocking({
                let recursor = recursor.clone();
                move || recursor.warm_caches()
            })
            .await
            .map_err(|e| e.to_string())?;
            tracing::info!(
                "warmed caches from disk: {n_answers} answers, {n_infra} delegations and glue"
            );
            recursor
        }
        None => Arc::new(Recursor::new(
            cfg.recursor.clone(),
            RealNetwork,
            clock.clone(),
        )),
    };

    let handler = Arc::new(Handler::new(
        cfg.server.clone(),
        cfg.acl.clone(),
        cfg.overrides.clone(),
        recursor.clone(),
        clock,
    ));

    let mut tasks = JoinSet::new();
    let mut bound = Vec::new();
    for &addr in &cfg.listen {
        let sockets = bind::udp(addr).and_then(|u| Ok((u, bind::tcp(addr)?)));
        match sockets {
            Ok((udp_socket, tcp_listener)) => {
                tasks.spawn(udp::serve(
                    Arc::new(udp_socket),
                    handler.clone(),
                    cfg.udp.clone(),
                ));
                tasks.spawn(tcp::serve(tcp_listener, handler.clone(), cfg.tcp.clone()));
                bound.push(addr.to_string());
            }
            Err(e) if config::family_unavailable(&addr, &e) => {
                tracing::warn!("skipping {addr}: IPv6 is not available ({e})");
            }
            Err(e) => return Err(format!("can't listen on {addr}: {e}")),
        }
    }
    if bound.is_empty() {
        return Err("no listening addresses could be bound".into());
    }

    let live = Arc::new(Live::new(path, text, cfg, handler));
    tasks.spawn(live.run(CONFIG_POLL));
    tasks.spawn(async move {
        recursor.prime().await;
    });
    tracing::info!(
        "dnsink {} listening on {} (udp, tcp)",
        env!("CARGO_PKG_VERSION"),
        bound.join(", ")
    );

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("can't watch SIGTERM: {e}"))?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("interrupted, shutting down"),
        _ = term.recv() => tracing::info!("terminated, shutting down"),
    }
    tasks.abort_all();
    tokio::task::spawn_blocking(move || stores.iter().for_each(|s| s.flush()))
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}
