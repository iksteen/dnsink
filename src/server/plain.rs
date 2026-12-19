//! Plain DNS listeners: UDP and TCP on the same address, all sharing one set
//! of limits however many addresses there are.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::task::JoinSet;

use super::limits::ConnectionLimiter;
use super::tcp::{self, TcpConfig};
use super::udp::{self, UdpConfig};
use super::{Handler, Resolver, bind};

pub struct Plain<R> {
    handler: Arc<Handler<R>>,
    tcp: TcpConfig,
    udp_limit: Arc<ConnectionLimiter>,
    tcp_limit: Arc<ConnectionLimiter>,
}

impl<R: Resolver> Plain<R> {
    pub fn new(handler: Arc<Handler<R>>, udp: &UdpConfig, tcp: TcpConfig) -> Plain<R> {
        Plain {
            handler,
            udp_limit: Arc::new(udp.limiter()),
            tcp_limit: Arc::new(tcp.limiter()),
            tcp,
        }
    }

    /// Serve `addr` with tasks in `tasks`; dropping those closes it again.
    pub fn listen(&self, addr: SocketAddr, tasks: &mut JoinSet<()>) -> io::Result<()> {
        let udp = bind::udp(addr)?;
        let tcp = bind::tcp(addr)?;
        tasks.spawn(udp::serve_limited(
            Arc::new(udp),
            self.handler.clone(),
            self.udp_limit.clone(),
        ));
        tasks.spawn(tcp::serve_limited(
            tcp,
            self.handler.clone(),
            self.tcp.clone(),
            self.tcp_limit.clone(),
        ));
        Ok(())
    }

    /// Serve `port` on every IPv4 address of this machine, and keep up with
    /// changes (`interfaces`). Where that isn't possible, use the wildcard
    /// address. Returns what is listened on, for the log.
    pub fn listen_each(
        self: &Arc<Self>,
        port: u16,
        tasks: &mut JoinSet<()>,
    ) -> Result<String, String> {
        // macOS lets only root bind port 53 on a specific address, and has
        // nothing on port 53 that the wildcard would conflict with.
        #[cfg(target_os = "linux")]
        {
            use super::interfaces::{Listeners, Watcher, addresses};
            // Watch first, so no change between the two is missed.
            match Watcher::new().and_then(|w| Ok((w, addresses()?))) {
                Ok((watcher, addrs)) => {
                    let listeners = Listeners::start(port, self.clone(), &addrs)?;
                    let bound = listeners.to_string();
                    tasks.spawn(listeners.run(watcher));
                    return Ok(bound);
                }
                // An old service file, for one, doesn't allow netlink.
                Err(e) => tracing::warn!(
                    "can't read this machine's addresses ({e}), so listening on 0.0.0.0:{port} \
                     instead. If dnsink runs as a systemd service, update dnsink.service: it \
                     needs AF_NETLINK in RestrictAddressFamilies"
                ),
            }
        }
        let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
        self.listen(addr, tasks)
            .map_err(|e| format!("can't listen on {addr}: {e}"))?;
        Ok(format!("{addr} (udp, tcp)"))
    }
}
