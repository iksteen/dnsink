//! A listener per IPv4 address of this machine, following the addresses as
//! they come and go (Linux).
//!
//! Unlike the wildcard address, this leaves room for other DNS servers on
//! addresses of their own: systemd-resolved on 127.0.0.53, or the ones
//! libvirt and Podman run for their networks. IPv6 stays on the wildcard:
//! those servers rarely use it, and its addresses are many and short-lived.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use nix::errno::Errno;
use nix::libc;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, socket,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::Resolver;
use super::plain::Plain;

/// How long a new address is left alone. Whoever adds an address to run a
/// DNS server on it (libvirt, Podman) does so right away, and fails if dnsink
/// is there first.
const SETTLE: Duration = Duration::from_secs(3);

/// How often an address that couldn't be bound is tried again.
const RETRY: Duration = Duration::from_secs(30);

/// The IPv4 addresses of this machine, loopback included.
pub fn addresses() -> io::Result<BTreeSet<Ipv4Addr>> {
    Ok(nix::ifaddrs::getifaddrs()?
        .filter_map(|i| Some(i.address?.as_sockaddr_in()?.ip()))
        .collect())
}

/// Notices when IPv4 addresses are added or removed, through rtnetlink.
pub struct Watcher {
    changes: mpsc::Receiver<()>,
}

impl Watcher {
    pub fn new() -> io::Result<Watcher> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkRoute,
        )?;
        let groups = libc::RTMGRP_IPV4_IFADDR as u32;
        nix::sys::socket::bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups))?;
        // One pending signal is enough, however many changes it stands for.
        let (tx, changes) = mpsc::channel(1);
        // A thread of its own, asleep nearly always: tokio can wait for a
        // file descriptor of this kind only through an unsafe function.
        std::thread::Builder::new()
            .name("addresses".into())
            .stack_size(128 << 10)
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !tx.is_closed() {
                    // The messages only serve as a signal, so they aren't
                    // parsed: `addresses` tells what the situation is now.
                    match recv(fd.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                        // ENOBUFS: messages were lost, so something changed.
                        Ok(_) | Err(Errno::ENOBUFS) => {
                            let _ = tx.try_send(());
                        }
                        Err(Errno::EINTR) => {}
                        Err(e) => {
                            tracing::warn!("can't watch for address changes any more: {e}");
                            return;
                        }
                    }
                }
            })?;
        Ok(Watcher { changes })
    }

    /// Wait until something changed.
    pub async fn changed(&mut self) {
        if self.changes.recv().await.is_none() {
            // The thread gave up: look every now and then instead.
            tokio::time::sleep(RETRY).await;
        }
    }
}

/// An address without a listener.
struct Waiting {
    /// When to try it (again).
    due: Instant,
    warned: bool,
}

pub struct Listeners<R> {
    port: u16,
    plain: Arc<Plain<R>>,
    /// The tasks serving each address; dropping them closes its sockets.
    bound: BTreeMap<Ipv4Addr, JoinSet<()>>,
    waiting: BTreeMap<Ipv4Addr, Waiting>,
}

impl<R: Resolver> Listeners<R> {
    /// Listen on `addrs`. Those that are taken are skipped with a warning and
    /// tried again later; it's an error if that leaves none.
    pub fn start(
        port: u16,
        plain: Arc<Plain<R>>,
        addrs: &BTreeSet<Ipv4Addr>,
    ) -> Result<Listeners<R>, String> {
        let mut l = Listeners {
            port,
            plain,
            bound: BTreeMap::new(),
            waiting: BTreeMap::new(),
        };
        let mut failed = Vec::new();
        for &ip in addrs {
            if let Err(e) = l.bind(ip) {
                failed.push((ip, e));
            }
        }
        if let (true, Some((ip, e))) = (l.bound.is_empty(), failed.first()) {
            return Err(format!(
                "can't listen on {ip}:{port}, or on any other IPv4 address: {}",
                reason(e)
            ));
        }
        let due = Instant::now() + RETRY;
        for (ip, e) in failed {
            l.warn(ip, &e);
            l.waiting.insert(ip, Waiting { due, warned: true });
        }
        Ok(l)
    }

    /// Follow address changes until the task is aborted.
    pub async fn run(mut self, mut watcher: Watcher) {
        loop {
            let due = self.waiting.values().map(|w| w.due).min();
            let due_or_never = async {
                match due {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = watcher.changed() => {}
                () = due_or_never => {}
            }
            loop {
                match addresses() {
                    Ok(addrs) => break self.sync(&addrs, Instant::now()),
                    Err(e) => {
                        tracing::warn!("can't read this machine's addresses: {e}");
                        tokio::time::sleep(RETRY).await;
                    }
                }
            }
        }
    }

    /// Bring the listeners in line with `addrs`, the addresses there are now.
    fn sync(&mut self, addrs: &BTreeSet<Ipv4Addr>, now: Instant) {
        let port = self.port;
        self.bound.retain(|ip, _| {
            let keep = addrs.contains(ip);
            if !keep {
                tracing::info!("{ip} is gone, no longer listening on {ip}:{port}");
            }
            keep
        });
        self.waiting.retain(|ip, _| addrs.contains(ip));
        for &ip in addrs {
            if self.bound.contains_key(&ip) {
                continue;
            }
            let w = self.waiting.entry(ip).or_insert(Waiting {
                due: now + SETTLE,
                warned: false,
            });
            if now < w.due {
                continue;
            }
            w.due = now + RETRY;
            let warned = std::mem::replace(&mut w.warned, true);
            match self.bind(ip) {
                Ok(()) => {
                    self.waiting.remove(&ip);
                    tracing::info!("now also listening on {ip}:{port}");
                }
                Err(e) if !warned => self.warn(ip, &e),
                Err(_) => {}
            }
        }
    }

    fn bind(&mut self, ip: Ipv4Addr) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        self.plain
            .listen(SocketAddr::from((ip, self.port)), &mut tasks)?;
        self.bound.insert(ip, tasks);
        Ok(())
    }

    fn warn(&self, ip: Ipv4Addr, e: &io::Error) {
        tracing::warn!(
            "NOT listening on {ip}:{}: {}. Trying again every {} seconds",
            self.port,
            reason(e),
            RETRY.as_secs()
        );
    }
}

fn reason(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::AddrInUse => "another program is using that port".into(),
        _ => e.to_string(),
    }
}

/// What is being listened on, for the log.
impl<R> fmt::Display for Listeners<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, ip) in self.bound.keys().enumerate() {
            let comma = if i > 0 { ", " } else { "" };
            write!(f, "{comma}{ip}:{}", self.port)?;
        }
        f.write_str(" (udp, tcp)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;
    use crate::overrides::OverrideSet;
    use crate::server::acl::AccessList;
    use crate::server::tcp::TcpConfig;
    use crate::server::udp::UdpConfig;
    use crate::server::{Handler, ServFail, ServerConfig, bind};
    use crate::wire::{Class, Header, Message, Question, RType, Rcode};

    fn plain(udp: &UdpConfig) -> Arc<Plain<ServFail>> {
        let handler = Arc::new(Handler::new(
            ServerConfig::default(),
            AccessList::default(),
            Arc::new(OverrideSet::new(vec![], 5).unwrap()),
            ServFail,
            SystemClock::shared(),
        ));
        Arc::new(Plain::new(handler, udp, TcpConfig::default()))
    }

    /// Linux accepts all of 127.0.0.0/8 without configuring it, so these
    /// stand in for the addresses of interfaces.
    fn ips(last: &[u8]) -> BTreeSet<Ipv4Addr> {
        last.iter().map(|&n| Ipv4Addr::new(127, 9, 9, n)).collect()
    }

    /// Occupies `ip`, like another DNS server. Port 0 picks a free one.
    fn occupy(ip: Ipv4Addr, port: u16) -> (tokio::net::TcpListener, tokio::net::UdpSocket, u16) {
        let tcp = bind::tcp((ip, port).into()).unwrap();
        let port = tcp.local_addr().unwrap().port();
        (tcp, bind::udp((ip, port).into()).unwrap(), port)
    }

    fn bound<R>(l: &Listeners<R>) -> BTreeSet<Ipv4Addr> {
        l.bound.keys().copied().collect()
    }

    async fn rcode(ip: Ipv4Addr, port: u16) -> Option<Rcode> {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Connected: only a reply from the address that was asked counts.
        client.connect((ip, port)).await.unwrap();
        let query = Message {
            header: Header {
                id: 7,
                rd: true,
                ..Header::default()
            },
            questions: vec![Question {
                name: "example.com".parse().unwrap(),
                qtype: RType::A,
                qclass: Class::IN,
            }],
            ..Message::default()
        };
        client.send(&query.to_wire(512)).await.ok()?;
        let mut buf = [0u8; 512];
        let got = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf)).await;
        let n = got.ok()?.ok()?;
        Some(Message::parse(&buf[..n]).unwrap().rcode())
    }

    #[tokio::test]
    async fn a_taken_address_is_skipped_and_retried() {
        let taken = Ipv4Addr::new(127, 9, 9, 53);
        let (tcp, udp, port) = occupy(taken, 0);
        let addrs = ips(&[1, 2, 53]);
        let mut l = Listeners::start(port, plain(&UdpConfig::default()), &addrs).unwrap();
        assert_eq!(bound(&l), ips(&[1, 2]));
        assert_eq!(
            l.to_string(),
            format!("127.9.9.1:{port}, 127.9.9.2:{port} (udp, tcp)")
        );
        for ip in ips(&[1, 2]) {
            assert_eq!(rcode(ip, port).await, Some(Rcode::SERVFAIL), "{ip}");
        }

        // Still taken at the next try, free at the one after.
        let now = Instant::now() + RETRY;
        l.sync(&addrs, now);
        assert_eq!(bound(&l), ips(&[1, 2]));
        drop((tcp, udp));
        l.sync(&addrs, now + RETRY / 2);
        assert_eq!(bound(&l), ips(&[1, 2]), "too early");
        l.sync(&addrs, now + RETRY);
        assert_eq!(bound(&l), addrs);
        assert!(l.waiting.is_empty());
        assert_eq!(rcode(taken, port).await, Some(Rcode::SERVFAIL));
    }

    #[tokio::test]
    async fn half_taken_counts_as_taken() {
        // Only TCP is in use: UDP must not be kept on its own.
        let (_tcp, udp, port) = occupy(Ipv4Addr::new(127, 9, 9, 54), 0);
        drop(udp);
        let l = Listeners::start(port, plain(&UdpConfig::default()), &ips(&[3, 54])).unwrap();
        assert_eq!(bound(&l), ips(&[3]));
        bind::udp((Ipv4Addr::new(127, 9, 9, 54), port).into()).expect("UDP was released");
    }

    #[tokio::test]
    async fn addresses_come_and_go() {
        let (tcp, udp, port) = occupy(Ipv4Addr::new(127, 9, 9, 4), 0);
        drop((tcp, udp));
        let mut l = Listeners::start(port, plain(&UdpConfig::default()), &ips(&[4])).unwrap();
        let now = Instant::now();

        // A new address is first left to whoever added it.
        l.sync(&ips(&[4, 5, 6]), now);
        assert_eq!(bound(&l), ips(&[4]));
        let other = occupy(Ipv4Addr::new(127, 9, 9, 6), port);
        l.sync(&ips(&[4, 5, 6]), now + SETTLE);
        assert_eq!(bound(&l), ips(&[4, 5]));
        drop(other);

        // One that's gone is released, and starts over when it returns.
        l.sync(&ips(&[4]), now + SETTLE);
        assert_eq!(bound(&l), ips(&[4]));
        assert!(l.waiting.is_empty());
        // Aborted tasks end at their next chance to run.
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(occupy(Ipv4Addr::new(127, 9, 9, 5), port));
        l.sync(&ips(&[4, 5]), now + SETTLE);
        assert_eq!(bound(&l), ips(&[4]));
        l.sync(&ips(&[4, 5]), now + SETTLE * 2);
        assert_eq!(bound(&l), ips(&[4, 5]));
    }

    #[tokio::test]
    async fn nothing_to_listen_on_is_an_error() {
        // A wildcard listener elsewhere takes every address.
        let (_tcp, _udp, port) = occupy(Ipv4Addr::UNSPECIFIED, 0);
        let e = Listeners::start(port, plain(&UdpConfig::default()), &ips(&[7, 8]))
            .err()
            .unwrap();
        assert!(e.contains(&format!("127.9.9.7:{port}")), "{e}");
        assert!(e.contains("another program"), "{e}");
    }

    #[tokio::test]
    async fn reads_addresses_and_opens_a_watcher() {
        assert!(addresses().unwrap().contains(&Ipv4Addr::LOCALHOST));
        let mut w = Watcher::new().unwrap();
        // Nothing to report (or a real change, which is fine too).
        let _ = tokio::time::timeout(Duration::from_millis(20), w.changed()).await;
    }
}
