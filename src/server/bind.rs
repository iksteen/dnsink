//! Listening sockets. IPv6 sockets are v6-only, so `0.0.0.0:53` and
//! `[::]:53` can both be bound (Linux otherwise lets the IPv6 wildcard
//! claim the IPv4 port too).

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

fn socket(addr: SocketAddr, ty: Type, proto: Protocol) -> io::Result<Socket> {
    let s = Socket::new(Domain::for_address(addr), ty, Some(proto))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    Ok(s)
}

/// For plain DNS: reports the local address of every datagram (`pktinfo`).
/// Must be called inside a tokio runtime.
pub fn udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let s = socket(addr, Type::DGRAM, Protocol::UDP)?;
    super::pktinfo::enable(&s, addr.is_ipv6())?;
    s.bind(&addr.into())?;
    UdpSocket::from_std(s.into())
}

/// A non-blocking std socket, for QUIC endpoints.
pub fn udp_std(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let s = socket(addr, Type::DGRAM, Protocol::UDP)?;
    s.bind(&addr.into())?;
    Ok(s.into())
}

/// Must be called inside a tokio runtime.
pub fn tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let s = socket(addr, Type::STREAM, Protocol::TCP)?;
    // Restarting must not wait out connections in TIME_WAIT.
    s.set_reuse_address(true)?;
    s.bind(&addr.into())?;
    s.listen(1024)?;
    TcpListener::from_std(s.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipv4_and_ipv6_wildcards_coexist() {
        // Find a free port on both families, then bind wildcards to it.
        let probe = udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let v4: SocketAddr = format!("0.0.0.0:{port}").parse().unwrap();
        let v6: SocketAddr = format!("[::]:{port}").parse().unwrap();
        let _a = udp(v4).unwrap();
        match udp(v6) {
            Ok(_) => {}
            // Hosts without IPv6 can't run this part.
            Err(e) if crate::config::family_unavailable(&v6, &e) => {}
            Err(e) => panic!("{e}"),
        }
        let _t4 = tcp(v4).unwrap();
        let _ = tcp(v6);
    }
}
