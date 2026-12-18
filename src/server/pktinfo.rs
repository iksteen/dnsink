//! UDP replies that come from the address the query was sent to.
//!
//! On a wildcard socket the kernel picks a reply's source address from the
//! routing table. On a host with several addresses (two on one network, or
//! IPv6 with its temporary addresses) that can be a different one than the
//! client asked, and clients ignore such replies. `IP_PKTINFO` and
//! `IPV6_PKTINFO` (RFC 3542) tell us the address a query arrived on, and let
//! us send the reply from it.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd};

use nix::libc;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// Ask the kernel to report the local address of every datagram.
pub fn enable(socket: &impl AsFd, ipv6: bool) -> io::Result<()> {
    if ipv6 {
        setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
    } else {
        setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;
    }
    Ok(())
}

/// Receives datagrams along with the local address they were sent to.
pub struct Receiver {
    control: Vec<u8>,
}

impl Default for Receiver {
    fn default() -> Receiver {
        Receiver {
            // Also fits the smaller in_pktinfo: a socket is one family.
            control: nix::cmsg_space!(libc::in6_pktinfo),
        }
    }
}

impl Receiver {
    /// One datagram: its length, its sender, and the local address it was
    /// sent to if the socket reports that (see [`enable`]).
    pub async fn recv_from(
        &mut self,
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
        socket
            .async_io(Interest::READABLE, || {
                let mut iov = [IoSliceMut::new(buf)];
                let msg = recvmsg::<SockaddrStorage>(
                    socket.as_raw_fd(),
                    &mut iov,
                    Some(&mut self.control),
                    MsgFlags::empty(),
                )?;
                let peer = msg
                    .address
                    .as_ref()
                    .and_then(to_std)
                    .ok_or_else(|| io::Error::other("datagram without a sender address"))?;
                let local = msg.cmsgs()?.find_map(|c| match c {
                    ControlMessageOwned::Ipv4PacketInfo(i) => {
                        Some(Ipv4Addr::from(i.ipi_addr.s_addr.to_ne_bytes()).into())
                    }
                    ControlMessageOwned::Ipv6PacketInfo(i) => {
                        Some(Ipv6Addr::from(i.ipi6_addr.s6_addr).into())
                    }
                    _ => None,
                });
                Ok((msg.bytes, peer, local))
            })
            .await
    }
}

/// Send `data` to `peer` from the local address `from`. If the kernel won't
/// send from there, it picks the source itself: `from` is a broadcast or
/// multicast address, or was removed since the query came in.
pub async fn send_to(
    socket: &UdpSocket,
    data: &[u8],
    peer: SocketAddr,
    from: Option<IpAddr>,
) -> io::Result<()> {
    if let Some(from) = from {
        let to = SockaddrStorage::from(peer);
        let sent = socket
            .async_io(Interest::WRITABLE, || {
                let iov = [IoSlice::new(data)];
                let send = |control: ControlMessage| {
                    sendmsg(
                        socket.as_raw_fd(),
                        &iov,
                        &[control],
                        MsgFlags::empty(),
                        Some(&to),
                    )
                };
                // Interface 0: the routing table still picks the interface.
                Ok(match from {
                    IpAddr::V4(ip) => {
                        let addr = |ip: Ipv4Addr| libc::in_addr {
                            s_addr: u32::from_ne_bytes(ip.octets()),
                        };
                        send(ControlMessage::Ipv4PacketInfo(&libc::in_pktinfo {
                            ipi_ifindex: 0,
                            ipi_spec_dst: addr(ip),
                            ipi_addr: addr(Ipv4Addr::UNSPECIFIED),
                        }))
                    }
                    IpAddr::V6(ip) => send(ControlMessage::Ipv6PacketInfo(&libc::in6_pktinfo {
                        ipi6_addr: libc::in6_addr {
                            s6_addr: ip.octets(),
                        },
                        ipi6_ifindex: 0,
                    })),
                }?)
            })
            .await;
        match sent {
            Ok(_) => return Ok(()),
            Err(e) => tracing::debug!("can't reply from {from}: {e}"),
        }
    }
    socket.send_to(data, peer).await.map(drop)
}

fn to_std(addr: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(a) = addr.as_sockaddr_in() {
        return Some(SocketAddr::V4((*a).into()));
    }
    addr.as_sockaddr_in6().map(|a| SocketAddr::V6((*a).into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::bind;

    async fn received(listen: &str, ask: &str) -> (UdpSocket, SocketAddr, Option<IpAddr>) {
        let server = bind::udp(listen.parse().unwrap()).unwrap();
        let port = server.local_addr().unwrap().port();
        let asked = SocketAddr::new(ask.parse().unwrap(), port);
        let client = UdpSocket::bind(SocketAddr::new(asked.ip(), 0))
            .await
            .unwrap();
        client.send_to(b"query", asked).await.unwrap();
        let mut buf = [0u8; 16];
        let (len, peer, local) = Receiver::default()
            .recv_from(&server, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf[..len], b"query");
        assert_eq!(peer, client.local_addr().unwrap());

        send_to(&server, b"reply", peer, local).await.unwrap();
        let (len, from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..len], from), (&b"reply"[..], asked));
        (server, peer, local)
    }

    #[tokio::test]
    async fn reports_the_ipv4_address_that_was_asked() {
        let (_, _, local) = received("0.0.0.0:0", "127.0.0.1").await;
        assert_eq!(local, Some("127.0.0.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn reports_the_ipv6_address_that_was_asked() {
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            return; // no IPv6 on this host
        }
        let (_, _, local) = received("[::]:0", "::1").await;
        assert_eq!(local, Some("::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn falls_back_when_the_address_cant_be_a_source() {
        let server = bind::udp("0.0.0.0:0".parse().unwrap()).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        // Broadcast, and an address this host doesn't have (TEST-NET-1).
        for from in ["255.255.255.255", "192.0.2.1"] {
            let from = Some(from.parse().unwrap());
            send_to(&server, b"reply", peer, from).await.unwrap();
            let mut buf = [0u8; 16];
            let (len, _) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"reply");
        }
    }
}
