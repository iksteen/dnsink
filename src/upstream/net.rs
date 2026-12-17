//! The I/O seam between the upstream client and the network, so the same
//! client code runs against real sockets and the simulated network.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// A UDP socket used for exactly one outgoing query.
pub trait UdpChannel: Send {
    fn send(&mut self, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// Next datagram and its source address.
    fn recv(&mut self) -> impl Future<Output = io::Result<(Vec<u8>, SocketAddr)>> + Send;
}

pub trait Network: Send + Sync + 'static {
    type Udp: UdpChannel;

    /// Bind a fresh UDP socket on `local_port` for talking to `server`.
    fn bind_udp(
        &self,
        local_port: u16,
        server: SocketAddr,
    ) -> impl Future<Output = io::Result<Self::Udp>> + Send;

    /// One query/response exchange over TCP (length-prefixed). The caller
    /// applies the timeout.
    fn tcp_exchange(
        &self,
        server: SocketAddr,
        query: &[u8],
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
}

/// Real sockets.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealNetwork;

pub struct RealUdp(UdpSocket);

impl UdpChannel for RealUdp {
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.send(data).await.map(|_| ())
    }

    async fn recv(&mut self) -> io::Result<(Vec<u8>, SocketAddr)> {
        let mut buf = vec![0u8; 65535];
        let (len, from) = self.0.recv_from(&mut buf).await?;
        buf.truncate(len);
        Ok((buf, from))
    }
}

impl Network for RealNetwork {
    type Udp = RealUdp;

    async fn bind_udp(&self, local_port: u16, server: SocketAddr) -> io::Result<RealUdp> {
        let local: IpAddr = match server {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let sock = UdpSocket::bind((local, local_port)).await?;
        // Connecting makes the kernel drop datagrams from other sources;
        // the client still checks the source itself.
        sock.connect(server).await?;
        Ok(RealUdp(sock))
    }

    async fn tcp_exchange(&self, server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
        let mut stream = TcpStream::connect(server).await?;
        stream.set_nodelay(true)?;
        let len =
            u16::try_from(query.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(query);
        stream.write_all(&framed).await?;
        let len = stream.read_u16().await? as usize;
        let mut resp = vec![0u8; len];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    }
}
