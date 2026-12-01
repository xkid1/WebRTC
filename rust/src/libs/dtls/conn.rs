//! Adapter that lets DTLS run on a shared, demultiplexed UDP socket.
//!
//! The transport receives every datagram on one socket and pushes DTLS
//! records (first byte 20..=63, RFC 7983) into the session's channel; DTLS
//! output is written back to the session's currently selected address.

use std::any::Any;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock, RwLockReadGuard};

use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use webrtc_util::conn::Conn;

type UResult<T> = std::result::Result<T, webrtc_util::Error>;

/// Read the shared remote address, tolerating a poisoned lock: the guarded
/// value is a plain `SocketAddr`, always valid.
fn remote_guard(l: &RwLock<SocketAddr>) -> RwLockReadGuard<'_, SocketAddr> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug)]
enum Sink {
    Udp(Arc<UdpSocket>),
    /// In-memory peer (unit tests only).
    #[cfg(test)]
    Channel(mpsc::Sender<Vec<u8>>),
}

/// A [`Conn`] over a demultiplexed datagram channel and a shared UDP socket.
#[derive(Debug)]
pub struct PacketConn {
    inbound: Mutex<mpsc::Receiver<Vec<u8>>>,
    sink: Sink,
    remote: Arc<RwLock<SocketAddr>>,
    local: SocketAddr,
}

impl PacketConn {
    /// Bridge a shared UDP socket. `remote` may be updated when ICE
    /// re-nominates a different path; DTLS follows it transparently.
    pub fn new(
        inbound: mpsc::Receiver<Vec<u8>>,
        socket: Arc<UdpSocket>,
        remote: Arc<RwLock<SocketAddr>>,
    ) -> Self {
        let local = socket
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        Self {
            inbound: Mutex::new(inbound),
            sink: Sink::Udp(socket),
            remote,
            local,
        }
    }
}

/// In-memory connected pair (unit tests only).
#[cfg(test)]
pub fn pipe() -> (Arc<dyn Conn + Send + Sync>, Arc<dyn Conn + Send + Sync>) {
    let (atx, arx) = mpsc::channel(256);
    let (btx, brx) = mpsc::channel(256);
    let addr = Arc::new(RwLock::new(SocketAddr::from(([127, 0, 0, 1], 9))));
    let local = SocketAddr::from(([127, 0, 0, 1], 9));
    let a = PacketConn {
        inbound: Mutex::new(arx),
        sink: Sink::Channel(btx),
        remote: addr.clone(),
        local,
    };
    let b = PacketConn {
        inbound: Mutex::new(brx),
        sink: Sink::Channel(atx),
        remote: addr,
        local,
    };
    (Arc::new(a), Arc::new(b))
}

#[async_trait]
impl Conn for PacketConn {
    async fn connect(&self, _addr: SocketAddr) -> UResult<()> {
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> UResult<usize> {
        let pkt = self
            .inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or(webrtc_util::Error::ErrUseClosedNetworkConn)?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok(n)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> UResult<(usize, SocketAddr)> {
        let n = self.recv(buf).await?;
        Ok((n, *remote_guard(&self.remote)))
    }

    async fn send(&self, buf: &[u8]) -> UResult<usize> {
        match &self.sink {
            Sink::Udp(s) => {
                let to = *remote_guard(&self.remote);
                Ok(s.send_to(buf, to).await?)
            }
            #[cfg(test)]
            Sink::Channel(tx) => {
                tx.send(buf.to_vec())
                    .await
                    .map_err(|_| webrtc_util::Error::ErrUseClosedNetworkConn)?;
                Ok(buf.len())
            }
        }
    }

    async fn send_to(&self, buf: &[u8], _target: SocketAddr) -> UResult<usize> {
        self.send(buf).await
    }

    fn local_addr(&self) -> UResult<SocketAddr> {
        Ok(self.local)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(*remote_guard(&self.remote))
    }

    async fn close(&self) -> UResult<()> {
        self.inbound.lock().await.close();
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}
