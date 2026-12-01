//! Candidate gathering for servers.
//!
//! Servers normally know their addresses, so host candidates come from the
//! bind address plus optional announced (public / NAT 1:1) IPs. Server
//! reflexive candidates are discovered with a STUN binding request using the
//! RFC 8489 retransmission schedule. TURN relays are a client concern: pass
//! them to browsers via `iceServers`.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::candidate::Candidate;
use crate::libs::stun::{Class, Message, MessageBuilder, Method};
use crate::utils::error::{Error, Result};
use crate::utils::helpers::random;

/// Build host candidates. Unspecified bind addresses (0.0.0.0) are replaced
/// by the announced IPs; at least one concrete IP is required.
pub fn host_candidates(bound: SocketAddr, announced: &[IpAddr]) -> Result<Vec<Candidate>> {
    let mut ips: Vec<IpAddr> = announced.to_vec();
    if !bound.ip().is_unspecified() && !ips.contains(&bound.ip()) {
        ips.insert(0, bound.ip());
    }
    if ips.is_empty() {
        return Err(Error::State(
            "bind address is unspecified: configure announcedIps".into(),
        ));
    }
    Ok(ips
        .into_iter()
        .enumerate()
        .map(|(i, ip)| Candidate::host(SocketAddr::new(ip, bound.port()), 65535 - i as u16))
        .collect())
}

/// Query a STUN server for our reflexive address on `socket`.
/// Must run before the socket's receive loop starts consuming packets.
pub async fn server_reflexive(socket: &UdpSocket, stun_server: SocketAddr) -> Result<Candidate> {
    let txid = random::bytes::<12>();
    let req = MessageBuilder::new(Class::Request, Method::Binding, txid)
        .fingerprint()
        .build();
    let base = socket.local_addr()?;
    let mut rto = Duration::from_millis(500);
    let mut buf = [0u8; 1500];
    for _ in 0..4 {
        socket.send_to(&req, stun_server).await?;
        let deadline = tokio::time::Instant::now() + rto;
        while let Ok(Ok((n, from))) = timeout(
            deadline - tokio::time::Instant::now(),
            socket.recv_from(&mut buf),
        )
        .await
        {
            if from != stun_server {
                continue;
            }
            let Ok(msg) = Message::decode(&buf[..n]) else {
                continue;
            };
            if msg.transaction_id == txid && msg.class == Class::Success {
                let mapped = msg
                    .xor_mapped_address()
                    .ok_or_else(|| Error::Malformed("no XOR-MAPPED-ADDRESS".into()))?;
                return Ok(Candidate::server_reflexive(mapped, base, 65535));
            }
        }
        rto *= 2;
    }
    Err(Error::Io(format!(
        "STUN server {stun_server} did not answer"
    )))
}
