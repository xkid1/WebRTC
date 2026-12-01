use std::fmt;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::utils::error::{malformed, Result};
use crate::utils::helpers::crc32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateType {
    Host,
    Srflx,
    Prflx,
    Relay,
}

impl CandidateType {
    /// RFC 8445 §5.1.2.2 recommended type preferences.
    pub fn preference(self) -> u32 {
        match self {
            CandidateType::Host => 126,
            CandidateType::Prflx => 110,
            CandidateType::Srflx => 100,
            CandidateType::Relay => 0,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            CandidateType::Host => "host",
            CandidateType::Srflx => "srflx",
            CandidateType::Prflx => "prflx",
            CandidateType::Relay => "relay",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub foundation: String,
    pub component: u16,
    pub transport: TransportProtocol,
    pub priority: u32,
    pub address: SocketAddr,
    pub kind: CandidateType,
    pub related: Option<SocketAddr>,
}

impl Candidate {
    /// RFC 8445 §5.1.2.1.
    pub fn compute_priority(kind: CandidateType, local_pref: u16, component: u16) -> u32 {
        (kind.preference() << 24) + ((local_pref as u32) << 8) + (256 - component.min(256) as u32)
    }

    /// Foundation: identical for candidates sharing type, base IP and transport (§5.1.1.3).
    pub fn compute_foundation(
        kind: CandidateType,
        base: IpAddr,
        transport: TransportProtocol,
    ) -> String {
        let key = format!("{}|{}|{:?}", kind.as_str(), base, transport);
        (crc32(key.as_bytes()) % 1_000_000_000).to_string()
    }

    pub fn host(address: SocketAddr, local_pref: u16) -> Self {
        Self {
            foundation: Self::compute_foundation(
                CandidateType::Host,
                address.ip(),
                TransportProtocol::Udp,
            ),
            component: 1,
            transport: TransportProtocol::Udp,
            priority: Self::compute_priority(CandidateType::Host, local_pref, 1),
            address,
            kind: CandidateType::Host,
            related: None,
        }
    }

    pub fn server_reflexive(mapped: SocketAddr, base: SocketAddr, local_pref: u16) -> Self {
        Self {
            foundation: Self::compute_foundation(
                CandidateType::Srflx,
                base.ip(),
                TransportProtocol::Udp,
            ),
            component: 1,
            transport: TransportProtocol::Udp,
            priority: Self::compute_priority(CandidateType::Srflx, local_pref, 1),
            address: mapped,
            kind: CandidateType::Srflx,
            related: Some(base),
        }
    }

    /// Parse the value of an `a=candidate:` line or the `candidate` field of
    /// an `RTCIceCandidate` (with or without the `candidate:` prefix).
    pub fn parse(s: &str) -> Result<Self> {
        let s = s
            .trim()
            .trim_start_matches("a=")
            .trim_start_matches("candidate:");
        let p: Vec<&str> = s.split_ascii_whitespace().collect();
        if p.len() < 8 || p[6] != "typ" {
            return Err(malformed("candidate: too few fields"));
        }
        let transport = match p[2].to_ascii_lowercase().as_str() {
            "udp" => TransportProtocol::Udp,
            "tcp" => TransportProtocol::Tcp,
            t => return Err(malformed(format!("candidate: transport {t}"))),
        };
        let ip: IpAddr = p[4].parse().map_err(|_| {
            malformed("candidate: address (mDNS names are not resolvable server-side)")
        })?;
        let port: u16 = p[5].parse().map_err(|_| malformed("candidate: port"))?;
        let kind = match p[7] {
            "host" => CandidateType::Host,
            "srflx" => CandidateType::Srflx,
            "prflx" => CandidateType::Prflx,
            "relay" => CandidateType::Relay,
            t => return Err(malformed(format!("candidate: type {t}"))),
        };
        let mut related_ip = None;
        let mut related_port = None;
        let mut i = 8;
        while i + 1 < p.len() {
            match p[i] {
                "raddr" => related_ip = p[i + 1].parse::<IpAddr>().ok(),
                "rport" => related_port = p[i + 1].parse::<u16>().ok(),
                _ => {}
            }
            i += 2;
        }
        Ok(Self {
            foundation: p[0].into(),
            component: p[1]
                .parse()
                .map_err(|_| malformed("candidate: component"))?,
            transport,
            priority: p[3].parse().map_err(|_| malformed("candidate: priority"))?,
            address: SocketAddr::new(ip, port),
            kind,
            related: related_ip
                .zip(related_port)
                .map(|(ip, port)| SocketAddr::new(ip, port)),
        })
    }
}

impl fmt::Display for Candidate {
    /// SDP attribute value (without `candidate:` prefix).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proto = match self.transport {
            TransportProtocol::Udp => "udp",
            TransportProtocol::Tcp => "tcp",
        };
        write!(
            f,
            "{} {} {} {} {} {} typ {}",
            self.foundation,
            self.component,
            proto,
            self.priority,
            self.address.ip(),
            self.address.port(),
            self.kind.as_str()
        )?;
        if let Some(r) = self.related {
            write!(f, " raddr {} rport {}", r.ip(), r.port())?;
        }
        if self.transport == TransportProtocol::Tcp {
            write!(f, " tcptype passive")?;
        }
        Ok(())
    }
}
