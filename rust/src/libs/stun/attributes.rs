use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::message::MAGIC_COOKIE;
use crate::utils::error::{malformed, Result};
use crate::utils::helpers::ByteReader;

/// Attribute type codes.
pub mod attr {
    pub const MAPPED_ADDRESS: u16 = 0x0001;
    pub const USERNAME: u16 = 0x0006;
    pub const MESSAGE_INTEGRITY: u16 = 0x0008;
    pub const ERROR_CODE: u16 = 0x0009;
    pub const UNKNOWN_ATTRIBUTES: u16 = 0x000A;
    pub const XOR_MAPPED_ADDRESS: u16 = 0x0020;
    pub const PRIORITY: u16 = 0x0024;
    pub const USE_CANDIDATE: u16 = 0x0025;
    pub const SOFTWARE: u16 = 0x8022;
    pub const FINGERPRINT: u16 = 0x8028;
    pub const ICE_CONTROLLED: u16 = 0x8029;
    pub const ICE_CONTROLLING: u16 = 0x802A;
}

/// Raw TLV attribute. Typed helpers live on [`super::Message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub kind: u16,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorCode {
    pub code: u16,
    pub reason: String,
}

impl ErrorCode {
    pub const BAD_REQUEST: u16 = 400;
    pub const UNAUTHORIZED: u16 = 401;
    pub const UNKNOWN_ATTRIBUTE: u16 = 420;
    pub const ROLE_CONFLICT: u16 = 487;

    /// Longest reason phrase written (RFC 8489 allows 763 bytes; error
    /// replies stay small so they never amplify).
    pub const MAX_REASON_BYTES: usize = 128;

    /// Encode; the code is clamped to 300..=699 and the reason truncated at a
    /// character boundary to [`Self::MAX_REASON_BYTES`].
    pub fn encode(&self) -> Vec<u8> {
        let code = self.code.clamp(300, 699);
        let mut end = self.reason.len().min(Self::MAX_REASON_BYTES);
        while !self.reason.is_char_boundary(end) {
            end -= 1;
        }
        // `code / 100` is 3..=6, `code % 100` is 0..=99: both fit in u8.
        let mut v = vec![0, 0, (code / 100) as u8, (code % 100) as u8];
        v.extend_from_slice(&self.reason.as_bytes()[..end]);
        v
    }

    pub fn decode(v: &[u8]) -> Result<Self> {
        if v.len() < 4 {
            return Err(malformed("ERROR-CODE too short"));
        }
        let code = (v[2] & 0x7) as u16 * 100 + v[3] as u16;
        Ok(Self {
            code,
            reason: String::from_utf8_lossy(&v[4..]).into_owned(),
        })
    }
}

/// Encode XOR-MAPPED-ADDRESS.
pub fn encode_xor_address(addr: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let cookie = MAGIC_COOKIE.to_be_bytes();
    let port = addr.port() ^ (MAGIC_COOKIE >> 16) as u16;
    let mut v = Vec::with_capacity(20);
    match addr.ip() {
        IpAddr::V4(ip) => {
            v.extend_from_slice(&[0, 0x01]);
            v.extend_from_slice(&port.to_be_bytes());
            for (i, o) in ip.octets().iter().enumerate() {
                v.push(o ^ cookie[i]);
            }
        }
        IpAddr::V6(ip) => {
            v.extend_from_slice(&[0, 0x02]);
            v.extend_from_slice(&port.to_be_bytes());
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&cookie);
            key[4..].copy_from_slice(txid);
            for (i, o) in ip.octets().iter().enumerate() {
                v.push(o ^ key[i]);
            }
        }
    }
    v
}

/// Decode XOR-MAPPED-ADDRESS.
pub fn decode_xor_address(v: &[u8], txid: &[u8; 12]) -> Result<SocketAddr> {
    let mut r = ByteReader::new(v);
    r.skip(1)?;
    let family = r.u8()?;
    let port = r.u16()? ^ (MAGIC_COOKIE >> 16) as u16;
    let cookie = MAGIC_COOKIE.to_be_bytes();
    match family {
        0x01 => {
            let b = r.take(4)?;
            let ip = Ipv4Addr::new(
                b[0] ^ cookie[0],
                b[1] ^ cookie[1],
                b[2] ^ cookie[2],
                b[3] ^ cookie[3],
            );
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 => {
            let b = r.take(16)?;
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&cookie);
            key[4..].copy_from_slice(txid);
            let mut o = [0u8; 16];
            for i in 0..16 {
                o[i] = b[i] ^ key[i];
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port))
        }
        f => Err(malformed(format!("unknown address family {f}"))),
    }
}
