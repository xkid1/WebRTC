use std::net::SocketAddr;

use hmac::{Hmac, Mac};
use sha1::Sha1;

use super::attributes::{attr, decode_xor_address, encode_xor_address, Attribute, ErrorCode};
use crate::utils::error::{malformed, Error, Result};
use crate::utils::helpers::{crc32, ByteReader, ByteWriter};

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
const HEADER_LEN: usize = 20;
const FINGERPRINT_XOR: u32 = 0x5354_554E;
const MI_LEN: usize = 20;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Request,
    Indication,
    Success,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Binding,
    Other(u16),
}

impl Method {
    fn code(self) -> u16 {
        match self {
            Method::Binding => 0x001,
            Method::Other(c) => c,
        }
    }
}

fn encode_type(class: Class, method: Method) -> u16 {
    let m = method.code();
    let c: u16 = match class {
        Class::Request => 0b00,
        Class::Indication => 0b01,
        Class::Success => 0b10,
        Class::Error => 0b11,
    };
    (m & 0x000F) | ((m & 0x0070) << 1) | ((m & 0x0F80) << 2) | ((c & 1) << 4) | ((c & 2) << 7)
}

fn decode_type(t: u16) -> (Class, Method) {
    let c = ((t >> 4) & 1) | ((t >> 7) & 2);
    let m = (t & 0x000F) | ((t >> 1) & 0x0070) | ((t >> 2) & 0x0F80);
    let class = match c {
        0 => Class::Request,
        1 => Class::Indication,
        2 => Class::Success,
        _ => Class::Error,
    };
    let method = if m == 0x001 {
        Method::Binding
    } else {
        Method::Other(m)
    };
    (class, method)
}

/// A decoded STUN message. `raw` is retained so integrity can be verified
/// over the exact bytes received.
#[derive(Debug, Clone)]
pub struct Message {
    pub class: Class,
    pub method: Method,
    pub transaction_id: [u8; 12],
    /// Every attribute as received. Private on purpose: attributes placed
    /// after MESSAGE-INTEGRITY are not covered by it (RFC 8489 §14.5), so
    /// callers must go through [`Message::attributes`] / [`Message::get`].
    attributes: Vec<Attribute>,
    /// Index of the first MESSAGE-INTEGRITY attribute, if any.
    integrity_index: Option<usize>,
    raw: Vec<u8>,
    /// Byte offset of each attribute's header in `raw`, same order as `attributes`.
    offsets: Vec<usize>,
}

impl Message {
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(buf);
        let t = r.u16()?;
        if t & 0xC000 != 0 {
            return Err(malformed("STUN: top bits must be zero"));
        }
        let len = r.u16()? as usize;
        if r.u32()? != MAGIC_COOKIE {
            return Err(malformed("STUN: bad magic cookie"));
        }
        if !len.is_multiple_of(4) || HEADER_LEN + len != buf.len() {
            return Err(malformed("STUN: length mismatch"));
        }
        let mut transaction_id = [0u8; 12];
        transaction_id.copy_from_slice(r.take(12)?);

        let mut attributes = Vec::new();
        let mut offsets = Vec::new();
        while r.remaining() > 0 {
            let off = r.position();
            let kind = r.u16()?;
            let alen = r.u16()? as usize;
            let value = r.take(alen)?.to_vec();
            r.skip((4 - alen % 4) % 4)?;
            attributes.push(Attribute { kind, value });
            offsets.push(off);
        }
        let (class, method) = decode_type(t);
        let integrity_index = attributes
            .iter()
            .position(|a| a.kind == attr::MESSAGE_INTEGRITY);
        Ok(Self {
            class,
            method,
            transaction_id,
            attributes,
            integrity_index,
            raw: buf.to_vec(),
            offsets,
        })
    }

    /// Attributes that may be trusted: when the message carries
    /// MESSAGE-INTEGRITY, only those before it (the HMAC does not cover
    /// anything after it, so an on-path attacker can append attributes and
    /// recompute FINGERPRINT) plus FINGERPRINT itself. MESSAGE-INTEGRITY is
    /// included; it is what [`Message::verify_integrity`] checks.
    pub fn attributes(&self) -> impl Iterator<Item = &Attribute> {
        let covered = self
            .integrity_index
            .map_or(self.attributes.len(), |i| i + 1);
        self.attributes
            .iter()
            .enumerate()
            .filter(move |(i, a)| *i < covered || a.kind == attr::FINGERPRINT)
            .map(|(_, a)| a)
    }

    /// Every attribute as received, including unauthenticated ones after
    /// MESSAGE-INTEGRITY. For diagnostics and tests only.
    pub fn all_attributes_untrusted(&self) -> &[Attribute] {
        &self.attributes
    }

    pub fn get(&self, kind: u16) -> Option<&[u8]> {
        self.attributes()
            .find(|a| a.kind == kind)
            .map(|a| a.value.as_slice())
    }

    pub fn has(&self, kind: u16) -> bool {
        self.get(kind).is_some()
    }

    pub fn username(&self) -> Option<&str> {
        self.get(attr::USERNAME)
            .and_then(|v| std::str::from_utf8(v).ok())
    }

    pub fn priority(&self) -> Option<u32> {
        self.get(attr::PRIORITY)
            .filter(|v| v.len() == 4)
            .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    }

    pub fn ice_tiebreaker(&self) -> Option<(bool, u64)> {
        let decode = |v: &[u8]| <[u8; 8]>::try_from(v).ok().map(u64::from_be_bytes);
        if let Some(v) = self.get(attr::ICE_CONTROLLING).and_then(decode) {
            return Some((true, v));
        }
        self.get(attr::ICE_CONTROLLED)
            .and_then(decode)
            .map(|v| (false, v))
    }

    pub fn xor_mapped_address(&self) -> Option<SocketAddr> {
        self.get(attr::XOR_MAPPED_ADDRESS)
            .and_then(|v| decode_xor_address(v, &self.transaction_id).ok())
    }

    pub fn error_code(&self) -> Option<ErrorCode> {
        self.get(attr::ERROR_CODE)
            .and_then(|v| ErrorCode::decode(v).ok())
    }

    fn index_of(&self, kind: u16) -> Option<usize> {
        if kind == attr::MESSAGE_INTEGRITY {
            return self.integrity_index;
        }
        self.attributes.iter().position(|a| a.kind == kind)
    }

    /// Verify MESSAGE-INTEGRITY with a short-term credential key (the ICE password).
    /// Constant-time comparison via `Mac::verify_slice`.
    pub fn verify_integrity(&self, key: &[u8]) -> Result<()> {
        let idx = self
            .index_of(attr::MESSAGE_INTEGRITY)
            .ok_or_else(|| Error::Auth("no MESSAGE-INTEGRITY".into()))?;
        let off = self.offsets[idx];
        let expected = &self.attributes[idx].value;
        if expected.len() != MI_LEN {
            return Err(Error::Auth("bad MESSAGE-INTEGRITY length".into()));
        }
        let mut header = self.raw[..off].to_vec();
        let adj_len = (off + 4 + MI_LEN - HEADER_LEN) as u16;
        header[2..4].copy_from_slice(&adj_len.to_be_bytes());
        let mut mac = HmacSha1::new_from_slice(key).map_err(|e| Error::Auth(e.to_string()))?;
        mac.update(&header);
        mac.verify_slice(expected)
            .map_err(|_| Error::Auth("MESSAGE-INTEGRITY mismatch".into()))
    }

    /// Verify FINGERPRINT if present. Returns `Ok(false)` if absent.
    pub fn verify_fingerprint(&self) -> Result<bool> {
        let Some(idx) = self.index_of(attr::FINGERPRINT) else {
            return Ok(false);
        };
        if idx != self.attributes.len() - 1 {
            return Err(malformed("FINGERPRINT must be last"));
        }
        let off = self.offsets[idx];
        let v = &self.attributes[idx].value;
        if v.len() != 4 {
            return Err(malformed("bad FINGERPRINT length"));
        }
        let mut data = self.raw[..off].to_vec();
        let adj = (off + 8 - HEADER_LEN) as u16;
        data[2..4].copy_from_slice(&adj.to_be_bytes());
        let got = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
        if crc32(&data) ^ FINGERPRINT_XOR == got {
            Ok(true)
        } else {
            Err(Error::Auth("FINGERPRINT mismatch".into()))
        }
    }
}

/// Fluent encoder. Integrity and fingerprint are appended by [`MessageBuilder::build`].
#[derive(Debug)]
pub struct MessageBuilder {
    class: Class,
    method: Method,
    transaction_id: [u8; 12],
    attrs: Vec<Attribute>,
    integrity_key: Option<Vec<u8>>,
    fingerprint: bool,
}

impl MessageBuilder {
    pub fn new(class: Class, method: Method, transaction_id: [u8; 12]) -> Self {
        Self {
            class,
            method,
            transaction_id,
            attrs: Vec::new(),
            integrity_key: None,
            fingerprint: false,
        }
    }

    /// Reply skeleton that echoes the request transaction id.
    pub fn response_to(req: &Message, class: Class) -> Self {
        Self::new(class, req.method, req.transaction_id)
    }

    pub fn attr(mut self, kind: u16, value: impl Into<Vec<u8>>) -> Self {
        self.attrs.push(Attribute {
            kind,
            value: value.into(),
        });
        self
    }

    pub fn username(self, u: &str) -> Self {
        self.attr(attr::USERNAME, u.as_bytes())
    }
    pub fn software(self, s: &str) -> Self {
        self.attr(attr::SOFTWARE, s.as_bytes())
    }
    pub fn priority(self, p: u32) -> Self {
        self.attr(attr::PRIORITY, p.to_be_bytes())
    }
    pub fn use_candidate(self) -> Self {
        self.attr(attr::USE_CANDIDATE, Vec::new())
    }
    pub fn ice_controlling(self, tie: u64) -> Self {
        self.attr(attr::ICE_CONTROLLING, tie.to_be_bytes())
    }
    pub fn ice_controlled(self, tie: u64) -> Self {
        self.attr(attr::ICE_CONTROLLED, tie.to_be_bytes())
    }
    /// UNKNOWN-ATTRIBUTES (RFC 8489 §14.9) listing comprehension-required types.
    pub fn unknown_attributes(self, kinds: &[u16]) -> Self {
        let v: Vec<u8> = kinds.iter().flat_map(|k| k.to_be_bytes()).collect();
        self.attr(attr::UNKNOWN_ATTRIBUTES, v)
    }
    pub fn error(self, code: u16, reason: &str) -> Self {
        let v = ErrorCode {
            code,
            reason: reason.into(),
        }
        .encode();
        self.attr(attr::ERROR_CODE, v)
    }
    pub fn xor_mapped_address(self, addr: SocketAddr) -> Self {
        let v = encode_xor_address(addr, &self.transaction_id);
        self.attr(attr::XOR_MAPPED_ADDRESS, v)
    }
    pub fn integrity(mut self, key: &[u8]) -> Self {
        self.integrity_key = Some(key.to_vec());
        self
    }
    pub fn fingerprint(mut self) -> Self {
        self.fingerprint = true;
        self
    }

    /// Encode the message. If it cannot be encoded (an attribute value or
    /// the whole body would exceed the 16-bit STUN length fields) this
    /// returns an empty `Vec`, which is never a valid STUN packet; use
    /// [`MessageBuilder::try_build`] to observe the error. Messages made only
    /// from the typed helpers (short usernames, capped ERROR-CODE reasons)
    /// always fit.
    pub fn build(self) -> Vec<u8> {
        self.try_build().unwrap_or_default()
    }

    /// Fallible [`MessageBuilder::build`]: never truncates a length field.
    pub fn try_build(self) -> Result<Vec<u8>> {
        let mut w = ByteWriter::with_capacity(128);
        w.u16(encode_type(self.class, self.method))
            .u16(0)
            .u32(MAGIC_COOKIE)
            .bytes(&self.transaction_id);
        for a in &self.attrs {
            push_attr(&mut w, a.kind, &a.value)?;
        }
        let mut buf = w.finish();

        if let Some(key) = self.integrity_key {
            let l = buf.len() - HEADER_LEN + 4 + MI_LEN;
            set_len(&mut buf, l)?;
            let mut mac = HmacSha1::new_from_slice(&key).expect(
                "HMAC-SHA1 accepts keys of any length (RFC 2104), new_from_slice cannot fail",
            );
            mac.update(&buf);
            let tag = mac.finalize().into_bytes();
            let mut w = ByteWriter::default();
            push_attr(&mut w, attr::MESSAGE_INTEGRITY, &tag)?;
            buf.extend_from_slice(&w.finish());
        }
        if self.fingerprint {
            let l = buf.len() - HEADER_LEN + 8;
            set_len(&mut buf, l)?;
            let crc = crc32(&buf) ^ FINGERPRINT_XOR;
            let mut w = ByteWriter::default();
            push_attr(&mut w, attr::FINGERPRINT, &crc.to_be_bytes())?;
            buf.extend_from_slice(&w.finish());
        }
        let l = buf.len() - HEADER_LEN;
        set_len(&mut buf, l)?;
        Ok(buf)
    }
}

fn push_attr(w: &mut ByteWriter, kind: u16, value: &[u8]) -> Result<()> {
    let len = u16::try_from(value.len())
        .map_err(|_| Error::Limit("STUN attribute value over 65535 bytes".into()))?;
    w.u16(kind).u16(len).bytes(value);
    for _ in 0..(4 - value.len() % 4) % 4 {
        w.u8(0);
    }
    Ok(())
}

fn set_len(buf: &mut [u8], len: usize) -> Result<()> {
    let len = u16::try_from(len)
        .map_err(|_| Error::Limit("STUN message body over 65535 bytes".into()))?;
    buf[2..4].copy_from_slice(&len.to_be_bytes());
    Ok(())
}
