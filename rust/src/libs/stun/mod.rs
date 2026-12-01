//! STUN (RFC 8489) message codec with ICE extensions (RFC 8445).
//!
//! Supports short-term credential MESSAGE-INTEGRITY (HMAC-SHA1) and
//! FINGERPRINT (CRC-32), which is everything ICE connectivity checks need.

mod attributes;
mod message;

pub use attributes::{attr, Attribute, ErrorCode};
pub use message::{Class, Message, MessageBuilder, Method, MAGIC_COOKIE};

/// RFC 7983 demultiplexing: first byte 0..=3 is STUN.
pub fn is_stun(packet: &[u8]) -> bool {
    packet.len() >= 20 && packet[0] < 4 && packet[4..8] == MAGIC_COOKIE.to_be_bytes()
}

#[cfg(test)]
mod tests;
