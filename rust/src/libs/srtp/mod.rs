//! SRTP / SRTCP (RFC 3711) with the `SRTP_AES128_CM_HMAC_SHA1_80` profile,
//! the mandatory-to-implement WebRTC profile (RFC 8827).
//!
//! * Key derivation (§4.3) with KDR = 0.
//! * Rollover counter estimation (§3.3.1, Appendix A).
//! * 64-packet sliding replay window (§3.3.2).
//! * Authentication before decryption; tags compared in constant time.

mod context;
mod kdf;

pub use context::{SrtpContext, SrtpKeys, AUTH_TAG_LEN, MASTER_KEY_LEN, MASTER_SALT_LEN};
pub use kdf::{aes_cm_keystream_xor, derive};

#[cfg(test)]
mod tests;
