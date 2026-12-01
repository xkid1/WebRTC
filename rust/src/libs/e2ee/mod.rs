//! End-to-end media encryption with SFrame (RFC 9605), cipher suite
//! `AES_128_GCM_SHA256_128` (0x0004), plus X25519 key agreement helpers.
//!
//! DTLS-SRTP only protects each hop: an SFU decrypts SRTP to route packets.
//! SFrame encrypts each *encoded frame* before packetization so the SFU only
//! ever sees ciphertext. The TypeScript package implements the identical
//! format on WebCrypto for browsers; both are cross-tested.
//!
//! Wire format of a protected frame:
//! `clear_prefix || sframe_header || AES-GCM(ciphertext || tag)` with
//! `AAD = clear_prefix || sframe_header`. `clear_prefix` is a per-codec number
//! of bytes left readable (e.g. VP8 payload descriptor) and is authenticated.
//!
//! # Conformance with RFC 9605
//!
//! The header encoding (§4.3), key schedule (§4.4.2), nonce construction
//! (§4.4.3) and cipher suite parameters (§4.5, `Nk = 16`, `Nn = 12`,
//! `Nt = 16`) follow RFC 9605; `derive_key_salt` and `encode_header` are
//! checked against the RFC 9605 Appendix C.3 test vector.
//!
//! The clear prefix is an **extension that deviates** from RFC 9605 §4.4.3:
//!
//! * The RFC defines `aad = header || metadata`, where `metadata` is
//!   application data that is *not* transmitted inside the SFrame ciphertext
//!   (`sframe_ciphertext = header || ciphertext`).
//! * This crate authenticates `aad = clear_prefix || header` (prefix *first*)
//!   and transmits the prefix in front of the header.
//!
//! With `clear_prefix = 0` the AAD is the header alone and every protected
//! frame is a byte-exact RFC 9605 SFrame ciphertext with empty metadata. With
//! a non-zero prefix, an RFC 9605 peer cannot verify the tag even if it passes
//! the prefix as metadata, because the AAD order differs. This format is kept
//! as-is because the TypeScript package (`package/src/libs/e2ee/sframe.ts`)
//! implements the same order and the two are cross-tested.
//!
//! # Zeroization
//!
//! Returned secrets (`KeyPair::secret_bytes`, `derive_pairwise_secret`,
//! `ratchet`), derived SFrame key/salt temporaries, stored salts and the
//! decrypted plaintext buffer are wiped on drop; the expanded AES key
//! schedule is wiped by the `aes` crate's `zeroize` feature. Not wiped:
//!
//! * the GHASH/POLYVAL subkey `H` inside `ghash`/`polyval` (needs their
//!   `zeroize` features enabled in `Cargo.toml`);
//! * HKDF/HMAC and SHA-256 internal state (PRK, block buffers), which the
//!   RustCrypto `hkdf`/`hmac`/`sha2` crates do not zeroize;
//! * the plaintext frame returned by `SframeReceiver::decrypt`, which the
//!   caller owns.

mod keys;
mod sframe;

pub use keys::{derive_pairwise_secret, ratchet, safety_number, KeyPair};
pub use sframe::{
    decode_header, derive_key_salt, encode_header, sender_fingerprint, SframeReceiver,
    SframeSender, CIPHER_SUITE, MIN_BASE_KEY_LEN,
};

#[cfg(test)]
mod tests;
