//! Key agreement and key lifecycle for SFrame.
//!
//! Group model ("sender keys"): every participant generates a random base
//! key, wraps it for each member with a pairwise X25519 secret, and ratchets
//! or rotates it when membership changes. The signaling server only relays
//! opaque wrapped keys.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::utils::error::{Error, Result};

const PAIRWISE_SALT: &[u8] = b"rtcstack e2ee v1 pairwise";
const RATCHET_INFO: &[u8] = b"rtcstack e2ee v1 ratchet";

/// X25519 identity key pair.
pub struct KeyPair {
    secret: StaticSecret,
    pub public: [u8; 32],
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field(
                "public",
                &crate::utils::helpers::bytes::to_hex(&self.public),
            )
            .finish()
    }
}

impl KeyPair {
    /// From 32 bytes of CSPRNG output (wasm callers pass `crypto.getRandomValues`).
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let secret = StaticSecret::from(seed);
        seed.zeroize();
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    #[cfg(feature = "native")]
    pub fn generate() -> Self {
        Self::from_seed(crate::utils::helpers::random::bytes::<32>())
    }

    /// Raw private key; wiped from memory when the returned value is dropped.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret.to_bytes())
    }
}

fn ordered<'a>(a: &'a [u8; 32], b: &'a [u8; 32]) -> (&'a [u8; 32], &'a [u8; 32]) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// Symmetric 32-byte secret shared by two identities. Both sides derive the
/// same value; rejects low-order public keys (all-zero shared secret).
/// The secret is wiped from memory when the returned value is dropped.
pub fn derive_pairwise_secret(
    me: &KeyPair,
    their_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let shared = me.secret.diffie_hellman(&PublicKey::from(*their_public));
    if bool::from(shared.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(Error::Auth("low-order X25519 public key".into()));
    }
    let (lo, hi) = ordered(&me.public, their_public);
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(lo);
    info.extend_from_slice(hi);
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(PAIRWISE_SALT), shared.as_bytes())
        .expand(&info, out.as_mut_slice())
        .expect("valid length");
    Ok(out)
}

/// One-way ratchet of a base key (forward secrecy on member join).
/// The new key is wiped from memory when the returned value is dropped.
pub fn ratchet(base_key: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut out = Zeroizing::new([0u8; 16]);
    Hkdf::<Sha256>::new(Some(&[]), base_key)
        .expand(RATCHET_INFO, out.as_mut_slice())
        .expect("valid length");
    out
}

/// Human-comparable safety number (12 groups of 5 digits) for out-of-band
/// verification of two identity keys; detects a MITM signaling server.
pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (lo, hi) = ordered(a, b);
    let mut h = Sha256::new();
    h.update(b"rtcstack safety number v1");
    h.update(lo);
    h.update(hi);
    let digest = h.finalize();
    // 12 x 5 digits from 12 x 20-bit chunks (240 of 256 bits).
    let bits: Vec<bool> = digest
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| b >> i & 1 == 1))
        .collect();
    bits.chunks(20)
        .take(12)
        .map(|c| {
            format!(
                "{:05}",
                c.iter().fold(0u32, |a, &bit| a << 1 | bit as u32) % 100_000
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}
