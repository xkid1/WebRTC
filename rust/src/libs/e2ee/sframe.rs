use std::collections::{HashMap, VecDeque};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Key, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::utils::error::{malformed, Error, Result};

/// AES_128_GCM_SHA256_128.
pub const CIPHER_SUITE: u16 = 0x0004;
const NK: usize = 16;
const NN: usize = 12;
/// AES-GCM authentication tag length (`Nt`) for this cipher suite.
const NT: usize = 16;
/// Smallest possible SFrame header (config byte only).
const MIN_HEADER: usize = 1;
const REPLAY_WINDOW: u64 = 128;
const MAX_KEYS: usize = 256;
/// Shortest accepted SFrame base key, in bytes (the AES-128 key size).
pub const MIN_BASE_KEY_LEN: usize = 16;
/// Retired keys whose replay state is remembered (see `SframeReceiver::set_key`).
const MAX_RETIRED: usize = 256;
/// Domain separator for local key fingerprints (never sent on the wire).
const FINGERPRINT_LABEL: &[u8] = b"rtcstack sframe key fingerprint v1";

fn check_base_key(base_key: &[u8]) -> Result<()> {
    if base_key.len() < MIN_BASE_KEY_LEN {
        return Err(malformed(format!(
            "SFrame base key must be at least {MIN_BASE_KEY_LEN} bytes"
        )));
    }
    Ok(())
}

/// `SHA-256(FINGERPRINT_LABEL || kid as 8-byte big-endian || derived key ||
/// derived salt)`, with key and salt from [`derive_key_salt`].
fn fingerprint(kid: u64, key: &[u8; NK], salt: &[u8; NN]) -> [u8; 32] {
    Sha256::new()
        .chain_update(FINGERPRINT_LABEL)
        .chain_update(kid.to_be_bytes())
        .chain_update(key)
        .chain_update(salt)
        .finalize()
        .into()
}

/// Stable 32-byte identifier of a `(kid, base_key)` pair, for detecting
/// duplicate senders without keeping raw keys.
///
/// Computed as `SHA-256(label || kid || key || salt)`, where `label` is the
/// ASCII string `rtcstack sframe key fingerprint v1`, `kid` is 8 bytes
/// big-endian, and `key` (16 bytes) and `salt` (12 bytes) come from
/// [`derive_key_salt`]`(base_key, kid)`. The base key itself is not hashed.
///
/// Equal outputs mean the same `kid` and the same derived SFrame key and
/// salt (RFC 9605 §4.4.2), i.e. the same AES-GCM nonce sequence. It is a
/// one-way SHA-256 hash over the derived key material and reveals no key
/// bytes, but anyone holding it can test base-key guesses offline, so keep
/// it in process memory; do not log or transmit it. The base key length is
/// not checked here.
pub fn sender_fingerprint(kid: u64, base_key: &[u8]) -> [u8; 32] {
    let mut key = Zeroizing::new([0u8; NK]);
    let mut salt = Zeroizing::new([0u8; NN]);
    derive_key_salt_into(base_key, kid, &mut key, &mut salt);
    fingerprint(kid, &key, &salt)
}

fn min_be(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let first = b.iter().position(|&x| x != 0).unwrap_or(7);
    b[first..].to_vec()
}

/// RFC 9605 §4.3 header: `|X|K K K|Y|C C C|` + optional KID and CTR bytes.
pub fn encode_header(kid: u64, ctr: u64) -> Vec<u8> {
    let mut out = vec![0u8];
    if kid < 8 {
        out[0] |= (kid as u8) << 4;
    } else {
        let k = min_be(kid);
        out[0] |= 0x80 | (((k.len() - 1) as u8) << 4);
        out.extend_from_slice(&k);
    }
    if ctr < 8 {
        out[0] |= ctr as u8;
    } else {
        let c = min_be(ctr);
        out[0] |= 0x08 | (c.len() - 1) as u8;
        out.extend_from_slice(&c);
    }
    out
}

/// Returns `(kid, ctr, header_len)`.
pub fn decode_header(buf: &[u8]) -> Result<(u64, u64, usize)> {
    let b = *buf.first().ok_or_else(|| malformed("SFrame: empty"))?;
    let mut pos = 1;
    let mut read = |n: usize| -> Result<u64> {
        let s = buf
            .get(pos..pos + n)
            .ok_or_else(|| malformed("SFrame: truncated header"))?;
        pos += n;
        Ok(s.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
    };
    let kid = if b & 0x80 == 0 {
        ((b >> 4) & 0x7) as u64
    } else {
        read((((b >> 4) & 0x7) + 1) as usize)?
    };
    let ctr = if b & 0x08 == 0 {
        (b & 0x7) as u64
    } else {
        read(((b & 0x7) + 1) as usize)?
    };
    Ok((kid, ctr, pos))
}

/// RFC 9605 §4.4.2 key schedule.
pub fn derive_key_salt(base_key: &[u8], kid: u64) -> ([u8; NK], [u8; NN]) {
    let mut key = [0u8; NK];
    let mut salt = [0u8; NN];
    derive_key_salt_into(base_key, kid, &mut key, &mut salt);
    (key, salt)
}

/// [`derive_key_salt`] writing into caller-owned (e.g. `Zeroizing`) buffers,
/// so no unwiped copies of the key or salt are left behind.
fn derive_key_salt_into(base_key: &[u8], kid: u64, key: &mut [u8; NK], salt: &mut [u8; NN]) {
    let hk = Hkdf::<Sha256>::new(Some(&[]), base_key);
    let mut info = Vec::with_capacity(40);
    info.extend_from_slice(b"SFrame 1.0 Secret key ");
    info.extend_from_slice(&kid.to_be_bytes());
    info.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    hk.expand(&info, key).expect("valid length");
    info.clear();
    info.extend_from_slice(b"SFrame 1.0 Secret salt ");
    info.extend_from_slice(&kid.to_be_bytes());
    info.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    hk.expand(&info, salt).expect("valid length");
}

fn nonce(salt: &[u8; NN], ctr: u64) -> [u8; NN] {
    let mut n = *salt;
    for (i, b) in ctr.to_be_bytes().iter().enumerate() {
        n[NN - 8 + i] ^= b;
    }
    n
}

struct KeyMaterial {
    aead: Aes128Gcm,
    salt: [u8; NN],
    /// [`sender_fingerprint`] of this key (`label || kid || derived key ||
    /// salt`): recognises a re-installed key without keeping the raw AES key.
    fingerprint: [u8; 32],
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}

impl KeyMaterial {
    fn new(base_key: &[u8], kid: u64) -> Self {
        let mut key = Zeroizing::new([0u8; NK]);
        let mut salt = Zeroizing::new([0u8; NN]);
        derive_key_salt_into(base_key, kid, &mut key, &mut salt);
        let aead = Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(key.as_slice()));
        Self {
            aead,
            salt: *salt,
            fingerprint: fingerprint(kid, &key, &salt),
        }
    }

    /// Constant-time comparison of key fingerprints.
    fn same_secret(&self, other: &Self) -> bool {
        self.fingerprint.ct_eq(&other.fingerprint).into()
    }
}

/// Encrypts outgoing frames for one sender key.
pub struct SframeSender {
    kid: u64,
    ctr: u64,
    key: KeyMaterial,
}

impl std::fmt::Debug for SframeSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SframeSender")
            .field("kid", &self.kid)
            .field("ctr", &self.ctr)
            .finish()
    }
}

impl SframeSender {
    /// Create a sender for `kid` with counter 0.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `base_key` is shorter than
    /// [`MIN_BASE_KEY_LEN`].
    ///
    /// # Security
    ///
    /// Two senders created with the same `(kid, base_key)` — at the same
    /// time or one after the other — produce the same nonce sequence and so
    /// reuse AES-GCM nonces, which breaks confidentiality and integrity. Use
    /// each `(kid, base_key)` for exactly one sender; [`sender_fingerprint`]
    /// helps callers enforce this.
    pub fn new(kid: u64, base_key: &[u8]) -> Result<Self> {
        check_base_key(base_key)?;
        Ok(Self {
            kid,
            ctr: 0,
            key: KeyMaterial::new(base_key, kid),
        })
    }

    /// Rotate to a new key id (e.g. after a member leaves). Counter restarts.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `base_key` is shorter than
    /// [`MIN_BASE_KEY_LEN`]; [`Error::State`] if `kid` is not strictly
    /// greater than the current key id. The sender is unchanged on error.
    ///
    /// # Security
    ///
    /// The AES-GCM nonce depends only on the derived key/salt and the
    /// counter, and the counter restarts at 0 here. Requiring a strictly
    /// increasing `kid` guarantees this sender never restarts a `(kid,
    /// base_key)` pair it already used. It cannot see other senders: a pair
    /// used by another `SframeSender` (or an earlier instance) still reuses
    /// nonces, so every `kid` should be used by one sender only, with a
    /// fresh base key (e.g. [`ratchet`](super::ratchet) or CSPRNG output)
    /// for each epoch.
    pub fn rotate(&mut self, kid: u64, base_key: &[u8]) -> Result<()> {
        check_base_key(base_key)?;
        if kid <= self.kid {
            return Err(Error::State(format!(
                "SFrame key id must increase on rotate ({kid} <= {})",
                self.kid
            )));
        }
        *self = Self::new(kid, base_key)?;
        Ok(())
    }

    pub fn kid(&self) -> u64 {
        self.kid
    }

    pub fn encrypt(&mut self, frame: &[u8], clear_prefix: usize) -> Result<Vec<u8>> {
        if self.ctr == u64::MAX {
            return Err(Error::Limit("SFrame counter exhausted; rotate key".into()));
        }
        let split = clear_prefix.min(frame.len());
        let (prefix, body) = frame.split_at(split);
        let header = encode_header(self.kid, self.ctr);
        let mut aad = Vec::with_capacity(prefix.len() + header.len());
        aad.extend_from_slice(prefix);
        aad.extend_from_slice(&header);
        let n = nonce(&self.key.salt, self.ctr);
        let ct = self
            .key
            .aead
            .encrypt(
                Nonce::from_slice(&n),
                Payload {
                    msg: body,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Auth("SFrame encrypt".into()))?;
        self.ctr += 1;
        aad.extend_from_slice(&ct);
        Ok(aad)
    }
}

/// Sliding replay window over SFrame counters.
#[derive(Clone, Copy, Default)]
struct ReplayWindow {
    max_ctr: u64,
    window: u128,
    seen: bool,
}

impl ReplayWindow {
    fn check(&self, ctr: u64) -> Result<()> {
        if self.seen && ctr <= self.max_ctr {
            let d = self.max_ctr - ctr;
            if d >= REPLAY_WINDOW || self.window & (1u128 << d) != 0 {
                return Err(Error::Replay);
            }
        }
        Ok(())
    }

    /// Record `ctr` after its frame authenticated.
    fn accept(&mut self, ctr: u64) {
        if !self.seen {
            self.seen = true;
            self.max_ctr = ctr;
            self.window = 1;
        } else if ctr > self.max_ctr {
            let s = ctr - self.max_ctr;
            self.window = if s >= REPLAY_WINDOW {
                1
            } else {
                (self.window << s) | 1
            };
            self.max_ctr = ctr;
        } else {
            self.window |= 1u128 << (self.max_ctr - ctr);
        }
    }
}

struct ReceiverKey {
    key: KeyMaterial,
    replay: ReplayWindow,
    /// Logical time of the last install or successful decrypt (LRU eviction).
    last_used: u64,
}

/// Replay state of a key that was evicted, replaced or removed.
struct RetiredKey {
    fingerprint: [u8; 32],
    replay: ReplayWindow,
}

/// Decrypts incoming frames; holds keys for up to `MAX_KEYS` senders / epochs
/// (the least recently used key is evicted beyond that).
#[derive(Default)]
pub struct SframeReceiver {
    keys: HashMap<u64, ReceiverKey>,
    /// Oldest first, at most `MAX_RETIRED` entries.
    retired: VecDeque<RetiredKey>,
    clock: u64,
}

impl std::fmt::Debug for SframeReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SframeReceiver")
            .field("kids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SframeReceiver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install (or re-install) the key for `kid`.
    ///
    /// Replay protection survives key changes:
    ///
    /// * Re-installing the identical key keeps its replay window.
    /// * A key that is replaced (different key for the same `kid`), evicted
    ///   or removed is retired: only its [`sender_fingerprint`] (a SHA-256
    ///   over the kid and derived key/salt) and its replay window are kept,
    ///   for the last `MAX_RETIRED` (256) retired keys. Re-installing a
    ///   retired key restores its window, so a rotation `A -> B -> A` for one
    ///   `kid` still rejects replays of frames accepted under `A`.
    /// * Any other key starts a fresh window.
    ///
    /// Inherent limit: a key retired longer ago than the last 256
    /// retirements, or re-installed into a new receiver, starts a fresh
    /// window, so its old frames can be replayed. Never re-use a base key
    /// for a new epoch; derive a fresh one (e.g. with `ratchet`).
    ///
    /// When `MAX_KEYS` (256) keys are held, the least recently used one
    /// (by install or successful decrypt) is evicted to make room.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `base_key` is shorter than
    /// [`MIN_BASE_KEY_LEN`]; the receiver is unchanged.
    pub fn set_key(&mut self, kid: u64, base_key: &[u8]) -> Result<()> {
        check_base_key(base_key)?;
        let key = KeyMaterial::new(base_key, kid);
        let now = self.tick();
        if let Some(existing) = self.keys.get_mut(&kid) {
            if existing.key.same_secret(&key) {
                existing.last_used = now;
                return Ok(());
            }
        }
        if let Some(old) = self.keys.remove(&kid) {
            self.retire(old);
        } else if self.keys.len() >= MAX_KEYS {
            self.evict_least_recently_used();
        }
        let replay = self.take_retired(&key.fingerprint).unwrap_or_default();
        self.keys.insert(
            kid,
            ReceiverKey {
                key,
                replay,
                last_used: now,
            },
        );
        Ok(())
    }

    /// Remove the key for `kid`; its replay window is retired as in
    /// [`set_key`](Self::set_key).
    pub fn remove_key(&mut self, kid: u64) {
        if let Some(old) = self.keys.remove(&kid) {
            self.retire(old);
        }
    }

    /// Returns `(kid, plaintext_frame)`.
    pub fn decrypt(&mut self, data: &[u8], clear_prefix: usize) -> Result<(u64, Vec<u8>)> {
        // Checked: `clear_prefix` comes from the host and may be near
        // `usize::MAX` (32-bit on wasm32).
        let min_len = clear_prefix
            .checked_add(MIN_HEADER + NT)
            .ok_or_else(|| malformed("SFrame: clear prefix too large"))?;
        if data.len() < min_len {
            return Err(malformed("SFrame: too short"));
        }
        let (prefix, rest) = data.split_at(clear_prefix);
        let (kid, ctr, hlen) = decode_header(rest)?;
        let now = self.tick();
        let rk = self
            .keys
            .get_mut(&kid)
            .ok_or_else(|| Error::NotFound(format!("SFrame key {kid}")))?;
        rk.replay.check(ctr)?;
        // `decode_header` guarantees `hlen <= rest.len()`.
        let aad = &data[..clear_prefix + hlen];
        let n = nonce(&rk.key.salt, ctr);
        let pt = Zeroizing::new(
            rk.key
                .aead
                .decrypt(
                    Nonce::from_slice(&n),
                    Payload {
                        msg: &rest[hlen..],
                        aad,
                    },
                )
                .map_err(|_| Error::Auth("SFrame tag".into()))?,
        );
        rk.replay.accept(ctr);
        rk.last_used = now;
        let mut out = Vec::with_capacity(prefix.len() + pt.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&pt);
        Ok((kid, out))
    }

    fn tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn evict_least_recently_used(&mut self) {
        let lru = self
            .keys
            .iter()
            .min_by_key(|(_, rk)| rk.last_used)
            .map(|(&kid, _)| kid);
        if let Some(old) = lru.and_then(|kid| self.keys.remove(&kid)) {
            self.retire(old);
        }
    }

    fn retire(&mut self, old: ReceiverKey) {
        if self.retired.len() >= MAX_RETIRED {
            self.retired.pop_front();
        }
        self.retired.push_back(RetiredKey {
            fingerprint: old.key.fingerprint,
            replay: old.replay,
        });
    }

    /// Removes and returns the replay window of a retired key.
    fn take_retired(&mut self, fingerprint: &[u8; 32]) -> Option<ReplayWindow> {
        let pos = self
            .retired
            .iter()
            .position(|r| bool::from(r.fingerprint.ct_eq(fingerprint)))?;
        self.retired.remove(pos).map(|r| r.replay)
    }
}
