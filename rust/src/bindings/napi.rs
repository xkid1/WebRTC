//! Node.js addon (napi-rs). Async methods run on napi's tokio runtime and
//! return Promises; nothing blocks the JS event loop.
//!
//! Complex values cross the boundary as JSON strings: one serialization
//! path, identical shapes to the TypeScript types, no per-field marshaling.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use napi::bindgen_prelude::{Buffer, Result};
use napi_derive::napi;

use crate::libs::e2ee::{safety_number, sender_fingerprint, SframeReceiver, SframeSender};
use crate::libs::monitor::quality_score;
use crate::libs::sdp::SessionDescription;
use crate::libs::transport::{RtcServer, ServerConfig};
use crate::utils::error::Error;

fn js_err(e: Error) -> napi::Error {
    napi::Error::from_reason(format!("{}: {}", e.code(), e))
}

fn json<T: serde::Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| js_err(e.into()))
}

/// Start a media server. `config_json` is a (partial) `ServerConfig`.
#[napi]
pub async fn start_server(config_json: String) -> Result<NativeRtcServer> {
    let config: ServerConfig = serde_json::from_str(&config_json).map_err(|e| js_err(e.into()))?;
    let inner = RtcServer::start(config).await.map_err(js_err)?;
    Ok(NativeRtcServer { inner })
}

/// Handle to a running media server (JS class).
#[napi]
#[derive(Debug)]
pub struct NativeRtcServer {
    inner: RtcServer,
}

#[napi]
impl NativeRtcServer {
    /// DTLS certificate fingerprint announced in every answer.
    #[napi(catch_unwind)]
    pub fn fingerprint(&self) -> String {
        self.inner.fingerprint()
    }

    /// Local UDP addresses (`ip:port`), one per worker.
    #[napi(catch_unwind)]
    pub fn local_addresses(&self) -> Vec<String> {
        self.inner
            .local_addresses()
            .iter()
            .map(|a| a.to_string())
            .collect()
    }

    /// Admit a participant; returns the opaque session id.
    #[napi(catch_unwind)]
    pub fn create_session(&self, room: String, peer_id: String) -> Result<String> {
        self.inner.create_session(&room, &peer_id).map_err(js_err)
    }

    /// Returns `NegotiateResult` as JSON.
    ///
    /// Synchronous and runtime-independent: `RtcServer` spawns its follow-up
    /// work on the tokio runtime captured in `start_server`, so this is safe
    /// to call from the Node main thread, which has no runtime context.
    #[napi(catch_unwind)]
    pub fn negotiate(
        &self,
        session_id: String,
        offer: String,
        subscriptions_json: String,
    ) -> Result<String> {
        let subs: HashMap<String, String> =
            serde_json::from_str(&subscriptions_json).map_err(|e| js_err(e.into()))?;
        json(
            &self
                .inner
                .negotiate(&session_id, &offer, &subs)
                .map_err(js_err)?,
        )
    }

    /// Tracks published in a room, as JSON.
    #[napi(catch_unwind)]
    pub fn room_tracks(&self, room: String) -> Result<String> {
        json(&self.inner.room_tracks(&room))
    }

    /// One session's snapshot, as JSON.
    #[napi(catch_unwind)]
    pub fn session_stats(&self, session_id: String) -> Result<String> {
        json(&self.inner.session_snapshot(&session_id).map_err(js_err)?)
    }

    /// Server-wide session count, packet counters and transport counters
    /// (drops, rate limits, security events), as JSON.
    #[napi(catch_unwind)]
    pub fn server_stats(&self) -> Result<String> {
        let (sessions, counters) = self.inner.server_counters();
        json(&serde_json::json!({
            "sessions": sessions,
            "counters": counters,
            "transport": self.inner.transport_stats(),
        }))
    }

    /// Close one session.
    #[napi]
    pub async fn close_session(&self, session_id: String) -> Result<()> {
        self.inner.close_session(&session_id).await.map_err(js_err)
    }

    /// Resolves with the next event as JSON, or `null` after shutdown.
    #[napi]
    pub async fn next_event(&self) -> Option<String> {
        self.inner
            .next_event()
            .await
            .and_then(|e| serde_json::to_string(&e).ok())
    }

    /// Close every session and stop the server. Idempotent.
    #[napi]
    pub async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

/// Parse SDP text into its JSON model.
#[napi(catch_unwind)]
pub fn parse_sdp(sdp: String) -> Result<String> {
    json(&SessionDescription::parse(&sdp).map_err(js_err)?)
}

/// Serialize the JSON SDP model back to text.
#[napi(catch_unwind)]
pub fn serialize_sdp(json_sdp: String) -> Result<String> {
    let sd: SessionDescription = serde_json::from_str(&json_sdp).map_err(|e| js_err(e.into()))?;
    Ok(sd.serialize())
}

/// Estimated MOS (1..5) from loss, jitter and RTT.
#[napi(js_name = "qualityScore", catch_unwind)]
pub fn quality(loss_pct: f64, jitter_ms: f64, rtt_ms: f64) -> f64 {
    quality_score(loss_pct, jitter_ms, rtt_ms)
}

/// Human-comparable safety number for two X25519 public keys.
#[napi(js_name = "safetyNumber", catch_unwind)]
pub fn safety(a: Buffer, b: Buffer) -> Result<String> {
    let a: [u8; 32] = a
        .as_ref()
        .try_into()
        .map_err(|_| js_err(Error::Malformed("public key must be 32 bytes".into())))?;
    let b: [u8; 32] = b
        .as_ref()
        .try_into()
        .map_err(|_| js_err(Error::Malformed("public key must be 32 bytes".into())))?;
    Ok(safety_number(&a, &b))
}

/// Default cap on distinct `(kid, key)` pairs per process (about 32 MiB of
/// 32-byte fingerprints).
const DEFAULT_MAX_SENDERS: usize = 1_048_576;
/// Largest cap `configure_sframe_registry` accepts (about 512 MiB).
const HARD_MAX_SENDERS: usize = 16_777_216;

/// Fingerprints of every `(kid, key)` pair a sender was created or rotated
/// with.
///
/// This is defence in depth, not the primary control: the host application
/// must still give every sender a fresh `kid` and key. A restarted counter
/// under a pair reuses AES-GCM nonces, so a pair is refused for the life of
/// the process, even after its sender is dropped. Entries are never evicted
/// (eviction would reopen nonce reuse); when the cap is reached new pairs are
/// refused with `ERR_LIMIT` until the process restarts or the cap is raised.
#[derive(Debug)]
struct SenderRegistry {
    seen: HashSet<[u8; 32]>,
    limit: usize,
}

impl Default for SenderRegistry {
    fn default() -> Self {
        Self::with_limit(DEFAULT_MAX_SENDERS)
    }
}

impl SenderRegistry {
    fn with_limit(limit: usize) -> Self {
        Self {
            seen: HashSet::new(),
            limit,
        }
    }

    /// Whether `fingerprint` could be claimed; changes nothing.
    fn check(&self, fingerprint: &[u8; 32]) -> std::result::Result<(), Error> {
        if self.seen.contains(fingerprint) {
            return Err(Error::State(
                "an SFrame sender with this key id and key already existed; use a fresh kid".into(),
            ));
        }
        if self.seen.len() >= self.limit {
            return Err(Error::Limit(format!(
                "SFrame sender registry is full ({} entries)",
                self.limit
            )));
        }
        Ok(())
    }

    fn claim(&mut self, fingerprint: [u8; 32]) -> std::result::Result<(), Error> {
        self.check(&fingerprint)?;
        self.seen.insert(fingerprint);
        Ok(())
    }

    fn used(&self) -> usize {
        self.seen.len()
    }

    fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.seen.len())
    }

    /// Change the cap. It may not drop below what is already recorded.
    fn set_limit(&mut self, limit: usize) -> std::result::Result<(), Error> {
        if limit > HARD_MAX_SENDERS || limit < self.seen.len() {
            return Err(Error::Malformed(format!(
                "registry limit must be {}..={HARD_MAX_SENDERS}",
                self.seen.len()
            )));
        }
        self.limit = limit;
        Ok(())
    }
}

fn sender_registry() -> std::sync::MutexGuard<'static, SenderRegistry> {
    static REGISTRY: OnceLock<Mutex<SenderRegistry>> = OnceLock::new();
    REGISTRY
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Usage of the process-wide SFrame sender registry.
#[napi(object)]
#[derive(Debug)]
pub struct SenderRegistryUsage {
    /// Distinct `(kid, key)` pairs recorded so far.
    pub used: u32,
    /// Pairs that can still be recorded before `ERR_LIMIT`.
    pub remaining: u32,
    /// Current cap.
    pub limit: u32,
}

/// Current usage of the sender registry.
#[napi(catch_unwind)]
pub fn sframe_registry_usage() -> SenderRegistryUsage {
    let reg = sender_registry();
    let clamp = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    SenderRegistryUsage {
        used: clamp(reg.used()),
        remaining: clamp(reg.remaining()),
        limit: clamp(reg.limit),
    }
}

/// Set the registry cap (default 1,048,576; at most 16,777,216, and not
/// below the number of pairs already recorded). Entries are never evicted.
#[napi(catch_unwind)]
pub fn configure_sframe_registry(max_senders: u32) -> Result<()> {
    sender_registry()
        .set_limit(max_senders as usize)
        .map_err(js_err)
}

/// SFrame encryptor (JS class).
///
/// Every sender needs a fresh `kid` and a base key of at least 16 bytes.
/// Creating a second sender with the same `(kid, key)` fails for the life of
/// the process (a restarted counter would reuse AES-GCM nonces), so use
/// [`rotate`](Self::rotate) with a higher kid and a new key instead of
/// recreating a sender. The registry that enforces this is defence in depth:
/// the host must still never reuse keys.
#[napi]
#[derive(Debug)]
pub struct NativeSframeSender {
    inner: SframeSender,
}

#[napi]
impl NativeSframeSender {
    /// Create a sender; errors if the key is too short or `(kid, key)` was
    /// already used by an earlier sender in this process.
    #[napi(constructor, catch_unwind)]
    pub fn new(kid: u32, base_key: Buffer) -> Result<Self> {
        let kid = u64::from(kid);
        let inner = SframeSender::new(kid, &base_key).map_err(js_err)?;
        sender_registry()
            .claim(sender_fingerprint(kid, &base_key))
            .map_err(js_err)?;
        Ok(Self { inner })
    }

    /// Switch to a new key: `kid` must be strictly greater than the current
    /// one and `(kid, key)` must be new to this process. The counter restarts
    /// at 0. The sender is unchanged on error.
    #[napi(catch_unwind)]
    pub fn rotate(&mut self, kid: u32, base_key: Buffer) -> Result<()> {
        let kid = u64::from(kid);
        let fingerprint = sender_fingerprint(kid, &base_key);
        // One lock for check, rotate and claim: nothing can take the pair
        // in between, and a failed rotate consumes no slot.
        let mut registry = sender_registry();
        registry.check(&fingerprint).map_err(js_err)?;
        self.inner.rotate(kid, &base_key).map_err(js_err)?;
        registry.claim(fingerprint).map_err(js_err)
    }

    #[napi(catch_unwind)]
    pub fn encrypt(&mut self, frame: Buffer, clear_prefix: u32) -> Result<Buffer> {
        self.inner
            .encrypt(&frame, clear_prefix as usize)
            .map(Buffer::from)
            .map_err(js_err)
    }
}

/// SFrame decryptor (JS class).
#[napi]
#[derive(Debug)]
pub struct NativeSframeReceiver {
    inner: SframeReceiver,
}

#[napi]
impl NativeSframeReceiver {
    #[napi(constructor, catch_unwind)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            inner: SframeReceiver::new(),
        }
    }

    #[napi(catch_unwind)]
    pub fn set_key(&mut self, kid: u32, base_key: Buffer) -> Result<()> {
        self.inner.set_key(kid as u64, &base_key).map_err(js_err)
    }

    #[napi(catch_unwind)]
    pub fn remove_key(&mut self, kid: u32) {
        self.inner.remove_key(kid as u64);
    }

    #[napi(catch_unwind)]
    pub fn decrypt(&mut self, data: Buffer, clear_prefix: u32) -> Result<Buffer> {
        self.inner
            .decrypt(&data, clear_prefix as usize)
            .map(|(_, pt)| Buffer::from(pt))
            .map_err(js_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(i: usize) -> [u8; 32] {
        let mut f = [0u8; 32];
        f[..8].copy_from_slice(&(i as u64).to_be_bytes());
        f
    }

    #[test]
    fn registry_refuses_duplicates_and_is_bounded() {
        let mut r = SenderRegistry::with_limit(4);
        assert!(r.claim(fp(0)).is_ok());
        assert!(
            matches!(r.claim(fp(0)), Err(Error::State(_))),
            "same (kid, key)"
        );
        for i in 1..4 {
            r.claim(fp(i)).unwrap();
        }
        assert!(matches!(r.claim(fp(4)), Err(Error::Limit(_))));
        assert!(
            matches!(r.claim(fp(0)), Err(Error::State(_))),
            "a duplicate is still refused when full, never evicted"
        );
        assert_eq!((r.used(), r.remaining()), (4, 0));
    }

    #[test]
    fn check_does_not_consume_a_slot() {
        let mut r = SenderRegistry::with_limit(2);
        r.check(&fp(1)).unwrap();
        r.check(&fp(1)).unwrap();
        assert_eq!(r.used(), 0);
        r.claim(fp(1)).unwrap();
        assert!(r.check(&fp(1)).is_err());
    }

    #[test]
    fn default_cap_is_one_million_and_configurable() {
        let mut r = SenderRegistry::default();
        assert_eq!(r.remaining(), 1_048_576);
        r.claim(fp(1)).unwrap();
        r.claim(fp(2)).unwrap();
        assert!(
            r.set_limit(1).is_err(),
            "cannot drop below what is recorded"
        );
        assert!(r.set_limit(HARD_MAX_SENDERS + 1).is_err());
        r.set_limit(10).unwrap();
        assert_eq!((r.used(), r.remaining()), (2, 8));
    }
}
