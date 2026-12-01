//! Poison-tolerant lock helpers.
//!
//! A panic while a lock is held must not cascade into every later caller
//! (a poisoned lock would otherwise turn one bug into a dead server), so the
//! helpers recover the guard and carry on. Recovery is never silent: it is
//! counted (`lockPoisoned`) and logged once, a poisoned router or registry
//! marks the server `degraded`, and a session with a poisoned lock is closed
//! (see `tick.rs`).

//! # Lock order (authoritative)
//!
//! Locks must be acquired in this order and never against it. Holding a
//! later lock while *waiting* for an earlier one is the classic ABBA
//! deadlock; one existed between feedback handling and negotiation.
//!
//! 1. `Inner::registry` (sessions + ufrag index)
//! 2. `Session::path`
//! 3. `Inner::by_addr`
//! 4. `Inner::router`
//! 5. per-session leaf locks: `outbound`, `ice`, `negotiation`, `media`,
//!    `inbound_ssrcs`, `inbound`, `srtp_in`, `srtp_out`, `state`,
//!    `remote_fingerprint`, `keyframe_gates`, `stun_limiter`, `nack_limiter`,
//!    `dtls_tx`, `dtls_task`, `dtls`, and the global `ip_limiter`.
//!
//! Rules:
//! * `commit_negotiation` holds the router write lock and then takes
//!   `outbound` (4 -> 5). So nothing may hold `outbound` (or any leaf) while
//!   it takes the router. Read the leaf into a local first, drop the guard,
//!   then lock the router. Beware chains like
//!   `lock(&a).x().and_then(|v| read_lock(&router)...)`: the first guard
//!   lives until the end of the statement.
//! * Leaf locks do not nest, except these documented chains:
//!   `dtls_task -> dtls_tx` (`start_dtls`), `dtls -> srtp_in -> srtp_out`
//!   (`DtlsTask::install`), `outbound -> ice` (`commit_negotiation` reads the
//!   ICE credentials while it holds `outbound`) and `path -> remote`
//!   (`publish_selected` mirrors the selection under the path lock).
//! * Pure leaves, taken last and never held while taking anything else:
//!   `Session::remote` (an `RwLock` read by the DTLS adapter) and the event
//!   queue's `items`.
//! * Never take another session's `path` while holding your own (see
//!   `may_claim_address`).
//! * Never hold any of these across an `.await`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Times a poisoned lock was recovered. Process-wide (shared by every server
/// in the process): the helpers are free functions without a server handle,
/// and a poisoned lock is a process-level anomaly in any case.
static POISONED: AtomicU64 = AtomicU64::new(0);
static POISON_LOGGED: AtomicBool = AtomicBool::new(false);

/// Number of poisoned-lock recoveries so far (`lockPoisoned` stat).
pub(super) fn poisoned_count() -> u64 {
    POISONED.load(Ordering::Relaxed)
}

/// A panic happened while the lock was held, so the state behind it may be
/// half-applied. Count it, log it once, and let the caller carry on; the
/// server's health checks (`degraded`, closing the affected session) react.
fn recover<G>(e: PoisonError<G>) -> G {
    POISONED.fetch_add(1, Ordering::Relaxed);
    if !POISON_LOGGED.swap(true, Ordering::Relaxed) {
        tracing::error!("a lock was poisoned by a panic; its state may be half-applied");
    }
    e.into_inner()
}

/// Shared lock on `l`, recovering from poisoning.
pub(super) fn read_lock<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(recover)
}

/// Exclusive lock on `l`, recovering from poisoning.
pub(super) fn write_lock<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(recover)
}

/// Lock `l`, recovering from poisoning.
pub(super) fn lock<T>(l: &Mutex<T>) -> MutexGuard<'_, T> {
    l.lock().unwrap_or_else(recover)
}
