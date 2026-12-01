//! Session creation, close, state changes and event emission.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::time::Instant;
use webrtc_dtls::conn::DTLSConn;

use super::events::{ServerEvent, SessionSnapshot};
use super::limiter::{FailureBudgets, TokenBucket};
use super::locks::{lock, read_lock, write_lock};
use super::outbound::OutboundSsrcs;
use super::path::PathState;
use super::server::Inner;
use super::session::Session;
use super::stats::{should_log, TransportStats};
use crate::libs::ice::{IceCredentials, IceLiteAgent};
use crate::libs::monitor::{
    quality_score, CloseReason, ConnectionState, Counters, InboundStreamSnapshot,
};
use crate::libs::sfu::{SessionId, MAX_ID_LEN};
use crate::libs::signaling::Negotiation;
use crate::utils::error::{Error, Result};
use crate::utils::helpers::random;

/// NACK entries a session may send upstream: burst and refill per second.
const NACK_BURST: u32 = 64;
const NACK_ENTRIES_PER_SEC: u32 = 64;
/// Time allowed for close_notify to reach a dead peer.
const CLOSE_NOTIFY_TIMEOUT: Duration = Duration::from_millis(500);

/// What identifies a session at creation.
struct NewSession<'a> {
    id: SessionId,
    room: &'a str,
    peer_id: &'a str,
    worker: usize,
    creds: IceCredentials,
}

/// Who is closing a session. A DTLS task closing its own session must not
/// abort itself halfway through the close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CloseCaller {
    /// Any task other than the session's DTLS task.
    External,
    /// The session's own DTLS task.
    DtlsTask,
}

/// The async remainder of a close: the DTLS close_notify.
pub(super) struct Closing {
    conn: Option<Arc<DTLSConn>>,
}

impl Closing {
    /// Send close_notify; bounded so a dead peer cannot stall the caller.
    pub async fn finish(self) {
        let Some(conn) = self.conn else { return };
        match tokio::time::timeout(CLOSE_NOTIFY_TIMEOUT, conn.close()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!(error = %e, "DTLS close failed"),
            Err(_) => tracing::debug!("DTLS close_notify timed out"),
        }
    }
}

/// Room and peer ids: 1..=[`MAX_ID_LEN`] characters of `[A-Za-z0-9-_.@]`.
fn validate_id(v: &str, what: &str) -> Result<()> {
    let ok = !v.is_empty()
        && v.len() <= MAX_ID_LEN
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.@".contains(&c));
    ok.then_some(()).ok_or_else(|| {
        Error::Malformed(format!(
            "{what} must be 1-{MAX_ID_LEN} chars of [A-Za-z0-9-_.@]"
        ))
    })
}

impl Inner {
    pub(super) fn mono_ms(&self) -> u64 {
        let ms = Instant::now()
            .saturating_duration_since(self.started)
            .as_millis();
        u64::try_from(ms).unwrap_or(u64::MAX).saturating_add(1)
    }

    /// Refuse new sessions until recovery (idempotent; logs and counts each
    /// transition into the degraded state).
    pub(super) fn mark_degraded(&self, why: &str) {
        if !self.degraded.swap(true, Ordering::AcqRel) {
            TransportStats::bump(&self.stats.degraded_events);
            tracing::error!(why, "server degraded: refusing new sessions");
        }
    }

    /// A supervised loop gave up. `worker` is the UDP worker it served.
    pub(super) fn loop_failed(&self, worker: Option<usize>) {
        self.failed_loops.fetch_add(1, Ordering::AcqRel);
        if let Some(w) = worker {
            self.workers[w].alive.store(false, Ordering::Release);
        }
        self.mark_degraded("a core loop keeps panicking");
    }

    /// A loop that had given up ran stably again: bring it back, and leave
    /// the degraded state once no loop is failed and no core lock is poisoned.
    pub(super) fn loop_recovered(&self, worker: Option<usize>) {
        if let Some(w) = worker {
            self.workers[w].alive.store(true, Ordering::Release);
        }
        let still_failed = self.failed_loops.fetch_sub(1, Ordering::AcqRel) > 1;
        let poisoned = self.router.is_poisoned() || self.registry.is_poisoned();
        if !still_failed && !poisoned && self.degraded.swap(false, Ordering::AcqRel) {
            tracing::warn!("server recovered from degraded state");
        }
    }

    /// A poisoned router or registry lock means shared state may be
    /// half-applied: degrade rather than keep serving as if nothing happened.
    pub(super) fn check_core_locks(&self) {
        if self.router.is_poisoned() || self.registry.is_poisoned() {
            self.mark_degraded("router or registry lock poisoned");
        }
    }

    pub(super) fn emit(&self, e: ServerEvent) {
        // Never block the media path; the queue sheds stats first.
        if !self.events.push(e) {
            let dropped = self.events.dropped();
            if should_log(dropped) {
                tracing::warn!(dropped, "event consumer is too slow; events dropped");
            }
        }
    }

    pub(super) fn emit_state(
        &self,
        s: &Session,
        state: ConnectionState,
        reason: Option<CloseReason>,
    ) {
        self.emit(ServerEvent::SessionState {
            session_id: s.id_string(),
            room: s.room.clone(),
            peer_id: s.peer_id.clone(),
            state,
            reason,
        });
    }

    pub(super) fn set_state(&self, s: &Session, state: ConnectionState) {
        let changed = {
            let mut st = lock(&s.state);
            let changed = *st != state && *st != ConnectionState::Closed;
            if changed {
                *st = state;
            }
            changed
        };
        if changed {
            self.emit_state(s, state, None);
        }
    }

    pub(super) fn session(&self, id: &str) -> Result<Arc<Session>> {
        let id: SessionId = id.parse().map_err(|_| Error::NotFound("session".into()))?;
        self.session_by_id(id)
            .ok_or_else(|| Error::NotFound("session".into()))
    }

    pub(super) fn session_by_id(&self, id: SessionId) -> Option<Arc<Session>> {
        read_lock(&self.registry).sessions.get(&id).cloned()
    }

    fn pick_worker(&self) -> Result<usize> {
        let n = self.workers.len();
        let start = self.next_worker.fetch_add(1, Ordering::Relaxed);
        (0..n)
            .map(|i| start.wrapping_add(i) % n)
            .find(|&i| self.workers[i].alive.load(Ordering::Acquire))
            .ok_or_else(|| Error::State("no live UDP worker".into()))
    }

    pub(super) fn create_session(&self, room: &str, peer_id: &str) -> Result<String> {
        validate_id(room, "room")?;
        validate_id(peer_id, "peerId")?;
        let now = Instant::now();
        // One write lock covers the shutdown check, the limit check, the
        // router join and both inserts, so nothing can interleave (and
        // `shutdown`'s sweep cannot miss a session created concurrently).
        let mut registry = write_lock(&self.registry);
        if self.shutdown.load(Ordering::Acquire) {
            return Err(Error::State("server is shutting down".into()));
        }
        if self.degraded.load(Ordering::Acquire) {
            return Err(Error::State("server degraded".into()));
        }
        if registry.sessions.len() >= self.config.max_sessions {
            return Err(Error::Limit("max sessions reached".into()));
        }
        let id = loop {
            let id = random::u64() & 0x001F_FFFF_FFFF_FFFF; // fits a JS number exactly
            if id != 0 && !registry.sessions.contains_key(&id) {
                break id;
            }
        };
        let creds = loop {
            let c = IceCredentials::random();
            if !registry.by_ufrag.contains_key(&c.ufrag) {
                break c;
            }
        };
        let worker = self.pick_worker()?;
        write_lock(&self.router).join(id, room, peer_id)?;
        let init = NewSession {
            id,
            room,
            peer_id,
            worker,
            creds,
        };
        let session = Arc::new(self.new_session(init, now));
        registry
            .by_ufrag
            .insert(session.ufrag.clone(), session.clone());
        registry.sessions.insert(id, session.clone());
        drop(registry);
        self.emit_state(&session, ConnectionState::New, None);
        Ok(id.to_string())
    }

    fn new_session(&self, init: NewSession<'_>, now: Instant) -> Session {
        let NewSession {
            id,
            room,
            peer_id,
            worker,
            creds,
        } = init;
        let rtcp_ssrc = loop {
            let s = random::u32();
            if s != 0 {
                break s;
            }
        };
        let stun_rate = self.config.stun_rate_per_session;
        Session {
            id,
            room: room.into(),
            peer_id: peer_id.into(),
            worker,
            ufrag: creds.ufrag.clone(),
            created: now,
            ice: Mutex::new(IceLiteAgent::new(creds)),
            remote_fingerprint: Mutex::new(None),
            state: Mutex::new(ConnectionState::New),
            negotiation: Mutex::new(Negotiation::default()),
            negotiating: AtomicBool::new(false),
            media: Mutex::new(Vec::new()),
            inbound_ssrcs: RwLock::new(HashMap::new()),
            path: Mutex::new(PathState::default()),
            remote: Arc::new(RwLock::new(SocketAddr::from(([0, 0, 0, 0], 0)))),
            has_remote: AtomicBool::new(false),
            path_confirmed: AtomicBool::new(false),
            dtls_tx: Mutex::new(None),
            dtls_started: AtomicBool::new(false),
            dtls: Mutex::new(None),
            dtls_task: Mutex::new(None),
            srtp_in: Mutex::new(None),
            srtp_out: Mutex::new(None),
            outbound: Mutex::new(OutboundSsrcs::new(rtcp_ssrc)),
            keyframe_gates: Mutex::new(HashMap::new()),
            stun_limiter: Mutex::new(TokenBucket::new(stun_rate, stun_rate, now)),
            stun_fail_budget: Mutex::new(FailureBudgets::new(now)),
            nack_limiter: Mutex::new(TokenBucket::new(NACK_BURST, NACK_ENTRIES_PER_SEC, now)),
            inbound: Mutex::new(HashMap::new()),
            counters: Counters::default(),
            rtcp_ssrc,
            closed: AtomicBool::new(false),
        }
    }

    /// Close a session and wait for the DTLS close_notify.
    pub(super) async fn close(&self, id: SessionId, reason: CloseReason) {
        if let Some(closing) = self.close_sync(id, reason, CloseCaller::External) {
            closing.finish().await;
        }
    }

    /// Close from a context that must keep running (tick loop, packet
    /// handlers): everything synchronous happens now, close_notify later.
    pub(super) fn close_in_background(&self, id: SessionId, reason: CloseReason) {
        if let Some(closing) = self.close_sync(id, reason, CloseCaller::External) {
            self.runtime.spawn(closing.finish());
        }
    }

    /// The synchronous part of a close. The DTLS task is aborted unless it is
    /// the caller (it would abort itself mid-close).
    pub(super) fn close_sync(
        &self,
        id: SessionId,
        reason: CloseReason,
        caller: CloseCaller,
    ) -> Option<Closing> {
        let session = {
            let mut registry = write_lock(&self.registry);
            let s = registry.sessions.remove(&id)?;
            registry.by_ufrag.remove(&s.ufrag);
            s
        };
        // Set before taking any session lock: `apply_check` and
        // `start_dtls` re-check it under their own locks.
        session.closed.store(true, Ordering::Release);
        let addresses = lock(&session.path).addresses();
        self.remove_routes(&session, &addresses);
        // Bind first: the router guard must not be held across `emit`.
        let left = write_lock(&self.router).leave(id);
        for t in left {
            self.emit(ServerEvent::TrackRemoved { track: t });
        }
        *lock(&session.state) = ConnectionState::Closed;
        self.emit_state(&session, ConnectionState::Closed, Some(reason));
        *lock(&session.dtls_tx) = None;
        if caller == CloseCaller::External {
            if let Some(task) = lock(&session.dtls_task).take() {
                task.abort();
            }
        }
        let conn = lock(&session.dtls).take();
        tracing::debug!(session = id, ?reason, "session closed");
        Some(Closing { conn })
    }

    /// Remove `addresses` from the routing table, but only entries that
    /// still point at `session` (another session may have taken them over).
    pub(super) fn remove_routes(&self, session: &Arc<Session>, addresses: &[SocketAddr]) {
        if addresses.is_empty() {
            return;
        }
        let mut map = write_lock(&self.by_addr);
        for a in addresses {
            let key = (session.worker, *a);
            if map.get(&key).is_some_and(|s| Arc::ptr_eq(s, session)) {
                map.remove(&key);
            }
        }
    }

    pub(super) fn snapshot(&self, s: &Session) -> SessionSnapshot {
        let inbound: Vec<InboundStreamSnapshot> = lock(&s.inbound)
            .values()
            .map(InboundStreamSnapshot::from)
            .collect();
        let quality = inbound
            .iter()
            .map(|i| {
                let received = i64::try_from(i.packets_received).unwrap_or(i64::MAX);
                let total = received.saturating_add(i.packets_lost.max(0)).max(1) as f64;
                quality_score(
                    i.packets_lost.max(0) as f64 * 100.0 / total,
                    i.jitter_ms,
                    0.0,
                )
            })
            .fold(5.0, f64::min);
        SessionSnapshot {
            session_id: s.id_string(),
            room: s.room.clone(),
            peer_id: s.peer_id.clone(),
            state: *lock(&s.state),
            remote_address: s.selected_addr().map(|a| a.to_string()),
            counters: s.counters.snapshot(),
            inbound,
            quality,
        }
    }
}
