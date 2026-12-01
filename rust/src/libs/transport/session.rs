//! Per-peer session state shared by the receive, send and timer paths.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::limiter::{FailureBudgets, KeyframeGate, TokenBucket};
use super::locks::{lock, read_lock, write_lock};
use super::outbound::OutboundSsrcs;
use super::path::{CheckKind, CheckUpdate, MediaVerdict, PathState};
use crate::libs::ice::IceLiteAgent;
use crate::libs::monitor::{ConnectionState, Counters, StreamStats};
use crate::libs::sdp::NegotiatedMedia;
use crate::libs::sfu::SessionId;
use crate::libs::signaling::Negotiation;
use crate::libs::srtp::SrtpContext;

/// Keyframe-gate entries kept per publisher session.
const MAX_KEYFRAME_GATES: usize = 64;
/// Idle gate entries older than this are recycled when the table is full.
const KEYFRAME_GATE_IDLE: Duration = Duration::from_secs(10);

/// Per-peer state. Each field has its own lock so the hot path (SRTP) never
/// contends with negotiation or ICE.
///
/// Lock order: see the authoritative list in `locks.rs`.
pub(super) struct Session {
    pub id: SessionId,
    pub room: String,
    pub peer_id: String,
    pub worker: usize,
    /// Local ICE ufrag: this session's key in the registry.
    pub ufrag: String,
    /// Monotonic creation time.
    pub created: Instant,
    pub ice: Mutex<IceLiteAgent>,
    pub remote_fingerprint: Mutex<Option<[u8; 32]>>,
    pub state: Mutex<ConnectionState>,
    pub negotiation: Mutex<Negotiation>,
    /// Set while a `negotiate` call runs; a second offer is rejected.
    pub negotiating: AtomicBool,
    pub media: Mutex<Vec<NegotiatedMedia>>,
    /// Negotiated inbound SSRC -> clock rate. RTP for other SSRCs is dropped.
    pub inbound_ssrcs: RwLock<HashMap<u32, u32>>,
    /// Authoritative network path (selection, consent, candidates).
    pub path: Mutex<PathState>,
    /// Mirror of the selected address for the DTLS adapter. Written only by
    /// [`Session::publish_selected`].
    pub remote: Arc<RwLock<SocketAddr>>,
    pub has_remote: AtomicBool,
    pub path_confirmed: AtomicBool,
    pub dtls_tx: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    pub dtls_started: AtomicBool,
    pub dtls: Mutex<Option<Arc<webrtc_dtls::conn::DTLSConn>>>,
    pub dtls_task: Mutex<Option<JoinHandle<()>>>,
    pub srtp_in: Mutex<Option<SrtpContext>>,
    pub srtp_out: Mutex<Option<SrtpContext>>,
    /// Pooled outbound SSRCs and their sequence continuity.
    pub outbound: Mutex<OutboundSsrcs>,
    /// Coalescing gates for keyframe requests about this session's streams.
    pub keyframe_gates: Mutex<HashMap<u32, KeyframeGate>>,
    pub stun_limiter: Mutex<TokenBucket>,
    /// Budget for failed STUN integrity checks (see `Inner::may_verify`).
    pub stun_fail_budget: Mutex<FailureBudgets>,
    /// NACK budget, in FCI entries, for feedback this session sends upstream.
    pub nack_limiter: Mutex<TokenBucket>,
    pub inbound: Mutex<HashMap<u32, StreamStats>>,
    pub counters: Counters,
    pub rtcp_ssrc: u32,
    pub closed: AtomicBool,
}

/// Held while a negotiation runs; releases the session on drop.
pub(super) struct NegotiationGuard<'a>(&'a AtomicBool);

impl Drop for NegotiationGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Session {
    pub fn is_connected(&self) -> bool {
        *lock(&self.state) == ConnectionState::Connected
    }

    pub fn id_string(&self) -> String {
        self.id.to_string()
    }

    /// Reject a second concurrent offer instead of interleaving on the router.
    pub fn begin_negotiation(&self) -> crate::Result<NegotiationGuard<'_>> {
        self.negotiating
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| NegotiationGuard(&self.negotiating))
            .map_err(|_| crate::Error::State("a negotiation is already in progress".into()))
    }

    /// Selected address, if any (from the path, the source of truth).
    pub fn selected_addr(&self) -> Option<SocketAddr> {
        lock(&self.path).selected()
    }

    /// Where media may be sent right now: the selected address while its own
    /// consent is fresh.
    pub fn send_target(&self, now: Instant, consent_timeout: Duration) -> Option<SocketAddr> {
        if !self.has_remote.load(Ordering::Acquire) {
            return None;
        }
        lock(&self.path).send_target(now, consent_timeout)
    }

    /// A panic left one of this session's locks poisoned, so its state may
    /// be half-applied and the session should be closed.
    pub fn any_lock_poisoned(&self) -> bool {
        self.ice.is_poisoned()
            || self.remote_fingerprint.is_poisoned()
            || self.state.is_poisoned()
            || self.negotiation.is_poisoned()
            || self.media.is_poisoned()
            || self.path.is_poisoned()
            || self.dtls_tx.is_poisoned()
            || self.dtls.is_poisoned()
            || self.dtls_task.is_poisoned()
            || self.srtp_in.is_poisoned()
            || self.srtp_out.is_poisoned()
            || self.outbound.is_poisoned()
            || self.keyframe_gates.is_poisoned()
            || self.stun_limiter.is_poisoned()
            || self.stun_fail_budget.is_poisoned()
            || self.nack_limiter.is_poisoned()
            || self.inbound.is_poisoned()
            || self.inbound_ssrcs.is_poisoned()
            || self.remote.is_poisoned()
    }

    /// Cheap check used on the media hot path: `from` is the selected,
    /// confirmed address, so no path bookkeeping is needed.
    pub fn is_confirmed_selection(&self, from: SocketAddr) -> bool {
        self.path_confirmed.load(Ordering::Acquire) && *read_lock(&self.remote) == from
    }

    /// Apply a fresh authenticated STUN check to the path and mirror the
    /// selection. Returns `None` if the session is closed. `claim` runs inside
    /// the path lock (routing-table bookkeeping, see `Inner::register_check`).
    pub fn apply_check(
        &self,
        from: SocketAddr,
        kind: CheckKind,
        now: Instant,
        claim: impl FnOnce(&CheckUpdate),
    ) -> Option<CheckUpdate> {
        let mut path = lock(&self.path);
        // `closed` is set before `close` takes this lock, so either we see it
        // here or `close` sees the addresses we register below.
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let update = path.on_check(from, kind, now);
        if let Some(sel) = update.selected {
            self.publish_selected(sel.current, path.is_confirmed());
        }
        claim(&update);
        Some(update)
    }

    /// Authenticated media from `from`; may confirm or switch the path.
    pub fn apply_authenticated_media(
        &self,
        from: SocketAddr,
        now: Instant,
        consent_timeout: Duration,
    ) -> MediaVerdict {
        let mut path = lock(&self.path);
        let verdict = path.on_authenticated_media(from, now, consent_timeout);
        match &verdict {
            MediaVerdict::Switched(sel) => self.publish_selected(sel.current, true),
            MediaVerdict::Confirmed => self.path_confirmed.store(true, Ordering::Release),
            MediaVerdict::None | MediaVerdict::Deferred => {}
        }
        verdict
    }

    /// The DTLS handshake completed over the selected path.
    pub fn confirm_path(&self) {
        lock(&self.path).mark_confirmed();
        self.path_confirmed.store(true, Ordering::Release);
    }

    /// Mirror `addr` into the DTLS adapter's shared address. Callers hold the
    /// `path` lock, which makes this the only writer.
    fn publish_selected(&self, addr: SocketAddr, confirmed: bool) {
        *write_lock(&self.remote) = addr;
        self.has_remote.store(true, Ordering::Release);
        self.path_confirmed.store(confirmed, Ordering::Release);
    }

    /// Whether RTP on `ssrc` was negotiated; returns its clock rate.
    pub fn inbound_clock_rate(&self, ssrc: u32) -> Option<u32> {
        read_lock(&self.inbound_ssrcs).get(&ssrc).copied()
    }

    /// Ask to send a keyframe request about `ssrc` (one of this session's
    /// published SSRCs). `false` means it was coalesced or refused.
    pub fn keyframe_allowed(&self, ssrc: u32, now: Instant, min_interval: Duration) -> bool {
        let mut gates = lock(&self.keyframe_gates);
        if !gates.contains_key(&ssrc) && gates.len() >= MAX_KEYFRAME_GATES {
            gates.retain(|_, g| !g.is_stale(now, KEYFRAME_GATE_IDLE));
            if gates.len() >= MAX_KEYFRAME_GATES {
                return false;
            }
        }
        gates.entry(ssrc).or_default().request(now, min_interval)
    }

    /// Put back a keyframe request that could not be sent.
    pub fn requeue_keyframe(&self, ssrc: u32) {
        if let Some(g) = lock(&self.keyframe_gates).get_mut(&ssrc) {
            g.requeue();
        }
    }

    /// SSRCs whose coalesced keyframe request may now be sent.
    pub fn take_pending_keyframes(&self, now: Instant, min_interval: Duration) -> Vec<u32> {
        lock(&self.keyframe_gates)
            .iter_mut()
            .filter_map(|(ssrc, g)| g.take_pending(now, min_interval).then_some(*ssrc))
            .collect()
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("room", &self.room)
            .field("peer", &self.peer_id)
            .finish()
    }
}
