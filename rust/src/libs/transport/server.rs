//! The public [`RtcServer`] handle plus startup and shutdown. The work itself
//! lives in the sibling modules listed in `mod.rs`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use super::config::ServerConfig;
use super::events::{NegotiateResult, ServerEvent, SessionSnapshot};
use super::identifiers::WireIdKey;
use super::ingress::recv_loop;
use super::lifecycle::CloseCaller;
use super::limiter::IpLimiter;
use super::locks::{lock, poisoned_count, read_lock};
use super::queue::EventQueue;
use super::session::Session;
use super::stats::{TransportCounters, TransportStats};
use super::supervise::supervise;
use super::tick::tick_loop;
use crate::libs::dtls::DtlsIdentity;
use crate::libs::ice::{gatherer, Candidate};
use crate::libs::monitor::{CloseReason, CounterSnapshot, Counters};
use crate::libs::sfu::{RoomLimits, Router, SessionId, TrackInfo};
use crate::utils::error::{Error, Result};

/// Soft capacity of the event queue (see `queue.rs` for the shedding rules).
const EVENT_QUEUE: usize = 8192;
/// Bound of the per-source STUN limiter table (full: arbitrary eviction).
const MAX_TRACKED_IPS: usize = 16_384;

/// One UDP socket plus its receive task's state.
pub(super) struct Worker {
    pub socket: Arc<UdpSocket>,
    pub candidates: Vec<Candidate>,
    /// Cleared when the receive loop exits on a fatal socket error; no new
    /// session is pinned to a dead worker.
    pub alive: AtomicBool,
}

/// Sessions and their ICE ufrag index, kept under one lock so creation and
/// removal are atomic.
#[derive(Default)]
pub(super) struct Registry {
    pub sessions: HashMap<SessionId, Arc<Session>>,
    pub by_ufrag: HashMap<String, Arc<Session>>,
}

pub(super) struct Inner {
    pub config: ServerConfig,
    pub consent_timeout: Duration,
    pub identity: DtlsIdentity,
    /// Secret behind the opaque ids in SDP answers; never logged or exposed.
    pub wire_key: WireIdKey,
    pub workers: Vec<Worker>,
    pub registry: RwLock<Registry>,
    /// `(worker, remote address)` -> session, for every address with consent.
    pub by_addr: RwLock<HashMap<(usize, SocketAddr), Arc<Session>>>,
    pub router: RwLock<Router>,
    pub next_worker: AtomicUsize,
    pub events: EventQueue,
    pub counters: Counters,
    pub stats: TransportStats,
    pub ip_limiter: Mutex<IpLimiter>,
    pub shutdown: AtomicBool,
    /// A core loop gave up or a core lock was poisoned: new sessions are
    /// refused (`Error::State("server degraded")`).
    pub degraded: AtomicBool,
    /// Core loops currently given up on (see `supervise.rs`).
    pub failed_loops: AtomicUsize,
    /// Becomes `true` when the first `shutdown()` call has finished.
    pub shutdown_done: tokio::sync::watch::Sender<bool>,
    pub tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Runtime captured in `start`; every spawn goes through it so sync entry
    /// points (the napi `negotiate`) never need an ambient runtime.
    pub runtime: Handle,
    pub started: Instant,
    /// Test hook: a datagram from this address panics in `on_datagram`.
    #[cfg(test)]
    pub test_panic_from: Mutex<Option<SocketAddr>>,
}

impl Drop for Inner {
    /// Last handle gone without `shutdown()`: stop the loops and DTLS tasks so
    /// sockets, sessions and tasks are released. No close_notify is sent and
    /// no events are emitted; call [`RtcServer::shutdown`] for a graceful stop.
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let tasks = self.tasks.get_mut().unwrap_or_else(|e| e.into_inner());
        for t in tasks.drain(..) {
            t.abort();
        }
        let registry = self.registry.get_mut().unwrap_or_else(|e| e.into_inner());
        for s in registry.sessions.values() {
            s.closed.store(true, Ordering::Release);
            if let Some(t) = lock(&s.dtls_task).take() {
                t.abort();
            }
        }
        self.events.close();
    }
}

/// Entry counts of the internal tables, for leak tests.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RegistrySizes {
    /// Sessions in the registry.
    pub sessions: usize,
    /// ICE ufrag index entries.
    pub by_ufrag: usize,
    /// Remote-address routing entries.
    pub by_addr: usize,
    /// Sessions the router still knows.
    pub router_sessions: usize,
}

/// The media server. Cheap to clone (shared handle).
///
/// Dropping every clone without calling [`RtcServer::shutdown`] aborts the
/// background tasks and releases the sockets (the tasks only hold weak
/// references), but sends no close_notify and emits no events.
#[derive(Clone)]
pub struct RtcServer {
    pub(super) inner: Arc<Inner>,
}

impl std::fmt::Debug for RtcServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RtcServer")
            .field("workers", &self.inner.workers.len())
            .finish()
    }
}

impl RtcServer {
    /// Validate the config, bind sockets, gather candidates and start the
    /// worker tasks. Must be awaited inside a tokio runtime; that runtime
    /// runs every task the server later spawns.
    pub async fn start(config: ServerConfig) -> Result<Self> {
        config.validate()?;
        let identity = DtlsIdentity::generate()?;
        let mut workers = bind_workers(&config).await?;
        if let Some(stun) = config.stun_server {
            let timeout = Duration::from_millis(config.stun_gather_timeout_ms);
            gather_reflexive(&mut workers, stun, timeout).await;
        }
        let limits = RoomLimits {
            max_participants: config.max_participants_per_room,
            max_tracks_per_participant: config.max_tracks_per_participant,
        };
        let now = Instant::now();
        let inner = Arc::new(Inner {
            consent_timeout: Duration::from_millis(config.consent_timeout_ms),
            ip_limiter: Mutex::new(IpLimiter::new(
                config.stun_rate_per_ip,
                config.stun_rate_per_ip,
                MAX_TRACKED_IPS,
            )),
            config,
            identity,
            wire_key: WireIdKey::random(),
            workers,
            registry: RwLock::default(),
            by_addr: RwLock::default(),
            router: RwLock::new(Router::new(limits)),
            next_worker: AtomicUsize::new(0),
            events: EventQueue::new(EVENT_QUEUE),
            counters: Counters::default(),
            stats: TransportStats::default(),
            shutdown: AtomicBool::new(false),
            degraded: AtomicBool::new(false),
            failed_loops: AtomicUsize::new(0),
            shutdown_done: tokio::sync::watch::channel(false).0,
            tasks: Mutex::new(Vec::new()),
            runtime: Handle::current(),
            started: now,
            #[cfg(test)]
            test_panic_from: Mutex::new(None),
        });
        spawn_loops(&inner);
        tracing::info!(workers = inner.workers.len(), "rtc server started");
        Ok(Self { inner })
    }

    /// DTLS certificate fingerprint (`sha-256 AA:BB:...`) announced in every answer.
    pub fn fingerprint(&self) -> String {
        self.inner.identity.fingerprint_sdp()
    }

    /// Local addresses of the UDP sockets (one per worker).
    pub fn local_addresses(&self) -> Vec<SocketAddr> {
        self.inner
            .workers
            .iter()
            .filter_map(|w| w.socket.local_addr().ok())
            .collect()
    }

    /// Admit a participant into a room. Returns the opaque session id.
    ///
    /// Atomic with respect to `shutdown` and the session limit: either the
    /// session is fully registered or nothing is left behind.
    pub fn create_session(&self, room: &str, peer_id: &str) -> Result<String> {
        self.inner.create_session(room, peer_id)
    }

    /// Process a client offer (initial or renegotiation) and return the answer.
    /// `subscriptions` maps the client's receive-only mids to track ids.
    ///
    /// Safe to call from any thread, with or without a tokio runtime. A second
    /// offer for the same session while one is running is rejected with
    /// [`Error::State`].
    pub fn negotiate(
        &self,
        session_id: &str,
        offer_sdp: &str,
        subscriptions: &HashMap<String, String>,
    ) -> Result<NegotiateResult> {
        self.inner.negotiate(session_id, offer_sdp, subscriptions)
    }

    /// Tracks currently published in `room`.
    pub fn room_tracks(&self, room: &str) -> Vec<TrackInfo> {
        read_lock(&self.inner.router).tracks(room)
    }

    /// Close one session (reported to listeners as `Kicked`).
    pub async fn close_session(&self, session_id: &str) -> Result<()> {
        let id: SessionId = session_id
            .parse()
            .map_err(|_| Error::NotFound("session".into()))?;
        self.inner.close(id, CloseReason::Kicked).await;
        Ok(())
    }

    /// Point-in-time view of one session.
    pub fn session_snapshot(&self, session_id: &str) -> Result<SessionSnapshot> {
        let s = self.inner.session(session_id)?;
        Ok(self.inner.snapshot(&s))
    }

    /// `(live sessions, server-wide packet counters)`.
    pub fn server_counters(&self) -> (usize, CounterSnapshot) {
        (
            read_lock(&self.inner.registry).sessions.len(),
            self.inner.counters.snapshot(),
        )
    }

    /// Drops, rate limits, security-event counters and health
    /// (`degraded`, live receive workers, poisoned locks).
    pub fn transport_stats(&self) -> TransportCounters {
        let inner = &self.inner;
        inner.check_core_locks();
        let mut counters = inner.stats.snapshot(inner.events.dropped());
        counters.degraded = inner.degraded.load(Ordering::Acquire);
        counters.lock_poisoned = poisoned_count();
        counters.recv_workers_alive = inner
            .workers
            .iter()
            .filter(|w| w.alive.load(Ordering::Acquire))
            .count() as u64;
        counters
    }

    /// Sizes of the internal tables (tests assert nothing leaks).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn registry_sizes(&self) -> RegistrySizes {
        let inner = &self.inner;
        let registry = read_lock(&inner.registry);
        RegistrySizes {
            sessions: registry.sessions.len(),
            by_ufrag: registry.by_ufrag.len(),
            by_addr: read_lock(&inner.by_addr).len(),
            router_sessions: read_lock(&inner.router).session_count(),
        }
    }

    /// Next event; `None` after shutdown once the queue drains.
    pub async fn next_event(&self) -> Option<ServerEvent> {
        self.inner.events.pop().await
    }

    /// Like [`Self::next_event`] with a timeout (useful for tests).
    pub async fn next_event_timeout(&self, d: Duration) -> Option<ServerEvent> {
        tokio::time::timeout(d, self.next_event())
            .await
            .ok()
            .flatten()
    }

    /// Close every session (reason `ServerShutdown`), stop the tasks and end
    /// the event stream. Idempotent.
    pub async fn shutdown(&self) {
        let inner = &self.inner;
        if inner.shutdown.swap(true, Ordering::AcqRel) {
            // A second caller returns only once the first has finished.
            let mut done = inner.shutdown_done.subscribe();
            let _ = done.wait_for(|finished| *finished).await;
            return;
        }
        // Marks completion even if this future is dropped half-way, so a
        // waiting second caller is never stuck.
        let _finished = SignalOnDrop(&inner.shutdown_done);
        // `create_session` checks the flag under the registry write lock, so
        // every session that exists now is in this snapshot.
        let ids: Vec<SessionId> = read_lock(&inner.registry)
            .sessions
            .keys()
            .copied()
            .collect();
        let mut closing = JoinSet::new();
        for id in ids {
            if let Some(c) =
                inner.close_sync(id, CloseReason::ServerShutdown, CloseCaller::External)
            {
                closing.spawn(c.finish());
            }
        }
        while closing.join_next().await.is_some() {}
        for t in lock(&inner.tasks).drain(..) {
            t.abort();
        }
        inner.events.close();
    }
}

/// Start the supervised receive loops and the tick loop. They hold only
/// `Weak<Inner>`: they must not keep the server alive once every `RtcServer`
/// handle is dropped.
fn spawn_loops(inner: &Arc<Inner>) {
    let weak = Arc::downgrade(inner);
    let mut tasks = Vec::with_capacity(inner.workers.len() + 1);
    for (idx, w) in inner.workers.iter().enumerate() {
        let (loop_weak, socket) = (weak.clone(), w.socket.clone());
        let make = move || recv_loop(loop_weak.clone(), idx, socket.clone());
        let task = supervise("recv", weak.clone(), Some(idx), make);
        tasks.push(inner.runtime.spawn(task));
    }
    let tick_weak = weak.clone();
    let make = move || tick_loop(tick_weak.clone());
    tasks.push(inner.runtime.spawn(supervise("tick", weak, None, make)));
    *lock(&inner.tasks) = tasks;
}

/// Sets the flag when dropped.
struct SignalOnDrop<'a>(&'a tokio::sync::watch::Sender<bool>);

impl Drop for SignalOnDrop<'_> {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

async fn bind_workers(config: &ServerConfig) -> Result<Vec<Worker>> {
    let mut workers = Vec::new();
    for i in 0..config.worker_count() {
        let port = if config.port == 0 {
            0
        } else {
            let offset =
                u16::try_from(i).map_err(|_| Error::State("port range overflow".into()))?;
            config
                .port
                .checked_add(offset)
                .ok_or_else(|| Error::State("port range overflow".into()))?
        };
        let socket = UdpSocket::bind((config.bind_ip, port)).await?;
        let candidates = gatherer::host_candidates(socket.local_addr()?, &config.announced_ips)?;
        workers.push(Worker {
            socket: Arc::new(socket),
            candidates,
            alive: AtomicBool::new(true),
        });
    }
    Ok(workers)
}

/// Query the STUN server from every worker socket in parallel. Runs before
/// the receive loops start (the gatherer reads the socket itself). Failures
/// are logged; the worker keeps its host candidates.
async fn gather_reflexive(workers: &mut [Worker], stun: SocketAddr, timeout: Duration) {
    let mut lookups = JoinSet::new();
    for (idx, w) in workers.iter().enumerate() {
        let socket = w.socket.clone();
        lookups.spawn(async move {
            let found =
                tokio::time::timeout(timeout, gatherer::server_reflexive(&socket, stun)).await;
            (idx, found)
        });
    }
    while let Some(joined) = lookups.join_next().await {
        match joined {
            Ok((idx, Ok(Ok(candidate)))) => {
                let w = &mut workers[idx];
                if !w.candidates.iter().any(|h| h.address == candidate.address) {
                    w.candidates.push(candidate);
                }
            }
            Ok((idx, Ok(Err(e)))) => {
                tracing::warn!(worker = idx, error = %e, "STUN reflexive lookup failed");
            }
            Ok((idx, Err(_))) => {
                tracing::warn!(worker = idx, "STUN reflexive lookup timed out");
            }
            Err(e) => tracing::warn!(error = %e, "STUN lookup task failed"),
        }
    }
}
