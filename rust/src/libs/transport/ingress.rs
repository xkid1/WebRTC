//! Receive path: socket loop, RFC 7983 demultiplexing, DTLS hand-off and
//! SRTP ingress. STUN lives in `stun.rs`, the handshake task in `dtls_task.rs`.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::locks::{lock, read_lock};
use super::path::MediaVerdict;
use super::server::Inner;
use super::session::Session;
use super::stats::{should_log, TransportStats};
use crate::libs::monitor::{Counters, StreamStats};
use crate::libs::rtp::{is_rtcp, RtpHeader};
use crate::utils::error::Error;

const MAX_DATAGRAM: usize = 1500;
/// Retry delay bounds after a receive error.
const BACKOFF_MIN: Duration = Duration::from_millis(10);
const BACKOFF_MAX: Duration = Duration::from_secs(1);
/// Consecutive receive errors after which the worker gives up.
const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 1_000;

/// What to do after `recv_from` failed.
#[derive(Debug, PartialEq, Eq)]
enum RecvErrorAction {
    /// Harmless (interrupted call, ICMP reset on some platforms).
    Ignore,
    /// Possibly transient (resource exhaustion): wait, then retry.
    Backoff,
    /// The socket is unusable: stop this worker.
    Fatal,
}

fn classify_recv_error(kind: ErrorKind) -> RecvErrorAction {
    match kind {
        ErrorKind::Interrupted
        | ErrorKind::WouldBlock
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionAborted => RecvErrorAction::Ignore,
        ErrorKind::InvalidInput
        | ErrorKind::NotConnected
        | ErrorKind::AddrNotAvailable
        | ErrorKind::PermissionDenied
        | ErrorKind::Unsupported => RecvErrorAction::Fatal,
        _ => RecvErrorAction::Backoff,
    }
}

/// Exponential delay between retries, reset by a successful receive.
#[derive(Debug, Default)]
struct Backoff {
    failures: u32,
}

impl Backoff {
    fn next_delay(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(8);
        (BACKOFF_MIN * (1u32 << shift)).min(BACKOFF_MAX)
    }

    fn reset(&mut self) {
        self.failures = 0;
    }

    fn exhausted(&self) -> bool {
        self.failures >= MAX_CONSECUTIVE_RECV_ERRORS
    }
}

/// What the receive loop does after handling an error.
enum Next {
    Retry,
    Wait(Duration),
    Stop,
}

/// One worker's receive loop. Holds only a `Weak<Inner>` (upgraded per
/// datagram) so it never keeps a dropped server alive.
pub(super) async fn recv_loop(inner: Weak<Inner>, idx: usize, socket: Arc<UdpSocket>) {
    let mut buf = vec![0u8; MAX_DATAGRAM + 100];
    let mut backoff = Backoff::default();
    loop {
        let received = socket.recv_from(&mut buf).await;
        let Some(this) = inner.upgrade() else { return };
        if this.shutdown.load(Ordering::Acquire) {
            return;
        }
        match received {
            Ok((n, from)) => {
                backoff.reset();
                if (1..=MAX_DATAGRAM).contains(&n) {
                    // One bad packet must not take the worker down.
                    if catching_panics(this.on_datagram(idx, &buf[..n], from))
                        .await
                        .is_err()
                    {
                        this.on_datagram_panic(idx, from);
                    }
                }
            }
            Err(e) => match this.on_recv_error(idx, &e, &mut backoff) {
                Next::Retry => {}
                Next::Wait(delay) => {
                    drop(this);
                    tokio::time::sleep(delay).await;
                }
                Next::Stop => return,
            },
        }
    }
}

/// Poll `fut` with panics caught: `Err(())` if it panicked. (A hand-rolled
/// `FutureExt::catch_unwind`, without allocating or adding a dependency.)
async fn catching_panics<F: std::future::Future>(fut: F) -> Result<F::Output, ()> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::task::Poll;
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(
        move |cx| match catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
            Err(_payload) => Poll::Ready(Err(())),
        },
    )
    .await
}

impl Inner {
    /// A datagram's handling panicked. If its source is a known address, the
    /// session it belongs to is closed (the packet may be what poisons it);
    /// otherwise the packet was pre-authentication and is simply dropped.
    fn on_datagram_panic(&self, idx: usize, from: SocketAddr) {
        let session = read_lock(&self.by_addr).get(&(idx, from)).cloned();
        match session {
            Some(s) => self.on_session_panic(&s, "datagram"),
            None => {
                let n = TransportStats::bump(&self.stats.pre_auth_panics);
                tracing::error!(
                    worker = idx,
                    count = n,
                    "panic while handling an unauthenticated datagram; dropped"
                );
            }
        }
    }

    fn on_recv_error(&self, idx: usize, e: &std::io::Error, backoff: &mut Backoff) -> Next {
        let n = TransportStats::bump(&self.stats.recv_errors);
        if should_log(n) {
            tracing::warn!(worker = idx, kind = ?e.kind(), error = %e, "UDP receive failed");
        }
        let stop = |why: &str| {
            self.workers[idx].alive.store(false, Ordering::Release);
            tracing::error!(worker = idx, why, "UDP worker stopped");
            Next::Stop
        };
        match classify_recv_error(e.kind()) {
            RecvErrorAction::Ignore => Next::Retry,
            RecvErrorAction::Fatal => stop("fatal receive error"),
            RecvErrorAction::Backoff if backoff.exhausted() => stop("receive keeps failing"),
            RecvErrorAction::Backoff => Next::Wait(backoff.next_delay()),
        }
    }

    /// RFC 7983 demultiplexing on the first byte.
    async fn on_datagram(self: &Arc<Self>, idx: usize, pkt: &[u8], from: SocketAddr) {
        Counters::add(&self.counters.packets_in, 1);
        Counters::add(&self.counters.bytes_in, pkt.len() as u64);
        let now = Instant::now();
        #[cfg(test)]
        if lock(&self.test_panic_from).is_some_and(|a| a == from) {
            panic!("test hook: datagram handling panics");
        }
        match pkt[0] {
            0..=3 => self.on_stun(idx, pkt, from, now).await,
            20..=63 => self.on_dtls(idx, pkt, from),
            128..=191 => self.on_media(idx, pkt, from, now).await,
            _ => {}
        }
    }

    fn on_dtls(&self, idx: usize, pkt: &[u8], from: SocketAddr) {
        let Some(session) = read_lock(&self.by_addr).get(&(idx, from)).cloned() else {
            return;
        };
        let tx = lock(&session.dtls_tx).clone();
        if let Some(tx) = tx {
            if tx.try_send(pkt.to_vec()).is_err() {
                tracing::debug!(session = session.id, "DTLS queue full; record dropped");
            }
        }
    }

    async fn on_media(self: &Arc<Self>, idx: usize, pkt: &[u8], from: SocketAddr, now: Instant) {
        let Some(session) = read_lock(&self.by_addr).get(&(idx, from)).cloned() else {
            return;
        };
        Counters::add(&session.counters.packets_in, 1);
        Counters::add(&session.counters.bytes_in, pkt.len() as u64);
        let rtcp = is_rtcp(pkt);
        if !rtcp && !self.ssrc_negotiated(&session, pkt) {
            return;
        }
        let mut buf = pkt.to_vec();
        if !Self::unprotect(&session, rtcp, &mut buf) {
            return;
        }
        // Authenticated and fresh: the only proof that may move the path.
        self.note_authenticated(&session, from, now);
        if rtcp {
            self.on_rtcp(&session, &buf, now).await;
        } else {
            self.forward_media(&session, &buf, now).await;
        }
    }

    /// Authenticate and decrypt in place; counts replays and failures.
    fn unprotect(session: &Session, rtcp: bool, buf: &mut Vec<u8>) -> bool {
        let result = match lock(&session.srtp_in).as_mut() {
            None => return false,
            Some(ctx) if rtcp => ctx.unprotect_rtcp(buf),
            Some(ctx) => ctx.unprotect_rtp(buf),
        };
        match result {
            Ok(()) => true,
            Err(Error::Replay) => {
                Counters::add(&session.counters.replays, 1);
                false
            }
            Err(_) => {
                Counters::add(&session.counters.srtp_auth_failures, 1);
                false
            }
        }
    }

    /// RTP is accepted only on SSRCs the peer negotiated.
    fn ssrc_negotiated(&self, session: &Session, pkt: &[u8]) -> bool {
        let known = pkt
            .get(8..12)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .is_some_and(|ssrc| session.inbound_clock_rate(ssrc).is_some());
        if !known {
            TransportStats::bump(&self.stats.unknown_ssrc_drops);
        }
        known
    }

    fn note_authenticated(&self, session: &Session, from: SocketAddr, now: Instant) {
        if session.is_confirmed_selection(from) {
            return;
        }
        let previous = session.selected_addr();
        match session.apply_authenticated_media(from, now, self.consent_timeout) {
            MediaVerdict::Switched(sel) => {
                let prev = sel.previous.or(previous).unwrap_or(from);
                let why = "authenticated SRTP from nominated address";
                self.log_address_change(session, prev, sel.current, why);
            }
            MediaVerdict::Deferred => {
                let n = TransportStats::bump(&self.stats.address_switches_deferred);
                if should_log(n) {
                    tracing::warn!(target: "rtcstack::security", session = session.id, "address switch postponed by rate limit");
                }
            }
            MediaVerdict::Confirmed | MediaVerdict::None => {}
        }
    }

    /// Account for and forward one authenticated RTP packet.
    pub(super) async fn forward_media(&self, session: &Arc<Session>, buf: &[u8], now: Instant) {
        let Ok(h) = RtpHeader::parse(buf) else {
            return;
        };
        let Some(clock) = session.inbound_clock_rate(h.ssrc) else {
            return;
        };
        lock(&session.inbound)
            .entry(h.ssrc)
            .or_insert_with(|| StreamStats::new(h.ssrc, clock))
            .on_packet(h.sequence, h.timestamp, self.mono_ms(), buf.len());
        let forwards = read_lock(&self.router).route(session.id, h.ssrc).to_vec();
        let packet = SourcePacket {
            header: h,
            bytes: buf,
            clock_rate: clock,
            now,
        };
        for f in &forwards {
            self.send_rtp(f, &packet).await;
        }
    }

    pub(super) async fn send_raw(&self, idx: usize, data: &[u8], to: SocketAddr) {
        if let Err(e) = self.workers[idx].socket.send_to(data, to).await {
            let n = TransportStats::bump(&self.stats.send_errors);
            if should_log(n) {
                tracing::warn!(worker = idx, error = %e, "UDP send failed");
            }
        }
    }
}

/// One authenticated RTP packet on its way to subscribers.
pub(super) struct SourcePacket<'a> {
    pub header: RtpHeader,
    pub bytes: &'a [u8],
    /// Clock rate negotiated for the packet's SSRC.
    pub clock_rate: u32,
    pub now: Instant,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_errors_are_classified() {
        assert_eq!(
            classify_recv_error(ErrorKind::ConnectionReset),
            RecvErrorAction::Ignore
        );
        assert_eq!(
            classify_recv_error(ErrorKind::InvalidInput),
            RecvErrorAction::Fatal
        );
        assert_eq!(
            classify_recv_error(ErrorKind::OutOfMemory),
            RecvErrorAction::Backoff
        );
    }

    #[test]
    fn backoff_grows_caps_and_resets() {
        let mut b = Backoff::default();
        let delays: Vec<_> = (0..12).map(|_| b.next_delay()).collect();
        assert_eq!(delays[0], BACKOFF_MIN);
        assert!(delays.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(*delays.last().unwrap(), BACKOFF_MAX);
        assert!(!b.exhausted());
        b.reset();
        assert_eq!(b.next_delay(), BACKOFF_MIN);
    }
}
