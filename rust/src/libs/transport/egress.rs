//! Send path: RTP forwarding, RTCP (sender reports, feedback, keyframe
//! requests) and the SRTP error policy.
//!
//! Everything sent to a subscriber is rebuilt, never copied through:
//! outbound SSRCs come from the subscriber's pool, sequence numbers and
//! timestamps from its [`Resequencer`](super::resequence::Resequencer), and
//! feedback sent upstream carries our own sender SSRC and the publisher's
//! *current* media SSRC. A subscriber therefore cannot choose any SSRC that
//! ends up in another session's SRTP send context.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::ingress::SourcePacket;
use super::locks::{lock, read_lock};
use super::resequence::SourceRtp;
use super::rewrite::{
    build_nack, forwarded_sender_report, set_sequence, set_timestamp, translate_nack,
};
use super::server::Inner;
use super::session::Session;
use super::stats::{should_log, TransportStats};
use crate::libs::monitor::{CloseReason, Counters};
use crate::libs::rtp::{build_pli, RtcpIter, RtcpPacket, RtcpType, RtpHeader};
use crate::libs::sfu::{Forward, SessionId};
use crate::utils::error::Error;

/// Minimum spacing of keyframe requests per publisher SSRC.
pub(super) const KEYFRAME_MIN_INTERVAL: Duration = Duration::from_millis(500);
/// Feedback packets acted on per received compound packet.
const MAX_FEEDBACK_PER_COMPOUND: usize = 8;
/// NACK entries forwarded per feedback packet.
const MAX_NACK_ENTRIES: usize = 32;

/// Publisher a feedback message is about, and its current media SSRC.
struct FeedbackTarget {
    publisher: Arc<Session>,
    ssrc: u32,
}

/// RTCP to send: destination session and plaintext packet.
type Outgoing = Vec<(Arc<Session>, Vec<u8>)>;

impl Inner {
    /// Forward one packet to a subscriber.
    pub(super) async fn send_rtp(&self, f: &Forward, src: &SourcePacket<'_>) {
        let now = src.now;
        let Some(dst) = self.session_by_id(f.session) else {
            return;
        };
        let Some(addr) = dst.send_target(now, self.consent_timeout) else {
            TransportStats::bump(&self.stats.no_consent_drops);
            return;
        };
        let Some((pooled, seq, ts)) = Self::resequence(&dst, f, src) else {
            return;
        };
        let mut out = src.bytes.to_vec();
        RtpHeader::set_payload_type(&mut out, f.payload_type);
        RtpHeader::set_ssrc(&mut out, pooled);
        set_sequence(&mut out, seq);
        set_timestamp(&mut out, ts);
        let protected = match lock(&dst.srtp_out).as_mut() {
            Some(ctx) => ctx.protect_rtp(&mut out),
            None => return,
        };
        match protected {
            Ok(()) => self.send_to(&dst, &out, addr).await,
            Err(e) => self.on_protect_error(&dst, "rtp", &e),
        }
    }

    /// Outbound `(pooled ssrc, sequence, timestamp)` for a forwarded packet.
    fn resequence(dst: &Session, f: &Forward, src: &SourcePacket<'_>) -> Option<(u32, u16, u32)> {
        let mut outbound = lock(&dst.outbound);
        let pooled = outbound.pooled_for_announced(f.ssrc)?;
        let h = &src.header;
        let source = SourceRtp {
            ssrc: h.ssrc,
            seq: h.sequence,
            ts: h.timestamp,
        };
        let (seq, ts) =
            outbound
                .stream_mut(pooled, src.now)
                .rewrite(source, src.now, src.clock_rate);
        Some((pooled, seq, ts))
    }

    /// Send one RTCP packet (plaintext in) to a session. Returns `false` if
    /// nothing was sent: no consent for the selected address, no SRTP keys
    /// yet, or the packet could not be protected.
    pub(super) async fn send_rtcp(&self, dst: &Session, plain: &[u8], now: Instant) -> bool {
        let Some(addr) = dst.send_target(now, self.consent_timeout) else {
            TransportStats::bump(&self.stats.no_consent_drops);
            return false;
        };
        let mut out = plain.to_vec();
        let protected = match lock(&dst.srtp_out).as_mut() {
            Some(ctx) => ctx.protect_rtcp(&mut out),
            None => return false,
        };
        if let Err(e) = protected {
            self.on_protect_error(dst, "rtcp", &e);
            return false;
        }
        self.send_to(dst, &out, addr).await;
        true
    }

    /// SRTP send failures are counted and logged (sampled), never silent. A
    /// `Limit` error means the send context is exhausted (ROC / SRTCP index):
    /// only a new DTLS handshake rekeys it, so the session is closed.
    pub(super) fn on_protect_error(&self, dst: &Session, kind: &str, e: &Error) {
        let n = TransportStats::bump(&self.stats.srtp_send_errors);
        if matches!(e, Error::Limit(_)) {
            // Until a dedicated close reason exists the session closes as
            // `dtls-failed`, so say why here, as a security event.
            tracing::warn!(target: "rtcstack::security", event = "srtp_send_context_exhausted", session = dst.id, kind, error = %e, "SRTP send state exhausted; closing session (rekey required)");
            self.close_in_background(dst.id, CloseReason::DtlsFailed);
        } else if should_log(n) {
            tracing::warn!(session = dst.id, kind, error = %e, count = n, "SRTP protect failed; packet dropped");
        }
    }

    async fn send_to(&self, dst: &Session, data: &[u8], addr: SocketAddr) {
        match self.workers[dst.worker].socket.send_to(data, addr).await {
            Ok(_) => {
                Counters::add(&dst.counters.packets_out, 1);
                Counters::add(&dst.counters.bytes_out, data.len() as u64);
                Counters::add(&self.counters.packets_out, 1);
                Counters::add(&self.counters.bytes_out, data.len() as u64);
            }
            Err(e) => {
                let n = TransportStats::bump(&self.stats.send_errors);
                if should_log(n) {
                    tracing::warn!(session = dst.id, error = %e, "UDP send failed");
                }
            }
        }
    }

    // ---- RTCP ingress ------------------------------------------------------

    /// Handle a decrypted compound RTCP packet from `session`.
    pub(super) async fn on_rtcp(&self, session: &Arc<Session>, compound: &[u8], now: Instant) {
        for (dst, data) in self.plan_rtcp(session, compound, now) {
            let _sent = self.send_rtcp(&dst, &data, now).await;
        }
    }

    pub(super) fn plan_rtcp(
        &self,
        session: &Arc<Session>,
        compound: &[u8],
        now: Instant,
    ) -> Outgoing {
        let mut out = Outgoing::new();
        let mut feedback_budget = MAX_FEEDBACK_PER_COMPOUND;
        for pkt in RtcpIter::new(compound) {
            let Ok(pkt) = pkt else {
                tracing::debug!(
                    session = session.id,
                    "malformed RTCP compound; rest ignored"
                );
                break;
            };
            match pkt.kind {
                RtcpType::SenderReport => self.plan_sender_report(session, &pkt, &mut out),
                RtcpType::PayloadFeedback | RtcpType::TransportFeedback => {
                    if !(pkt.is_keyframe_request() || pkt.is_nack()) {
                        continue;
                    }
                    if feedback_budget == 0 {
                        TransportStats::bump(&self.stats.feedback_capped);
                        continue;
                    }
                    feedback_budget -= 1;
                    self.plan_feedback(session, &pkt, now, &mut out);
                }
                _ => {}
            }
        }
        out
    }

    /// Forward a publisher's sender report to its subscribers under the
    /// SSRC and timeline each of them was told about.
    fn plan_sender_report(&self, session: &Session, pkt: &RtcpPacket<'_>, out: &mut Outgoing) {
        let (Some(ssrc), Some(ntp), Some(rtp_ts)) =
            (pkt.sender_ssrc(), pkt.raw.get(8..16), pkt.raw.get(16..20))
        else {
            return;
        };
        if session.inbound_clock_rate(ssrc).is_none() {
            return;
        }
        let rtp_ts = u32::from_be_bytes([rtp_ts[0], rtp_ts[1], rtp_ts[2], rtp_ts[3]]);
        if let Some(st) = lock(&session.inbound).get_mut(&ssrc) {
            st.last_sr_compact = u32::from_be_bytes([ntp[2], ntp[3], ntp[4], ntp[5]]);
            st.last_sr_arrival_ms = self.mono_ms();
        }
        let forwards = read_lock(&self.router).route(session.id, ssrc).to_vec();
        for f in forwards {
            let Some(dst) = self.session_by_id(f.session) else {
                continue;
            };
            let mapped = {
                let outbound = lock(&dst.outbound);
                outbound.pooled_for_announced(f.ssrc).and_then(|pooled| {
                    let ts = match outbound.stream(pooled) {
                        Some(stream) => stream.map_sender_ts(ssrc, rtp_ts)?,
                        None => rtp_ts,
                    };
                    Some((pooled, ts))
                })
            };
            if let Some((pooled, ts)) = mapped {
                if let Some(sr) = forwarded_sender_report(pkt.raw, pooled, ts) {
                    out.push((dst, sr));
                }
            }
        }
    }

    /// Authorise and translate one PLI/FIR/NACK from a subscriber.
    fn plan_feedback(
        &self,
        session: &Session,
        pkt: &RtcpPacket<'_>,
        now: Instant,
        out: &mut Outgoing,
    ) {
        let Some(media_ssrc) = pkt.media_ssrc() else {
            return;
        };
        let is_keyframe = pkt.is_keyframe_request();
        let counter = if is_keyframe {
            &session.counters.keyframe_requests
        } else {
            &session.counters.nacks
        };
        Counters::add(counter, 1);
        let Some(target) = self.authorise_feedback(session, media_ssrc) else {
            return;
        };
        if is_keyframe {
            self.plan_keyframe(&target, now, out);
        } else {
            self.plan_nack(session, pkt, media_ssrc, target, now, out);
        }
    }

    /// Resolve the publisher a subscriber's feedback is about, or `None` (and
    /// a security log) if the sender does not receive that stream.
    ///
    /// The `outbound` guard is released before the router lock is taken:
    /// `commit_negotiation` holds the router write lock while it takes
    /// `outbound`, so nesting them here would deadlock (see `locks.rs`).
    fn authorise_feedback(&self, session: &Session, media_ssrc: u32) -> Option<FeedbackTarget> {
        // The subscriber addresses the SSRC it was told (its pooled one);
        // the router knows the announced one.
        let announced = lock(&session.outbound).announced_for_pooled(media_ssrc);
        let target = announced
            .and_then(|a| read_lock(&self.router).feedback_target_for(session.id, a))
            .and_then(|(id, ssrc)| Some((self.session_by_id(id)?, ssrc)));
        let Some((publisher, ssrc)) = target else {
            let n = TransportStats::bump(&self.stats.feedback_unauthorized);
            if should_log(n) {
                tracing::warn!(target: "rtcstack::security", session = session.id, media_ssrc, "feedback for a stream the sender does not receive; dropped");
            }
            return None;
        };
        Some(FeedbackTarget { publisher, ssrc })
    }

    /// PLI and FIR both become one server-built PLI: no FIR sequence state,
    /// one code path, rate limited per publisher SSRC.
    fn plan_keyframe(&self, target: &FeedbackTarget, now: Instant, out: &mut Outgoing) {
        let p = &target.publisher;
        if p.keyframe_allowed(target.ssrc, now, KEYFRAME_MIN_INTERVAL) {
            out.push((p.clone(), build_pli(p.rtcp_ssrc, target.ssrc)));
        } else {
            TransportStats::bump(&self.stats.feedback_coalesced);
        }
    }

    /// Forward a NACK upstream: only recent packets of the current source
    /// stream, translated to the publisher's numbering, within the session's
    /// NACK budget (counted in entries).
    fn plan_nack(
        &self,
        session: &Session,
        pkt: &RtcpPacket<'_>,
        media_ssrc: u32,
        target: FeedbackTarget,
        now: Instant,
        out: &mut Outgoing,
    ) {
        let mut entries = {
            let outbound = lock(&session.outbound);
            // Nothing was ever sent on this SSRC: nothing to retransmit.
            let Some(stream) = outbound.stream(media_ssrc) else {
                return;
            };
            translate_nack(pkt.raw, |s| stream.out_to_source_seq(s), MAX_NACK_ENTRIES)
        };
        let granted = lock(&session.nack_limiter).take_up_to(now, entries.len());
        if granted < entries.len() {
            TransportStats::bump(&self.stats.feedback_capped);
            entries.truncate(granted);
        }
        let publisher = target.publisher;
        if let Some(nack) = build_nack(publisher.rtcp_ssrc, target.ssrc, &entries) {
            out.push((publisher, nack));
        }
    }

    // ---- keyframes -----------------------------------------------------------

    /// Ask a publisher for a keyframe unless one was requested very recently.
    pub(super) async fn request_keyframe(&self, publisher: &Session, ssrc: u32, now: Instant) {
        if publisher.keyframe_allowed(ssrc, now, KEYFRAME_MIN_INTERVAL) {
            let _sent = self
                .send_rtcp(publisher, &build_pli(publisher.rtcp_ssrc, ssrc), now)
                .await;
        } else {
            TransportStats::bump(&self.stats.feedback_coalesced);
        }
    }

    /// Ask publishers of every video track `subscriber` receives for a keyframe.
    pub(super) async fn request_keyframes_for(&self, subscriber: &Session) {
        let targets: Vec<(SessionId, u32)> = {
            let router = read_lock(&self.router);
            router
                .tracks(&subscriber.room)
                .into_iter()
                .filter(|t| {
                    t.kind == "video"
                        && router
                            .route(t.publisher, t.ssrc)
                            .iter()
                            .any(|f| f.session == subscriber.id)
                })
                .map(|t| (t.publisher, t.ssrc))
                .collect()
        };
        let now = Instant::now();
        for (publisher, ssrc) in targets {
            if let Some(p) = self.session_by_id(publisher) {
                self.request_keyframe(&p, ssrc, now).await;
            }
        }
    }
}
