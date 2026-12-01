//! Offer/answer handling.
//!
//! `negotiate` runs on the caller's thread (it is a plain `fn`, callable
//! without a tokio runtime). Steps, each in its own helper:
//!
//! 1. parse + validate the offer's transport parameters,
//! 2. under the router write lock: resolve subscriptions, plan pooled
//!    outbound SSRCs, build the answer, apply the negotiation (so the SSRCs
//!    announced in the SDP are exactly the ones the router will use),
//! 3. publish the result: media table, inbound SSRC set, events.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::events::{NegotiateResult, ServerEvent};
use super::identifiers::wire_ids;
use super::locks::{lock, write_lock};
use super::outbound::{Plan, Wanted};
use super::server::Inner;
use super::session::Session;
use crate::libs::dtls::parse_fingerprint;
use crate::libs::sdp::{
    build_answer, AnswerOptions, NegotiatedMedia, OutboundTrack, SessionDescription,
};
use crate::libs::sfu::{Router, TrackInfo};
use crate::libs::signaling::SdpAction;
use crate::utils::error::{Error, Result};

/// Subscription entries accepted per offer.
const MAX_SUBSCRIPTIONS: usize = 256;

/// Transport parameters taken from the offer.
struct RemoteTransport {
    fingerprint: [u8; 32],
    ufrag: String,
}

impl RemoteTransport {
    fn from_offer(offer: &SessionDescription) -> Result<Self> {
        let first = offer
            .media
            .iter()
            .find(|m| !m.is_rejected())
            .ok_or_else(|| Error::Malformed("offer has no active m-section".into()))?;
        let fingerprint = parse_fingerprint(
            offer
                .transport_attr(first, "fingerprint")
                .ok_or_else(|| Error::Auth("missing fingerprint".into()))?,
        )?;
        let ufrag = offer
            .transport_attr(first, "ice-ufrag")
            .ok_or_else(|| Error::Auth("missing ice-ufrag".into()))?
            .to_string();
        Ok(Self { fingerprint, ufrag })
    }
}

/// What a successful router commit produced.
struct Committed {
    answer: String,
    media: Vec<NegotiatedMedia>,
    published: Vec<TrackInfo>,
    removed: Vec<TrackInfo>,
}

impl Inner {
    pub(super) fn negotiate(
        self: &Arc<Self>,
        session_id: &str,
        offer_sdp: &str,
        subscriptions: &HashMap<String, String>,
    ) -> Result<NegotiateResult> {
        let session = self.session(session_id)?;
        // Held until return: concurrent offers on one session would
        // interleave on the router and the outbound SSRC pool.
        let _negotiating = session.begin_negotiation()?;
        if subscriptions.len() > MAX_SUBSCRIPTIONS {
            return Err(Error::Limit(format!(
                "more than {MAX_SUBSCRIPTIONS} subscriptions in one offer"
            )));
        }
        let offer = SessionDescription::parse(offer_sdp)?;
        let remote = RemoteTransport::from_offer(&offer)?;
        check_fingerprint_unchanged(&session, &remote.fingerprint)?;
        lock(&session.negotiation).apply(SdpAction::SetRemoteOffer)?;
        // Rolls the JSEP state back on every exit but success, including an
        // unwinding panic that napi's `catch_unwind` turns into a JS error.
        let mut rollback = RollbackOnDrop::armed(&session);
        // A panic after `commit_negotiation` but before `SetLocalAnswer`
        // rolls the JSEP state back, yet leaves the router and the outbound
        // SSRC pool already committed. That is safe: the client never got an
        // answer, and its next offer re-resolves every subscription from
        // scratch, which reconciles both.
        let committed = self.commit_negotiation(&session, &offer, subscriptions)?;
        let result = self.publish_negotiation(&session, remote, committed)?;
        rollback.disarm();
        Ok(result)
    }

    /// Build the answer and apply it to the router atomically.
    fn commit_negotiation(
        &self,
        session: &Session,
        offer: &SessionDescription,
        subscriptions: &HashMap<String, String>,
    ) -> Result<Committed> {
        let mut router = write_lock(&self.router);
        let before = own_tracks(&router, session);
        let resolved = resolve_subscriptions(&router, session, offer, subscriptions)?;
        let mut outbound = lock(&session.outbound);
        let plan = outbound.plan(&wanted(&resolved))?;
        let opts = self.answer_options(session, &resolved, &plan);
        let (answer, media) = build_answer(offer, &opts)?;
        let published = router.apply_negotiation(session.id, &media, subscriptions)?;
        outbound.commit(plan);
        let after = own_tracks(&router, session);
        Ok(Committed {
            answer: answer.serialize(),
            media,
            published,
            removed: diff_tracks(&before, &after),
        })
    }

    /// Answer parameters, announcing each subscription under its pooled SSRC
    /// and SDP-safe ids.
    fn answer_options(
        &self,
        session: &Session,
        resolved: &[(String, TrackInfo)],
        plan: &Plan,
    ) -> AnswerOptions {
        let (ice_ufrag, ice_pwd) = {
            let ice = lock(&session.ice);
            (ice.local.ufrag.clone(), ice.local.pwd.clone())
        };
        let outbound: HashMap<String, OutboundTrack> = resolved
            .iter()
            .filter_map(|(mid, t)| {
                let ids = wire_ids(&self.wire_key, t);
                Some((
                    mid.clone(),
                    OutboundTrack {
                        ssrc: plan.pooled_for(mid)?,
                        cname: ids.cname,
                        stream_id: ids.stream_id,
                        track_id: ids.track_id,
                    },
                ))
            })
            .collect();
        AnswerOptions {
            ice_ufrag,
            ice_pwd,
            fingerprint: self.identity.fingerprint_sdp(),
            candidates: self.workers[session.worker]
                .candidates
                .iter()
                .map(|c| c.to_string())
                .collect(),
            ice_lite: true,
            audio_codecs: self.config.audio_codecs.clone(),
            video_codecs: self.config.video_codecs.clone(),
            outbound,
            session_id: session.id_string(),
        }
    }

    /// Everything after the router accepted the negotiation (infallible
    /// except the final JSEP transition).
    fn publish_negotiation(
        self: &Arc<Self>,
        session: &Arc<Session>,
        remote: RemoteTransport,
        committed: Committed,
    ) -> Result<NegotiateResult> {
        let Committed {
            answer,
            media,
            published,
            removed,
        } = committed;
        self.update_inbound_ssrcs(session, &media);
        *lock(&session.media) = media;
        *lock(&session.remote_fingerprint) = Some(remote.fingerprint);
        lock(&session.ice).set_remote_ufrag(remote.ufrag);
        lock(&session.negotiation).apply(SdpAction::SetLocalAnswer)?;

        for t in &published {
            self.emit(ServerEvent::TrackPublished { track: t.clone() });
        }
        for track in removed {
            self.emit(ServerEvent::TrackRemoved { track });
        }
        if session.is_connected() {
            self.spawn_keyframe_requests(session);
        }
        Ok(NegotiateResult { answer, published })
    }

    /// Replace the set of SSRCs the session may send on. SSRCs that are no
    /// longer negotiated lose their receive state (`remove_ssrc` on the
    /// inbound context only; send state is never touched).
    fn update_inbound_ssrcs(&self, session: &Session, media: &[NegotiatedMedia]) {
        let next: HashMap<u32, u32> = media
            .iter()
            .filter(|m| m.direction.receives())
            .flat_map(|m| m.remote_ssrcs.iter().map(|s| (*s, m.codec.clock_rate)))
            .collect();
        let gone: Vec<u32> = {
            let mut current = write_lock(&session.inbound_ssrcs);
            let gone = current
                .keys()
                .filter(|s| !next.contains_key(s))
                .copied()
                .collect();
            *current = next;
            gone
        };
        if gone.is_empty() {
            return;
        }
        if let Some(ctx) = lock(&session.srtp_in).as_mut() {
            for ssrc in &gone {
                if let Err(e) = ctx.remove_ssrc(*ssrc) {
                    tracing::debug!(session = session.id, ssrc, error = %e, "remove_ssrc failed");
                }
            }
        }
        let mut stats = lock(&session.inbound);
        for ssrc in &gone {
            stats.remove(ssrc);
        }
    }

    /// Fire-and-forget keyframe requests on the server's own runtime.
    pub(super) fn spawn_keyframe_requests(self: &Arc<Self>, session: &Arc<Session>) {
        let weak = Arc::downgrade(self);
        let session = session.clone();
        self.runtime.spawn(async move {
            if let Some(inner) = weak.upgrade() {
                inner.request_keyframes_for(&session).await;
            }
        });
    }
}

/// Subscription requests for the outbound SSRC pool.
fn wanted(resolved: &[(String, TrackInfo)]) -> Vec<Wanted> {
    resolved
        .iter()
        .map(|(mid, t)| Wanted {
            mid: mid.clone(),
            track_id: t.track_id.clone(),
            announced: t.ssrc,
        })
        .collect()
}

/// Returns the session's JSEP state to stable unless disarmed. Without it a
/// panic between `SetRemoteOffer` and `SetLocalAnswer` would leave the
/// session stuck in have-remote-offer (and every later offer would need a
/// rollback it can no longer request).
pub(super) struct RollbackOnDrop<'a> {
    session: &'a Session,
    armed: bool,
}

impl<'a> RollbackOnDrop<'a> {
    pub(super) fn armed(session: &'a Session) -> Self {
        Self {
            session,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RollbackOnDrop<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Err(e) = lock(&self.session.negotiation).apply(SdpAction::Rollback) {
            tracing::debug!(error = %e, "negotiation rollback failed");
        }
    }
}

fn check_fingerprint_unchanged(session: &Session, fingerprint: &[u8; 32]) -> Result<()> {
    let known = *lock(&session.remote_fingerprint);
    if session.dtls_started.load(Ordering::Acquire) && known.is_some_and(|f| f != *fingerprint) {
        return Err(Error::Auth(
            "DTLS fingerprint changed during session".into(),
        ));
    }
    Ok(())
}

fn own_tracks(router: &Router, s: &Session) -> Vec<TrackInfo> {
    router
        .tracks(&s.room)
        .into_iter()
        .filter(|t| t.publisher == s.id)
        .collect()
}

/// Tracks present in `before` but not in `after`.
fn diff_tracks(before: &[TrackInfo], after: &[TrackInfo]) -> Vec<TrackInfo> {
    let kept: HashSet<&str> = after.iter().map(|t| t.track_id.as_str()).collect();
    before
        .iter()
        .filter(|t| !kept.contains(t.track_id.as_str()))
        .cloned()
        .collect()
}

/// Look up every requested track in the session's room. Subscriptions for
/// mids the offer does not contain are ignored (they cannot be used).
fn resolve_subscriptions(
    router: &Router,
    session: &Session,
    offer: &SessionDescription,
    subscriptions: &HashMap<String, String>,
) -> Result<Vec<(String, TrackInfo)>> {
    let offered: HashSet<&str> = offer.media.iter().filter_map(|m| m.mid()).collect();
    let mut resolved = Vec::new();
    for (mid, track_id) in subscriptions {
        let track = router
            .track(&session.room, track_id)
            .ok_or_else(|| Error::NotFound(format!("track {track_id}")))?;
        if offered.contains(mid.as_str()) {
            resolved.push((mid.clone(), track.clone()));
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn track(id: &str) -> TrackInfo {
        TrackInfo {
            track_id: id.into(),
            room: "r".into(),
            peer_id: "p".into(),
            publisher: 1,
            kind: "audio".into(),
            codec: "opus".into(),
            clock_rate: 48_000,
            ssrc: 1,
            stream_id: "s".into(),
        }
    }

    #[test]
    fn diff_reports_only_removed_tracks() {
        let before = vec![track("p:0"), track("p:1")];
        let after = vec![track("p:1"), track("p:2")];
        let removed = diff_tracks(&before, &after);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].track_id, "p:0");
    }
}
