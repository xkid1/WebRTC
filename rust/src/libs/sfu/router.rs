use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::libs::sdp::{Direction, NegotiatedMedia};
use crate::utils::error::{Error, Result};

/// Transport-level session identifier, unique across all rooms.
pub type SessionId = u64;

/// A media track published into a room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrackInfo {
    /// `<peerId>:<mid>` — stable for the life of the publisher's m-section.
    pub track_id: String,
    /// Room the track is published in.
    pub room: String,
    /// Peer id of the publisher.
    pub peer_id: String,
    /// Session of the publisher (never serialised).
    #[serde(skip)]
    pub publisher: SessionId,
    /// Media kind, `audio` or `video`.
    pub kind: String,
    /// Codec name as negotiated with the publisher.
    pub codec: String,
    /// RTP clock rate in Hz.
    pub clock_rate: u32,
    /// Inbound SSRC the publisher sends this track on.
    pub ssrc: u32,
    /// MediaStream id announced to subscribers.
    pub stream_id: String,
}

/// One destination of a forwarded packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forward {
    /// Subscriber session that receives the packet.
    pub session: SessionId,
    /// Payload type the subscriber negotiated.
    pub payload_type: u8,
    /// SSRC to write (equal to the source SSRC unless a collision was resolved).
    pub ssrc: u32,
}

/// Per-router capacity limits.
#[derive(Debug, Clone, Copy)]
pub struct RoomLimits {
    /// Maximum sessions in one room.
    pub max_participants: usize,
    /// Maximum tracks one session may publish.
    pub max_tracks_per_participant: usize,
}

impl Default for RoomLimits {
    fn default() -> Self {
        Self {
            max_participants: 100,
            max_tracks_per_participant: 8,
        }
    }
}

/// Longest accepted room or peer id, matching the transport's own check.
pub const MAX_ID_LEN: usize = 128;

/// One subscriber m-section bound to a published track.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Subscription {
    track_id: String,
    /// Payload type the subscriber negotiated.
    payload_type: u8,
    /// SSRC signalled to the subscriber for this track. It stays fixed even
    /// if the publisher later changes its own SSRC (the router rewrites).
    ssrc: u32,
}

#[derive(Debug, Default)]
struct Participant {
    room: String,
    peer_id: String,
    /// subscriber mid -> subscription
    subscriptions: HashMap<String, Subscription>,
}

#[derive(Debug, Default)]
struct Room {
    members: HashSet<SessionId>,
    tracks: HashMap<String, TrackInfo>,
    /// ssrc -> publisher session. Scoped per room so SSRCs never collide
    /// across rooms and feedback cannot cross a room boundary.
    ssrc_owner: HashMap<u32, SessionId>,
    /// Keys this room currently owns in `Router::forwarding`.
    forward_keys: HashSet<(SessionId, u32)>,
}

/// Room membership, track registry and forwarding table (sans-IO).
#[derive(Debug, Default)]
pub struct Router {
    limits: RoomLimits,
    rooms: HashMap<String, Room>,
    participants: HashMap<SessionId, Participant>,
    forwarding: HashMap<(SessionId, u32), Vec<Forward>>,
}

impl Router {
    /// Create an empty router with the given limits.
    pub fn new(limits: RoomLimits) -> Self {
        Self {
            limits,
            ..Default::default()
        }
    }

    /// Add `session` to `room` as `peer_id`. Creates the room on first join;
    /// a failed join never leaves an empty room behind. Ids must be 1 to
    /// [`MAX_ID_LEN`] bytes and a peer id must not contain `:` (track ids are
    /// `<peerId>:<mid>`); violations return [`Error::Malformed`].
    pub fn join(&mut self, session: SessionId, room: &str, peer_id: &str) -> Result<()> {
        validate_id(room, "room", false)?;
        validate_id(peer_id, "peer id", true)?;
        if self.participants.contains_key(&session) {
            return Err(Error::State(format!("session {session} already joined")));
        }
        let existing = self.rooms.get(room);
        if existing.map_or(0, |r| r.members.len()) >= self.limits.max_participants {
            return Err(Error::Limit(format!("room {room} is full")));
        }
        let duplicate = existing.is_some_and(|r| {
            r.members
                .iter()
                .filter_map(|s| self.participants.get(s))
                .any(|p| p.peer_id == peer_id)
        });
        if duplicate {
            return Err(Error::State(format!(
                "peer {peer_id} already in room {room}"
            )));
        }
        self.rooms
            .entry(room.to_string())
            .or_default()
            .members
            .insert(session);
        self.participants.insert(
            session,
            Participant {
                room: room.into(),
                peer_id: peer_id.into(),
                ..Default::default()
            },
        );
        Ok(())
    }

    /// Remove a participant; returns the tracks that disappeared.
    pub fn leave(&mut self, session: SessionId) -> Vec<TrackInfo> {
        let Some(p) = self.participants.remove(&session) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        if let Some(room) = self.rooms.get_mut(&p.room) {
            room.members.remove(&session);
            removed = take_session_tracks(room, session);
            let ids: Vec<String> = removed.iter().map(|t| t.track_id.clone()).collect();
            drop_subscriptions(&mut self.participants, &room.members, &ids);
        }
        self.rebuild_room(&p.room);
        if self
            .rooms
            .get(&p.room)
            .is_some_and(|r| r.members.is_empty())
        {
            self.rooms.remove(&p.room);
        }
        removed
    }

    /// Apply a completed negotiation for `session`: register newly published
    /// tracks and bind subscriptions. Returns newly published tracks.
    ///
    /// Atomic: everything is validated before anything is changed, so on
    /// `Err` the router state is exactly what it was before the call.
    pub fn apply_negotiation(
        &mut self,
        session: SessionId,
        media: &[NegotiatedMedia],
        subscriptions: &HashMap<String, String>,
    ) -> Result<Vec<TrackInfo>> {
        let p = self
            .participants
            .get(&session)
            .ok_or_else(|| Error::NotFound("participant".into()))?;
        let (room_id, peer_id) = (p.room.clone(), p.peer_id.clone());
        let room = self
            .rooms
            .get(&room_id)
            .ok_or_else(|| Error::State(format!("room {room_id} missing for session")))?;

        let plan = self.plan_publications(session, &room_id, room, &peer_id, media)?;
        let subs = Self::plan_subscriptions(session, room, &plan, media, subscriptions)?;

        // Commit: every fallible step is done before the first mutation.
        let Some(room) = self.rooms.get_mut(&room_id) else {
            return Err(Error::State(format!("room {room_id} vanished")));
        };
        let Some(p) = self.participants.get_mut(&session) else {
            return Err(Error::State("participant vanished".into()));
        };
        let old = take_session_tracks(room, session);
        let old_ids: HashSet<String> = old.into_iter().map(|t| t.track_id).collect();
        let planned: HashSet<&str> = plan.iter().map(|t| t.track_id.as_str()).collect();
        let gone: Vec<String> = old_ids
            .iter()
            .filter(|id| !planned.contains(id.as_str()))
            .cloned()
            .collect();
        let mut published = Vec::new();
        for info in plan {
            if !old_ids.contains(&info.track_id) {
                published.push(info.clone());
            }
            room.ssrc_owner.insert(info.ssrc, session);
            room.tracks.insert(info.track_id.clone(), info);
        }
        p.subscriptions = subs;
        // Subscriptions to unpublished tracks must not resurrect on republish.
        drop_subscriptions(&mut self.participants, &room.members, &gone);
        self.rebuild_room(&room_id);
        Ok(published)
    }

    /// Final set of tracks `session` publishes after this negotiation, in
    /// media order. Read-only; every `TrackInfo` is rebuilt from the current
    /// negotiation so codec, kind and SSRC never go stale.
    fn plan_publications(
        &self,
        session: SessionId,
        room_id: &str,
        room: &Room,
        peer_id: &str,
        media: &[NegotiatedMedia],
    ) -> Result<Vec<TrackInfo>> {
        let mut plan: Vec<TrackInfo> = Vec::new();
        let mut seen_tracks = HashSet::new();
        let mut seen_ssrcs = HashSet::new();
        for m in media.iter().filter(|m| m.direction.receives()) {
            let Some(&ssrc) = m.remote_ssrcs.first() else {
                continue;
            };
            let track_id = format!("{peer_id}:{}", m.mid);
            if room.ssrc_owner.get(&ssrc).is_some_and(|&o| o != session) {
                return Err(Error::State(format!(
                    "SSRC {ssrc} already published by another session"
                )));
            }
            if !seen_ssrcs.insert(ssrc) || !seen_tracks.insert(track_id.clone()) {
                return Err(Error::State(format!(
                    "duplicate mid or SSRC {ssrc} in negotiation"
                )));
            }
            if room
                .tracks
                .get(&track_id)
                .is_some_and(|t| t.publisher != session)
            {
                return Err(Error::State(format!("track {track_id} already exists")));
            }
            plan.push(Self::new_track(
                session, room_id, peer_id, &track_id, ssrc, m,
            ));
        }
        if plan.len() > self.limits.max_tracks_per_participant {
            return Err(Error::Limit("too many published tracks".into()));
        }
        Ok(plan)
    }

    fn new_track(
        session: SessionId,
        room_id: &str,
        peer_id: &str,
        track_id: &str,
        ssrc: u32,
        m: &NegotiatedMedia,
    ) -> TrackInfo {
        let stream_id = m
            .remote_msid
            .as_deref()
            .and_then(|s| s.split(' ').next())
            .unwrap_or(peer_id)
            .to_string();
        TrackInfo {
            track_id: track_id.to_string(),
            room: room_id.to_string(),
            peer_id: peer_id.to_string(),
            publisher: session,
            kind: m.kind.clone(),
            codec: m.codec.name.clone(),
            clock_rate: m.codec.clock_rate,
            ssrc,
            stream_id,
        }
    }

    /// Validate and build the subscription map (subscriber mid -> record)
    /// without touching router state. The track's current SSRC is the one
    /// signalled to the subscriber.
    fn plan_subscriptions(
        session: SessionId,
        room: &Room,
        plan: &[TrackInfo],
        media: &[NegotiatedMedia],
        subscriptions: &HashMap<String, String>,
    ) -> Result<HashMap<String, Subscription>> {
        let mut subs = HashMap::new();
        for m in media {
            if !(m.direction.sends() || m.direction == Direction::Inactive) {
                continue;
            }
            let Some(track_id) = subscriptions.get(&m.mid) else {
                continue;
            };
            if plan.iter().any(|t| &t.track_id == track_id) {
                return Err(Error::State("cannot subscribe to own track".into()));
            }
            let t = room
                .tracks
                .get(track_id)
                .filter(|t| t.publisher != session)
                .ok_or_else(|| Error::NotFound(format!("track {track_id}")))?;
            if !t.codec.eq_ignore_ascii_case(&m.codec.name) || t.kind != m.kind {
                return Err(Error::Unsupported(format!(
                    "codec mismatch for {track_id}: {} vs {}",
                    t.codec, m.codec.name
                )));
            }
            let sub = Subscription {
                track_id: track_id.clone(),
                payload_type: m.codec.payload_type,
                ssrc: t.ssrc,
            };
            subs.insert(m.mid.clone(), sub);
        }
        Ok(subs)
    }

    /// Look up one published track by room and track id.
    pub fn track(&self, room: &str, track_id: &str) -> Option<&TrackInfo> {
        self.rooms.get(room)?.tracks.get(track_id)
    }

    /// All tracks currently published in `room` (empty if the room is unknown).
    pub fn tracks(&self, room: &str) -> Vec<TrackInfo> {
        self.rooms
            .get(room)
            .map(|r| r.tracks.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Sessions currently in `room` (empty if the room is unknown).
    pub fn members(&self, room: &str) -> Vec<SessionId> {
        self.rooms
            .get(room)
            .map(|r| r.members.iter().copied().collect())
            .unwrap_or_default()
    }

    /// `(room, peer id)` of a joined session.
    pub fn room_of(&self, session: SessionId) -> Option<(&str, &str)> {
        self.participants
            .get(&session)
            .map(|p| (p.room.as_str(), p.peer_id.as_str()))
    }

    /// Destinations for a packet received from `from` on `ssrc`. Hot path:
    /// a single hash lookup.
    #[inline]
    pub fn route(&self, from: SessionId, ssrc: u32) -> &[Forward] {
        self.forwarding
            .get(&(from, ssrc))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Publisher session that owns `media_ssrc`, searched across all rooms.
    ///
    /// Legacy: prefer [`Router::feedback_target_for`]. This variant has no
    /// sender context, so it performs no authorisation, expects the
    /// publisher's own SSRC, and returns `None` when more than one room has a
    /// publisher using the SSRC.
    pub fn feedback_target(&self, media_ssrc: u32) -> Option<SessionId> {
        let mut owners = self
            .rooms
            .values()
            .filter_map(|r| r.ssrc_owner.get(&media_ssrc).copied());
        let first = owners.next()?;
        owners.next().is_none().then_some(first)
    }

    /// Resolve RTCP feedback (PLI/FIR/NACK) sent by `from` about `media_ssrc`.
    ///
    /// `media_ssrc` is the SSRC the subscriber was told about. Returns
    /// `(publisher session, publisher's current SSRC)` only if `from` is in
    /// the same room as the publisher and subscribes to that track. The two
    /// SSRCs differ after a publisher SSRC change: subscribers keep receiving
    /// on the SSRC they were signalled, so the caller must rewrite the
    /// feedback's media SSRC to the returned one before sending it upstream.
    pub fn feedback_target_for(
        &self,
        from: SessionId,
        media_ssrc: u32,
    ) -> Option<(SessionId, u32)> {
        let p = self.participants.get(&from)?;
        let room = self.rooms.get(&p.room)?;
        p.subscriptions
            .values()
            .filter(|s| s.ssrc == media_ssrc)
            .find_map(|s| room.tracks.get(&s.track_id))
            .map(|t| (t.publisher, t.ssrc))
    }

    /// Number of joined sessions across all rooms.
    pub fn session_count(&self) -> usize {
        self.participants.len()
    }

    #[cfg(test)]
    pub(super) fn room_count(&self) -> usize {
        self.rooms.len()
    }

    /// Recompute the forwarding entries of one room only, so a join, leave or
    /// negotiation never walks other rooms while holding the router lock.
    fn rebuild_room(&mut self, room_id: &str) {
        let Some(room) = self.rooms.get_mut(room_id) else {
            return;
        };
        for key in room.forward_keys.drain() {
            self.forwarding.remove(&key);
        }
        for sub in &room.members {
            let Some(p) = self.participants.get(sub) else {
                continue;
            };
            for s in p.subscriptions.values() {
                if let Some(t) = room.tracks.get(&s.track_id) {
                    let key = (t.publisher, t.ssrc);
                    room.forward_keys.insert(key);
                    self.forwarding.entry(key).or_default().push(Forward {
                        session: *sub,
                        payload_type: s.payload_type,
                        ssrc: s.ssrc,
                    });
                }
            }
        }
    }
}

/// Remove and return every track `session` publishes in `room`, together
/// with its SSRC ownership entries.
fn take_session_tracks(room: &mut Room, session: SessionId) -> Vec<TrackInfo> {
    let ids: Vec<String> = room
        .tracks
        .values()
        .filter(|t| t.publisher == session)
        .map(|t| t.track_id.clone())
        .collect();
    room.ssrc_owner.retain(|_, owner| *owner != session);
    ids.iter().filter_map(|id| room.tracks.remove(id)).collect()
}

/// Drop subscriptions to `track_ids` held by `members`. Track ids are not
/// room-qualified, so callers must pass only the owning room's members.
fn drop_subscriptions(
    participants: &mut HashMap<SessionId, Participant>,
    members: &HashSet<SessionId>,
    track_ids: &[String],
) {
    if track_ids.is_empty() {
        return;
    }
    for member in members {
        if let Some(p) = participants.get_mut(member) {
            p.subscriptions
                .retain(|_, s| !track_ids.contains(&s.track_id));
        }
    }
}

fn validate_id(value: &str, what: &str, forbid_colon: bool) -> Result<()> {
    if value.is_empty() || value.len() > MAX_ID_LEN || (forbid_colon && value.contains(':')) {
        return Err(Error::Malformed(format!(
            "{what} must be 1-{MAX_ID_LEN} bytes{}",
            if forbid_colon { " without ':'" } else { "" }
        )));
    }
    Ok(())
}
