use std::collections::HashMap;

use super::*;
use crate::libs::sdp::{Codec, Direction, NegotiatedMedia};
use crate::Error;

fn media(mid: &str, dir: Direction, ssrc: Option<u32>, pt: u8) -> NegotiatedMedia {
    NegotiatedMedia {
        mid: mid.into(),
        kind: "video".into(),
        direction: dir,
        codec: Codec {
            payload_type: pt,
            name: "VP8".into(),
            clock_rate: 90_000,
            channels: None,
            fmtp: None,
            rtcp_fb: vec![],
        },
        remote_ssrcs: ssrc.into_iter().collect(),
        remote_msid: Some("streamA trackA".into()),
    }
}

#[test]
fn publish_subscribe_route_leave() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.join(2, "room", "bob").unwrap();
    assert!(r.join(3, "room", "alice").is_err(), "duplicate peer id");

    let pubd = r
        .apply_negotiation(
            1,
            &[media("0", Direction::RecvOnly, Some(1111), 96)],
            &HashMap::new(),
        )
        .unwrap();
    assert_eq!(pubd[0].track_id, "alice:0");
    assert_eq!(pubd[0].stream_id, "streamA");

    let subs = HashMap::from([("0".to_string(), "alice:0".to_string())]);
    r.apply_negotiation(2, &[media("0", Direction::SendOnly, None, 100)], &subs)
        .unwrap();
    assert_eq!(
        r.route(1, 1111),
        &[Forward {
            session: 2,
            payload_type: 100,
            ssrc: 1111
        }]
    );
    assert_eq!(r.feedback_target(1111), Some(1));

    let removed = r.leave(1);
    assert_eq!(removed.len(), 1);
    assert!(r.route(1, 1111).is_empty());
    assert_eq!(r.feedback_target(1111), None);
}

#[test]
fn rejects_bad_subscriptions() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.apply_negotiation(
        1,
        &[media("0", Direction::RecvOnly, Some(1), 96)],
        &HashMap::new(),
    )
    .unwrap();
    let own = HashMap::from([("1".to_string(), "alice:0".to_string())]);
    assert!(r
        .apply_negotiation(
            1,
            &[
                media("0", Direction::RecvOnly, Some(1), 96),
                media("1", Direction::SendOnly, None, 96)
            ],
            &own
        )
        .is_err());
    r.join(2, "room", "bob").unwrap();
    let missing = HashMap::from([("0".to_string(), "nobody:0".to_string())]);
    assert!(matches!(
        r.apply_negotiation(2, &[media("0", Direction::SendOnly, None, 96)], &missing),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn room_capacity_and_unpublish() {
    let mut r = Router::new(RoomLimits {
        max_participants: 1,
        max_tracks_per_participant: 4,
    });
    r.join(1, "room", "a").unwrap();
    assert!(matches!(r.join(2, "room", "b"), Err(Error::Limit(_))));
    r.apply_negotiation(
        1,
        &[media("0", Direction::RecvOnly, Some(5), 96)],
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(r.tracks("room").len(), 1);
    r.apply_negotiation(
        1,
        &[media("0", Direction::Inactive, None, 96)],
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        r.tracks("room").is_empty(),
        "track removed when m-section stops sending"
    );
}

fn publish(r: &mut Router, session: SessionId, mid: &str, ssrc: u32) -> Vec<TrackInfo> {
    r.apply_negotiation(
        session,
        &[media(mid, Direction::RecvOnly, Some(ssrc), 96)],
        &HashMap::new(),
    )
    .unwrap()
}

fn subscribe(r: &mut Router, session: SessionId, track_id: &str) {
    let subs = HashMap::from([("0".to_string(), track_id.to_string())]);
    r.apply_negotiation(
        session,
        &[media("0", Direction::SendOnly, None, 100)],
        &subs,
    )
    .unwrap();
}

#[test]
fn failed_apply_leaves_no_trace() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.join(2, "room", "bob").unwrap();
    let bad = HashMap::from([("1".to_string(), "nobody:0".to_string())]);
    let err = r.apply_negotiation(
        1,
        &[
            media("0", Direction::RecvOnly, Some(1111), 96),
            media("1", Direction::SendOnly, None, 96),
        ],
        &bad,
    );
    assert!(matches!(err, Err(Error::NotFound(_))));
    assert!(r.tracks("room").is_empty());
    assert_eq!(r.feedback_target(1111), None);
    // Another session may take the SSRC, and a retry publishes normally.
    assert_eq!(publish(&mut r, 2, "0", 1111).len(), 1);
    r.leave(2);
    assert_eq!(publish(&mut r, 1, "0", 1111).len(), 1);
}

#[test]
fn failed_apply_keeps_previous_state() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    publish(&mut r, 1, "0", 10);
    let bad = HashMap::from([("1".to_string(), "nobody:0".to_string())]);
    assert!(r
        .apply_negotiation(
            1,
            &[
                media("0", Direction::RecvOnly, Some(11), 96),
                media("2", Direction::RecvOnly, Some(12), 96),
                media("1", Direction::SendOnly, None, 96),
            ],
            &bad,
        )
        .is_err());
    assert_eq!(r.track("room", "alice:0").unwrap().ssrc, 10);
    assert!(r.track("room", "alice:2").is_none());
    assert_eq!(r.feedback_target(10), Some(1));
    assert_eq!(r.feedback_target(11), None);
    assert_eq!(r.feedback_target(12), None);
}

#[test]
fn leave_removes_all_tracks_and_owners() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.apply_negotiation(
        1,
        &[
            media("0", Direction::RecvOnly, Some(10), 96),
            media("1", Direction::RecvOnly, Some(11), 96),
        ],
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(r.leave(1).len(), 2);
    assert!(r.tracks("room").is_empty());
    assert!(r.members("room").is_empty());
    assert_eq!(r.session_count(), 0);
    assert_eq!(r.feedback_target(10), None);
    assert_eq!(r.feedback_target(11), None);
    assert!(r.room_of(1).is_none());
}

#[test]
fn leave_does_not_touch_same_named_peer_in_other_room() {
    let mut r = Router::new(RoomLimits::default());
    for (s, room) in [(1, "a"), (3, "b")] {
        r.join(s, room, "alice").unwrap();
        r.join(s + 1, room, "bob").unwrap();
        publish(&mut r, s, "0", 500 + s as u32);
        subscribe(&mut r, s + 1, "alice:0");
    }
    r.leave(1);
    assert!(r.tracks("a").is_empty());
    assert_eq!(r.tracks("b").len(), 1);
    assert_eq!(r.route(3, 503).len(), 1);
    assert_eq!(r.room_of(4), Some(("b", "bob")));
}

#[test]
fn ssrc_is_scoped_per_room() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "a", "alice").unwrap();
    r.join(2, "b", "bob").unwrap();
    r.join(3, "a", "carol").unwrap();
    publish(&mut r, 1, "0", 777);
    assert_eq!(publish(&mut r, 2, "0", 777).len(), 1, "other room is fine");
    let same_room = r.apply_negotiation(
        3,
        &[media("0", Direction::RecvOnly, Some(777), 96)],
        &HashMap::new(),
    );
    assert!(matches!(same_room, Err(Error::State(_))));
    assert_eq!(r.feedback_target(777), None, "ambiguous across rooms");

    r.join(4, "a", "eve").unwrap();
    r.join(5, "b", "frank").unwrap();
    subscribe(&mut r, 4, "alice:0");
    subscribe(&mut r, 5, "bob:0");
    assert_eq!(r.feedback_target_for(4, 777), Some((1, 777)));
    assert_eq!(r.feedback_target_for(5, 777), Some((2, 777)));
    assert_eq!(
        r.feedback_target_for(3, 777),
        None,
        "carol is not subscribed"
    );
}

#[test]
fn feedback_requires_same_room_subscription() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "a", "alice").unwrap();
    r.join(2, "a", "bob").unwrap();
    r.join(3, "a", "carol").unwrap();
    r.join(4, "b", "dave").unwrap();
    publish(&mut r, 1, "0", 900);
    subscribe(&mut r, 2, "alice:0");
    assert_eq!(r.feedback_target_for(2, 900), Some((1, 900)));
    assert_eq!(r.feedback_target_for(3, 900), None, "not subscribed");
    assert_eq!(r.feedback_target_for(4, 900), None, "other room");
    assert_eq!(r.feedback_target_for(2, 901), None, "unknown ssrc");
    assert_eq!(r.feedback_target_for(99, 900), None, "unknown session");
}

#[test]
fn failed_join_leaves_no_room() {
    let mut r = Router::new(RoomLimits {
        max_participants: 0,
        max_tracks_per_participant: 4,
    });
    assert!(matches!(r.join(1, "room", "a"), Err(Error::Limit(_))));
    assert_eq!(r.room_count(), 0);
    assert_eq!(r.session_count(), 0);

    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "a").unwrap();
    assert!(r.join(1, "other", "a").is_err(), "session already joined");
    assert!(r.join(2, "room", "a").is_err(), "duplicate peer");
    assert_eq!(r.room_count(), 1);
    assert_eq!(r.members("room"), vec![1]);
    r.join(2, "other", "a").unwrap();
}

#[test]
fn ssrc_change_on_same_mid_forwards_new_ssrc() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.join(2, "room", "bob").unwrap();
    assert_eq!(publish(&mut r, 1, "0", 100).len(), 1);
    subscribe(&mut r, 2, "alice:0");
    assert_eq!(r.route(1, 100).len(), 1);

    // Same mid, new SSRC: not a new track. The subscriber keeps the SSRC it
    // was signalled; feedback on it maps to the publisher's current SSRC.
    assert!(r
        .apply_negotiation(
            1,
            &[media("0", Direction::RecvOnly, Some(200), 96)],
            &HashMap::new()
        )
        .unwrap()
        .is_empty());
    assert_eq!(r.track("room", "alice:0").unwrap().ssrc, 200);
    // Packets arrive on the publisher's new SSRC and leave on the signalled one.
    assert!(r.route(1, 100).is_empty());
    assert_eq!(
        r.route(1, 200),
        &[Forward {
            session: 2,
            payload_type: 100,
            ssrc: 100
        }]
    );
    assert_eq!(r.feedback_target(100), None);
    assert_eq!(r.feedback_target(200), Some(1));
    assert_eq!(r.feedback_target_for(2, 100), Some((1, 200)));
    assert_eq!(r.feedback_target_for(2, 200), None);
}

#[test]
fn rejects_duplicate_ssrc_within_session() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    let res = r.apply_negotiation(
        1,
        &[
            media("0", Direction::RecvOnly, Some(5), 96),
            media("1", Direction::RecvOnly, Some(5), 96),
        ],
        &HashMap::new(),
    );
    assert!(matches!(res, Err(Error::State(_))));
    assert!(r.tracks("room").is_empty());
}

fn count_is(r: &Router, room: &str, n: usize) {
    assert_eq!(r.tracks(room).len(), n);
}

#[test]
fn failed_apply_by_subscriber_keeps_forwarding() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.join(2, "room", "bob").unwrap();
    publish(&mut r, 1, "0", 10);
    subscribe(&mut r, 2, "alice:0");
    let before = r.route(1, 10).to_vec();
    let bad = HashMap::from([
        ("0".to_string(), "alice:0".to_string()),
        ("1".to_string(), "nobody:0".to_string()),
    ]);
    assert!(r
        .apply_negotiation(
            2,
            &[
                media("0", Direction::SendOnly, None, 100),
                media("1", Direction::SendOnly, None, 101),
            ],
            &bad,
        )
        .is_err());
    assert_eq!(r.route(1, 10), before.as_slice());
    assert_eq!(r.feedback_target_for(2, 10), Some((1, 10)));
}

#[test]
fn conflicts_and_limits_are_atomic() {
    let mut r = Router::new(RoomLimits {
        max_participants: 10,
        max_tracks_per_participant: 2,
    });
    for (s, name) in [(1, "alice"), (2, "bob"), (3, "carol")] {
        r.join(s, "room", name).unwrap();
    }
    publish(&mut r, 1, "0", 10);
    subscribe(&mut r, 3, "alice:0");
    let none = HashMap::new();

    // SSRC owned by another session.
    let res = r.apply_negotiation(
        2,
        &[
            media("0", Direction::RecvOnly, Some(20), 96),
            media("1", Direction::RecvOnly, Some(10), 96),
        ],
        &none,
    );
    assert!(matches!(res, Err(Error::State(_))));
    // Duplicate mid.
    let res = r.apply_negotiation(
        2,
        &[
            media("0", Direction::RecvOnly, Some(20), 96),
            media("0", Direction::RecvOnly, Some(21), 96),
        ],
        &none,
    );
    assert!(matches!(res, Err(Error::State(_))));
    // Over the per-participant track limit (final count).
    let res = r.apply_negotiation(
        2,
        &[
            media("0", Direction::RecvOnly, Some(20), 96),
            media("1", Direction::RecvOnly, Some(21), 96),
            media("2", Direction::RecvOnly, Some(22), 96),
        ],
        &none,
    );
    assert!(matches!(res, Err(Error::Limit(_))));
    count_is(&r, "room", 1);
    for ssrc in [20, 21, 22] {
        assert_eq!(r.feedback_target(ssrc), None);
    }
    assert_eq!(r.feedback_target(10), Some(1));
    assert_eq!(r.route(1, 10).len(), 1);

    // Exactly at the limit is fine.
    let ok = r.apply_negotiation(
        2,
        &[
            media("0", Direction::RecvOnly, Some(20), 96),
            media("1", Direction::RecvOnly, Some(21), 96),
        ],
        &none,
    );
    assert_eq!(ok.unwrap().len(), 2);
}

#[test]
fn ssrc_swap_between_mids_is_accepted() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.apply_negotiation(
        1,
        &[
            media("0", Direction::RecvOnly, Some(10), 96),
            media("1", Direction::RecvOnly, Some(11), 96),
        ],
        &HashMap::new(),
    )
    .unwrap();
    let published = r
        .apply_negotiation(
            1,
            &[
                media("0", Direction::RecvOnly, Some(11), 96),
                media("1", Direction::RecvOnly, Some(10), 96),
            ],
            &HashMap::new(),
        )
        .unwrap();
    assert!(published.is_empty());
    assert_eq!(r.track("room", "alice:0").unwrap().ssrc, 11);
    assert_eq!(r.track("room", "alice:1").unwrap().ssrc, 10);
    assert_eq!(r.feedback_target(10), Some(1));
    assert_eq!(r.feedback_target(11), Some(1));
}

#[test]
fn existing_track_metadata_is_refreshed() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    publish(&mut r, 1, "0", 10);
    let mut m = media("0", Direction::RecvOnly, Some(10), 97);
    m.codec.name = "H264".into();
    m.remote_msid = Some("streamB trackB".into());
    assert!(r
        .apply_negotiation(1, &[m], &HashMap::new())
        .unwrap()
        .is_empty());
    let t = r.track("room", "alice:0").unwrap();
    assert_eq!(
        (t.codec.as_str(), t.stream_id.as_str()),
        ("H264", "streamB")
    );
}

#[test]
fn unpublish_clears_subscriptions_so_republish_needs_resubscribe() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.join(2, "room", "bob").unwrap();
    publish(&mut r, 1, "0", 10);
    subscribe(&mut r, 2, "alice:0");
    r.apply_negotiation(
        1,
        &[media("0", Direction::Inactive, None, 96)],
        &HashMap::new(),
    )
    .unwrap();
    assert!(r.route(1, 10).is_empty());
    publish(&mut r, 1, "0", 10);
    assert!(r.route(1, 10).is_empty(), "stale subscription resurrected");
    assert_eq!(r.feedback_target_for(2, 10), None);
    subscribe(&mut r, 2, "alice:0");
    assert_eq!(r.route(1, 10).len(), 1);
}

#[test]
fn last_leave_removes_room_and_leaver_subscriptions_are_cleared() {
    let mut r = Router::new(RoomLimits::default());
    r.join(1, "room", "alice").unwrap();
    r.join(2, "room", "bob").unwrap();
    publish(&mut r, 1, "0", 10);
    subscribe(&mut r, 2, "alice:0");
    r.leave(1);
    // A new "alice" publishing the same track id must not feed bob's old binding.
    r.join(3, "room", "alice").unwrap();
    publish(&mut r, 3, "0", 30);
    assert!(r.route(3, 30).is_empty());
    assert_eq!(r.feedback_target_for(2, 10), None);
    r.leave(2);
    r.leave(3);
    assert_eq!(r.room_count(), 0);
    assert_eq!(r.session_count(), 0);
}

#[test]
fn join_rejects_invalid_ids() {
    let mut r = Router::new(RoomLimits::default());
    let long = "x".repeat(MAX_ID_LEN + 1);
    for (room, peer) in [
        ("", "a"),
        ("room", ""),
        ("room", "a:b"),
        (long.as_str(), "a"),
        ("room", long.as_str()),
    ] {
        assert!(
            matches!(r.join(1, room, peer), Err(Error::Malformed(_))),
            "{room:?} {peer:?}"
        );
    }
    assert_eq!(r.room_count(), 0);
    r.join(1, &"x".repeat(MAX_ID_LEN), "a.b").unwrap();
}
