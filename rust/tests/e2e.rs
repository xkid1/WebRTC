//! End-to-end scenarios over real UDP sockets, real DTLS handshakes and real
//! SRTP, with several scripted browsers per test.
//!
//! Conventions
//! * Every scenario runs under `within(..)`, a hard timeout, and every wait is
//!   a poll with a generous deadline (`eventually`, `Client::wait_until`);
//!   there are no fixed sleeps. The only time-based waits are the short quiet
//!   windows that prove something does NOT arrive.
//! * Real sockets and real timers are used, so these tests deliberately do not
//!   run on paused tokio time (auto-advance would fire timeouts early).
//! * Randomness is a seeded xorshift generator; every run sends the same bytes.
//! * Each scenario ends with `TestServer::finish()`, which shuts the server
//!   down and asserts: the event stream is well formed, no event was dropped,
//!   the registries are empty, and no task panicked or locked-poisoned.

mod common;

use std::time::Duration;

use common::{
    assert_consecutive, assert_events_well_formed, eventually, join_peer, session_states, within,
    MLine, MediaSource, Peer, RtpRx, TestServer, QUIET_WINDOW,
};
use rtcstack_core::libs::monitor::{CloseReason, ConnectionState};
use rtcstack_core::libs::transport::ServerEvent;
use rtcstack_core::Error;
use tokio::net::UdpSocket;

const ROOM: &str = "room-1";
const AUDIO: u32 = 0x00A0_0001;
const VIDEO: u32 = 0x00A0_0002;
const PACKETS: usize = 30;
/// Longer than the server's per-SSRC keyframe request spacing (500 ms), so a
/// subscriber's PLI is never swallowed by the coalescing gate.
const KEYFRAME_GATE: Duration = Duration::from_millis(700);

fn publisher_lines() -> [MLine; 2] {
    [
        MLine::publish_audio("0", AUDIO),
        MLine::publish_video("1", VIDEO),
    ]
}

fn subscriber_lines() -> [MLine; 2] {
    [MLine::subscribe_audio("0"), MLine::subscribe_video("1")]
}

const ALICE_TRACKS: [(&str, &str); 2] = [("0", "alice:0"), ("1", "alice:1")];

/// Send `count` packets of `source` from `peer`, yielding between packets so
/// the server's receive loop interleaves with the sender.
async fn stream(peer: &mut Peer, source: &mut MediaSource, count: usize) {
    for _ in 0..count {
        peer.client.send_media(source).await;
        tokio::task::yield_now().await;
    }
}

/// Packets as forwarded to a subscriber: right payload type, the source's
/// payload in order, continuous sequence numbers and rising timestamps.
fn assert_forwarded(label: &str, packets: &[&RtpRx], pt: u8, source: &MediaSource, first_seq: u16) {
    assert!(!packets.is_empty(), "{label}: no packets");
    assert_consecutive(label, packets);
    for (i, p) in packets.iter().enumerate() {
        assert_eq!(
            p.payload_type, pt,
            "{label}: payload type rewritten for the subscriber"
        );
        let seq = first_seq.wrapping_add(i as u16);
        assert_eq!(
            p.payload,
            source.payload_for(seq),
            "{label}: payload #{i} intact after decrypt"
        );
    }
    for pair in packets.windows(2) {
        let step = pair[1].timestamp.wrapping_sub(pair[0].timestamp);
        assert!(
            (1..0x8000_0000).contains(&step),
            "{label}: timestamps must rise ({step})"
        );
    }
}

fn track_events(events: &[ServerEvent], track_id: &str) -> (usize, usize) {
    let published = events
        .iter()
        .filter(
            |e| matches!(e, ServerEvent::TrackPublished { track } if track.track_id == track_id),
        )
        .count();
    let removed = events
        .iter()
        .filter(|e| matches!(e, ServerEvent::TrackRemoved { track } if track.track_id == track_id))
        .count();
    (published, removed)
}

// ---------------------------------------------------------------------------
// 1. Room of three
// ---------------------------------------------------------------------------

/// Alice publishes audio and video; Bob and Carol subscribe. Proves that every
/// packet arrives decrypted at both subscribers on the SSRC the server
/// announced (not Alice's), with the subscriber's payload type and continuous
/// sequence numbers; that Alice's sender reports reach both under the
/// announced SSRC; that the server sends Alice receiver reports covering both
/// of her streams; and that a subscriber's PLI reaches Alice rewritten to
/// Alice's own SSRC and the server's identity (never copied through).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn room_of_three_delivers_media_reports_and_feedback() {
    within("room of three", async {
        let server = TestServer::start().await;
        let mut alice = join_peer(&server, ROOM, "alice", &publisher_lines(), &[]).await;
        let mut bob = join_peer(&server, ROOM, "bob", &subscriber_lines(), &ALICE_TRACKS).await;
        let mut carol = join_peer(&server, ROOM, "carol", &subscriber_lines(), &ALICE_TRACKS).await;

        let (mut audio, mut video) = (MediaSource::audio(AUDIO), MediaSource::video(VIDEO));
        let (audio_template, video_template) = (audio.clone(), video.clone());
        for _ in 0..PACKETS {
            stream(&mut alice, &mut audio, 1).await;
            stream(&mut alice, &mut video, 1).await;
        }

        for sub in [&mut bob, &mut carol] {
            let (a, v) = (sub.pooled_ssrc("0"), sub.pooled_ssrc("1"));
            assert!(
                ![AUDIO, VIDEO].contains(&a) && ![AUDIO, VIDEO].contains(&v),
                "pooled SSRCs"
            );
            sub.client
                .wait_until("all audio and video packets", |i| {
                    i.rtp_on(a).len() == PACKETS && i.rtp_on(v).len() == PACKETS
                })
                .await;
            let inbox = &sub.client.inbox;
            let label = |kind: &str| format!("{} {kind}", sub.name);
            assert_forwarded(
                &label("audio"),
                &inbox.rtp_on(a),
                MLine::SUBSCRIBE_AUDIO_PT,
                &audio_template,
                1,
            );
            assert_forwarded(
                &label("video"),
                &inbox.rtp_on(v),
                MLine::SUBSCRIBE_VIDEO_PT,
                &video_template,
                1,
            );
            assert_eq!(
                inbox.rtp.len(),
                2 * PACKETS,
                "nothing but Alice's streams arrives"
            );
            assert_eq!(inbox.undecryptable, 0, "every packet authenticates");
        }

        // Sender report: forwarded under the subscriber's SSRC and timeline.
        let report_ts = audio.next_timestamp;
        alice.client.send_sender_report(AUDIO, report_ts).await;
        for sub in [&mut bob, &mut carol] {
            let announced = sub.pooled_ssrc("0");
            sub.client
                .wait_until("sender report", |i| {
                    i.sender_reports.iter().any(|r| r.ssrc == announced)
                })
                .await;
            let report = sub
                .client
                .inbox
                .sender_reports
                .iter()
                .find(|r| r.ssrc == announced);
            assert_eq!(
                report.map(|r| r.rtp_timestamp),
                Some(report_ts),
                "{}: SR timeline",
                sub.name
            );
            assert!(sub
                .client
                .inbox
                .sender_reports
                .iter()
                .all(|r| r.ssrc != AUDIO));
        }

        // Receiver reports: the server reports on both of Alice's streams.
        let count = u32::try_from(PACKETS).unwrap();
        alice
            .client
            .wait_until("receiver report covering both streams", |i| {
                let full = |ssrc| {
                    i.receiver_reports
                        .iter()
                        .any(|b| b.ssrc == ssrc && b.highest_sequence == count)
                };
                full(AUDIO) && full(VIDEO)
            })
            .await;
        assert!(alice
            .client
            .inbox
            .receiver_reports
            .iter()
            .all(|b| b.cumulative_lost == 0));

        // PLI: Bob asks for a keyframe; Alice gets it about HER video SSRC.
        alice.client.listen_for(KEYFRAME_GATE).await;
        let before = alice.client.inbox.keyframe_requests_for(VIDEO).len();
        bob.client.send_pli(bob.pooled_ssrc("1")).await;
        alice
            .client
            .wait_until("PLI from the server for Alice's video", |i| {
                i.keyframe_requests_for(VIDEO).len() > before
            })
            .await;
        let bob_pooled_video = bob.pooled_ssrc("1");
        for f in &alice.client.inbox.feedback {
            assert_ne!(
                f.media_ssrc, bob_pooled_video,
                "subscriber SSRC never leaks upstream"
            );
            assert_ne!(
                f.sender_ssrc, bob.client.rtcp_ssrc,
                "subscriber identity never copied"
            );
        }

        let snapshot = server.session_snapshot(&alice.session_id).unwrap();
        assert_eq!(snapshot.state, ConnectionState::Connected);
        assert_eq!(
            snapshot.counters.srtp_auth_failures + snapshot.counters.replays,
            0
        );
        assert_eq!(
            snapshot
                .inbound
                .iter()
                .map(|s| s.packets_received)
                .sum::<u64>(),
            2 * PACKETS as u64
        );
        assert_eq!(
            server
                .session_snapshot(&bob.session_id)
                .unwrap()
                .counters
                .keyframe_requests,
            1
        );

        let events = server.finish().await;
        assert_eq!(track_events(&events, "alice:0"), (1, 1));
        assert_eq!(track_events(&events, "alice:1"), (1, 1));
        for sid in [&alice.session_id, &bob.session_id, &carol.session_id] {
            let states = session_states(&events, sid);
            let want = [
                ConnectionState::New,
                ConnectionState::Connected,
                ConnectionState::Closed,
            ];
            assert!(
                want.iter().all(|w| states.iter().any(|(s, _)| s == w)),
                "session {sid} went through {states:?}"
            );
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// 2. Renegotiation mid-call
// ---------------------------------------------------------------------------

/// Adds and then removes a track while the call runs. Proves that the server
/// emits TrackPublished / TrackRemoved for them, that a subscriber can pick up
/// the new track by renegotiating, that the audio stream on the unchanged
/// m-section keeps its SSRC and sequence continuity across all renegotiations,
/// that packets for the removed track stop, and that a renegotiation for a
/// track that no longer exists fails cleanly without breaking the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renegotiating_mid_call_adds_and_removes_tracks_without_interrupting_audio() {
    within("renegotiation", async {
        let server = TestServer::start().await;
        let audio_only = [MLine::publish_audio("0", AUDIO)];
        let mut alice = join_peer(&server, ROOM, "alice", &audio_only, &[]).await;
        let sub_audio = [MLine::subscribe_audio("0")];
        let mut bob = join_peer(&server, ROOM, "bob", &sub_audio, &[("0", "alice:0")]).await;
        let pooled_audio = bob.pooled_ssrc("0");
        let (mut audio, mut video) = (MediaSource::audio(AUDIO), MediaSource::video(VIDEO));
        let (audio_template, video_template) = (audio.clone(), video.clone());

        // Phase A: audio only.
        stream(&mut alice, &mut audio, 10).await;
        bob.client
            .wait_until("phase A audio", |i| i.rtp_on(pooled_audio).len() == 10)
            .await;

        // Phase B: Alice adds video; Bob subscribes to it.
        let published = alice.renegotiate(&server, &publisher_lines(), &[]).unwrap();
        assert_eq!(
            published.published.len(),
            1,
            "only the new track is reported"
        );
        assert_eq!(published.published[0].track_id, "alice:1");
        server
            .events
            .wait_for("TrackPublished alice:1", |e| {
                track_events(e, "alice:1").0 == 1
            })
            .await;
        bob.renegotiate(&server, &subscriber_lines(), &ALICE_TRACKS)
            .unwrap();
        assert_eq!(
            bob.pooled_ssrc("0"),
            pooled_audio,
            "an unchanged subscription keeps its SSRC"
        );
        let pooled_video = bob.pooled_ssrc("1");
        for _ in 0..10 {
            stream(&mut alice, &mut audio, 1).await;
            stream(&mut alice, &mut video, 1).await;
        }
        bob.client
            .wait_until("phase B media", |i| {
                i.rtp_on(pooled_audio).len() == 20 && i.rtp_on(pooled_video).len() == 10
            })
            .await;

        // Phase C: Alice removes video; audio continues, video stops.
        let stopped = [
            MLine::publish_audio("0", AUDIO),
            MLine::publish_video("1", VIDEO).stopped(),
        ];
        alice.renegotiate(&server, &stopped, &[]).unwrap();
        server
            .events
            .wait_for("TrackRemoved alice:1", |e| {
                track_events(e, "alice:1").1 == 1
            })
            .await;
        let unknown_before = server.transport_stats().unknown_ssrc_drops;
        stream(&mut alice, &mut video, 5).await; // no longer negotiated: dropped
        stream(&mut alice, &mut audio, 10).await;
        bob.client
            .wait_until("phase C audio", |i| i.rtp_on(pooled_audio).len() == 30)
            .await;
        assert_eq!(
            bob.client.inbox.rtp_on(pooled_video).len(),
            10,
            "no video after removal"
        );
        assert!(server.transport_stats().unknown_ssrc_drops >= unknown_before + 5);

        // Failure path: subscribing to the removed track is refused...
        let refused = bob.renegotiate(&server, &subscriber_lines(), &ALICE_TRACKS);
        assert!(matches!(refused, Err(Error::NotFound(_))), "{refused:?}");
        // ...and the session is still usable afterwards (JSEP state rolled back).
        bob.renegotiate(&server, &sub_audio, &[("0", "alice:0")])
            .unwrap();
        assert_eq!(bob.pooled_ssrc("0"), pooled_audio);
        stream(&mut alice, &mut audio, 5).await;
        bob.client
            .wait_until("audio after the failed renegotiation", |i| {
                i.rtp_on(pooled_audio).len() == 35
            })
            .await;

        let inbox = &bob.client.inbox;
        assert_forwarded(
            "audio",
            &inbox.rtp_on(pooled_audio),
            MLine::SUBSCRIBE_AUDIO_PT,
            &audio_template,
            1,
        );
        assert_forwarded(
            "video",
            &inbox.rtp_on(pooled_video),
            MLine::SUBSCRIBE_VIDEO_PT,
            &video_template,
            1,
        );
        assert_eq!(
            server.session_snapshot(&bob.session_id).unwrap().state,
            ConnectionState::Connected
        );

        let events = server.finish().await;
        assert_eq!(
            track_events(&events, "alice:1"),
            (1, 1),
            "video published once, removed once"
        );
        assert_eq!(track_events(&events, "alice:0").0, 1);
    })
    .await;
}

// ---------------------------------------------------------------------------
// 3. Publisher SSRC change and republish
// ---------------------------------------------------------------------------

/// Alice changes the SSRC (and restarts her sequence/timestamp space) twice
/// while Bob and Carol stay subscribed. Proves that subscribers keep receiving
/// on the SSRC they were told, with continuous sequence numbers and rising
/// timestamps and without renegotiating; that packets still using the old
/// SSRC are dropped; that sender reports and keyframe requests follow the
/// publisher's current SSRC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn republishing_with_new_ssrcs_keeps_subscribers_on_their_announced_ssrcs() {
    within("republish", async {
        let server = TestServer::start().await;
        let mut alice = join_peer(&server, ROOM, "alice", &publisher_lines(), &[]).await;
        let mut bob = join_peer(&server, ROOM, "bob", &subscriber_lines(), &ALICE_TRACKS).await;
        let mut carol = join_peer(&server, ROOM, "carol", &subscriber_lines(), &ALICE_TRACKS).await;
        let announced: Vec<(u32, u32)> = [&bob, &carol]
            .iter()
            .map(|s| (s.pooled_ssrc("0"), s.pooled_ssrc("1")))
            .collect();

        let mut audio = MediaSource::audio(AUDIO);
        let mut video = MediaSource::video(VIDEO);
        stream(&mut alice, &mut audio, 5).await;
        stream(&mut alice, &mut video, 5).await;
        // Renegotiation replaces the accepted SSRC set immediately, so let the
        // first packets get through before republishing.
        for (sub, (a, v)) in [&mut bob, &mut carol].into_iter().zip(&announced) {
            sub.client
                .wait_until("media before republish", |i| {
                    i.rtp_on(*a).len() == 5 && i.rtp_on(*v).len() == 5
                })
                .await;
        }

        let mut sent = 5;
        let mut sources = vec![(audio, video)];
        for generation in 1..=2u32 {
            let (audio_ssrc, video_ssrc) = (AUDIO + 0x100 * generation, VIDEO + 0x100 * generation);
            let lines = [
                MLine::publish_audio("0", audio_ssrc),
                MLine::publish_video("1", video_ssrc),
            ];
            alice.renegotiate(&server, &lines, &[]).unwrap();

            // The new streams start at unrelated sequence numbers and timestamps.
            let seq = 5000 * generation as u16;
            let ts = 700_000 * generation;
            let mut audio = MediaSource::audio(audio_ssrc).starting_at(seq, ts);
            let mut video = MediaSource::video(video_ssrc).starting_at(seq, ts);

            // The previous SSRC is no longer negotiated: its packets are dropped.
            let (old_audio, _) = sources.last_mut().unwrap();
            let drops = server.transport_stats().unknown_ssrc_drops;
            stream(&mut alice, old_audio, 3).await;
            eventually("old SSRC packets are counted as dropped", || {
                server.transport_stats().unknown_ssrc_drops >= drops + 3
            })
            .await;

            stream(&mut alice, &mut audio, 5).await;
            stream(&mut alice, &mut video, 5).await;
            sent += 5;
            sources.push((audio, video));
            for (sub, (a, v)) in [&mut bob, &mut carol].into_iter().zip(&announced) {
                sub.client
                    .wait_until("media after republish", |i| {
                        i.rtp_on(*a).len() == sent && i.rtp_on(*v).len() == sent
                    })
                    .await;
                assert_eq!(
                    sub.pooled_ssrc("0"),
                    *a,
                    "{}: announced SSRC never changes",
                    sub.name
                );
                for ssrc in [*a, *v] {
                    assert_consecutive(&sub.name, &sub.client.inbox.rtp_on(ssrc));
                    let packets = sub.client.inbox.rtp_on(ssrc);
                    for pair in packets.windows(2) {
                        let step = pair[1].timestamp.wrapping_sub(pair[0].timestamp);
                        assert!(
                            (1..0x8000_0000).contains(&step),
                            "{}: timestamp step {step}",
                            sub.name
                        );
                    }
                }
            }
        }

        // Receivers only ever saw the payloads of the *current* SSRC of each phase.
        for sub in [&bob, &carol] {
            let a = sub.pooled_ssrc("0");
            let payloads: Vec<&[u8]> = sub
                .client
                .inbox
                .rtp_on(a)
                .iter()
                .map(|p| p.payload.as_slice())
                .collect();
            let last = payloads.last().unwrap();
            assert_eq!(
                *last,
                sources[2].0.payload_for(5000 * 2 + 4).as_slice(),
                "last audio packet"
            );
        }

        // Feedback and reports follow the current SSRC.
        let (audio2, video2) = &sources[2];
        alice
            .client
            .send_sender_report(audio2.ssrc, audio2.next_timestamp)
            .await;
        for (sub, (a, _)) in [&mut bob, &mut carol].into_iter().zip(&announced) {
            sub.client
                .wait_until("sender report on the announced SSRC", |i| {
                    i.sender_reports.iter().any(|r| r.ssrc == *a)
                })
                .await;
        }
        alice.client.listen_for(KEYFRAME_GATE).await;
        let before = alice.client.inbox.keyframe_requests_for(video2.ssrc).len();
        bob.client.send_pli(announced[0].1).await;
        alice
            .client
            .wait_until("PLI rewritten to the current video SSRC", |i| {
                i.keyframe_requests_for(video2.ssrc).len() > before
            })
            .await;
        for old in [VIDEO, VIDEO + 0x100] {
            assert!(
                alice.client.inbox.keyframe_requests_for(old).is_empty(),
                "no PLI for stale SSRC {old:#x}"
            );
        }

        server.finish().await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// 4. Leave and rejoin
// ---------------------------------------------------------------------------

/// Alice leaves mid-call and rejoins with a new session. Proves that
/// TrackRemoved is emitted before her Closed event, that her stale socket's
/// media no longer reaches anyone, that the other participants stay connected,
/// and that after she rejoins (same peer id, new session, new DTLS identity)
/// subscribers renegotiate and media flows again with sequence numbers that
/// keep increasing on a reused announced SSRC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_then_rejoin_restores_the_room() {
    within("leave and rejoin", async {
        let server = TestServer::start().await;
        let lines = [MLine::publish_audio("0", AUDIO)];
        let sub_lines = [MLine::subscribe_audio("0")];
        let mut alice = join_peer(&server, ROOM, "alice", &lines, &[]).await;
        let mut bob = join_peer(&server, ROOM, "bob", &sub_lines, &[("0", "alice:0")]).await;
        let mut carol = join_peer(&server, ROOM, "carol", &sub_lines, &[("0", "alice:0")]).await;
        let announced = [bob.pooled_ssrc("0"), carol.pooled_ssrc("0")];

        let mut audio = MediaSource::audio(AUDIO);
        stream(&mut alice, &mut audio, 5).await;
        for (sub, ssrc) in [&mut bob, &mut carol].into_iter().zip(announced) {
            sub.client.wait_until("first call segment", |i| i.rtp_on(ssrc).len() == 5).await;
        }
        let last_seq_before: Vec<u16> = [&bob, &carol]
            .iter()
            .zip(announced)
            .map(|(s, ssrc)| s.client.inbox.rtp_on(ssrc).last().unwrap().sequence)
            .collect();

        // Alice leaves.
        server.close_session(&alice.session_id).await.unwrap();
        server
            .events
            .wait_for("Alice's track is removed", |e| track_events(e, "alice:0") == (1, 1))
            .await;
        let events = server.events.snapshot();
        let removed_at = events.iter().position(|e| matches!(e, ServerEvent::TrackRemoved { .. })).unwrap();
        let closed_at = events
            .iter()
            .position(|e| matches!(e, ServerEvent::SessionState { state: ConnectionState::Closed, .. }))
            .unwrap();
        assert!(removed_at < closed_at, "TrackRemoved precedes the publisher's Closed");
        assert!(server.session_snapshot(&alice.session_id).is_err());
        assert!(server.room_tracks(ROOM).is_empty());

        // Her old socket keeps talking; nobody hears it.
        stream(&mut alice, &mut audio, 5).await;
        for sub in [&mut bob, &mut carol] {
            sub.client.listen_for(QUIET_WINDOW).await;
        }
        for (sub, ssrc) in [&bob, &carol].into_iter().zip(announced) {
            assert_eq!(sub.client.inbox.rtp_on(ssrc).len(), 5, "{}: no media after Alice left", sub.name);
            assert_eq!(server.session_snapshot(&sub.session_id).unwrap().state, ConnectionState::Connected);
        }
        assert_eq!(server.server_counters().0, 2);
        alice.client.close().await;

        // Alice rejoins with a brand new session and identity.
        let mut alice = join_peer(&server, ROOM, "alice", &lines, &[]).await;
        assert_eq!(server.room_tracks(ROOM).len(), 1);
        for sub in [&mut bob, &mut carol] {
            sub.renegotiate(&server, &sub_lines, &[("0", "alice:0")]).unwrap();
        }
        let announced_again = [bob.pooled_ssrc("0"), carol.pooled_ssrc("0")];
        let mut audio = MediaSource::audio(AUDIO);
        stream(&mut alice, &mut audio, 5).await;
        for ((sub, ssrc), last) in [&mut bob, &mut carol]
            .into_iter()
            .zip(announced_again)
            .zip(&last_seq_before)
        {
            let heard = sub.client.inbox.rtp_on(ssrc).len();
            sub.client
                .wait_until("media after rejoin", |i| i.rtp_on(ssrc).len() == heard + 5)
                .await;
            let packets = sub.client.inbox.rtp_on(ssrc);
            assert!(packets.iter().all(|p| p.payload_type == MLine::SUBSCRIBE_AUDIO_PT));
            if announced.contains(&ssrc) {
                // The announced SSRC was reused: its numbering must go on.
                let step = packets[heard].sequence.wrapping_sub(*last);
                assert!(
                    (1..0x8000).contains(&step),
                    "{}: sequence keeps increasing across the rejoin (step {step})",
                    sub.name
                );
            }
        }

        let events = server.finish().await;
        assert_eq!(track_events(&events, "alice:0"), (2, 2), "published and removed once per join");
        let closed_alices = events
            .iter()
            .filter(|e| matches!(e, ServerEvent::SessionState { peer_id, state: ConnectionState::Closed, .. } if peer_id == "alice"))
            .count();
        assert_eq!(closed_alices, 2);
    })
    .await;
}

// ---------------------------------------------------------------------------
// 5. Two rooms isolated
// ---------------------------------------------------------------------------

/// Two rooms use the same publisher SSRC, the same peer ids and the same
/// track ids. Proves that media, sender reports and feedback never cross a
/// room, that a subscriber cannot subscribe to a track of another room, and
/// that guessing the publisher's raw SSRC does not turn a PLI into feedback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_rooms_with_identical_ids_and_ssrcs_stay_isolated() {
    within("room isolation", async {
        let server = TestServer::start().await;
        let lines = [MLine::publish_audio("0", AUDIO)];
        let sub_lines = [MLine::subscribe_audio("0")];
        let subs = [("0", "alice:0")];
        let mut alice_a = join_peer(&server, "room-a", "alice", &lines, &[]).await;
        let mut alice_b = join_peer(&server, "room-b", "alice", &lines, &[]).await;
        let mut bob_a = join_peer(&server, "room-a", "bob", &sub_lines, &subs).await;
        let mut bob_b = join_peer(&server, "room-b", "bob", &sub_lines, &subs).await;

        let mut source_a = MediaSource::audio(AUDIO);
        let mut source_b = MediaSource::audio(AUDIO);
        source_a.label = "room-a";
        source_b.label = "room-b";
        let (template_a, template_b) = (source_a.clone(), source_b.clone());
        for _ in 0..20 {
            stream(&mut alice_a, &mut source_a, 1).await;
            stream(&mut alice_b, &mut source_b, 1).await;
        }
        for (bob, template) in [(&mut bob_a, &template_a), (&mut bob_b, &template_b)] {
            let ssrc = bob.pooled_ssrc("0");
            bob.client
                .wait_until("own room media", |i| i.rtp_on(ssrc).len() == 20)
                .await;
            bob.client.listen_for(QUIET_WINDOW).await;
            let inbox = &bob.client.inbox;
            assert_eq!(
                inbox.rtp.len(),
                20,
                "{}: exactly the own room's packets",
                bob.room
            );
            assert_forwarded(
                &bob.room,
                &inbox.rtp_on(ssrc),
                MLine::SUBSCRIBE_AUDIO_PT,
                template,
                1,
            );
        }

        // Sender reports stay in their room.
        alice_a.client.send_sender_report(AUDIO, 777_000).await;
        let ssrc_a = bob_a.pooled_ssrc("0");
        bob_a
            .client
            .wait_until("room-a sender report", |i| {
                i.sender_reports.iter().any(|r| r.ssrc == ssrc_a)
            })
            .await;
        bob_b.client.listen_for(QUIET_WINDOW).await;
        assert!(
            bob_b.client.inbox.sender_reports.is_empty(),
            "room-b hears no room-a report"
        );

        // Feedback stays in its room. A guessed raw publisher SSRC is refused.
        let unauthorized = server.transport_stats().feedback_unauthorized;
        bob_a.client.send_pli(AUDIO).await;
        eventually("guessed SSRC is refused", || {
            server.transport_stats().feedback_unauthorized > unauthorized
        })
        .await;
        bob_a.client.send_pli(ssrc_a).await;
        alice_a
            .client
            .wait_until("PLI in room-a", |i| {
                i.keyframe_requests_for(AUDIO).len() == 1
            })
            .await;
        alice_b.client.listen_for(QUIET_WINDOW).await;
        assert!(
            alice_b.client.inbox.feedback.is_empty(),
            "room-b publisher gets no feedback"
        );
        assert_eq!(alice_a.client.inbox.feedback.len(), 1);

        // A room-b subscriber cannot reach a track that exists only in room-a.
        let dave_lines = [MLine::publish_audio("0", AUDIO + 1)];
        let only_a = join_peer(&server, "room-a", "dave", &dave_lines, &[]).await;
        let mut erin = join_peer(&server, "room-b", "erin", &sub_lines, &[]).await;
        let refused = erin.renegotiate(&server, &sub_lines, &[("0", "dave:0")]);
        assert!(matches!(refused, Err(Error::NotFound(_))), "{refused:?}");
        assert_eq!(server.room_tracks("room-a").len(), 2);
        assert_eq!(server.room_tracks("room-b").len(), 1);
        drop(only_a);

        server.finish().await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// 6. Hostile traffic during a call
// ---------------------------------------------------------------------------

/// Seeded xorshift64*: deterministic "random" bytes for hostile datagrams.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next().to_le_bytes()[3]).collect()
    }
}

/// Datagrams that violate every parser the server has: random bytes with
/// every possible first byte, plus STUN-, DTLS- and RTP-shaped garbage.
fn hostile_datagrams(rng: &mut Xorshift, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let len = 1 + rng.below(1500);
            let mut d = rng.bytes(len);
            match i % 4 {
                0 => {}
                1 => {
                    // STUN-shaped: valid magic cookie, lying length.
                    d.resize(len.max(24), 0);
                    d[0] &= 0x03;
                    d[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
                }
                2 => d[0] = 20 + (d[0] % 44), // DTLS content-type range
                _ => d[0] = 0x80 | (d[0] & 0x3F), // RTP/RTCP version bits
            }
            d
        })
        .collect()
}

/// While Alice streams to Bob, an attacker sends random and malformed
/// datagrams, bad-integrity STUN aimed at live ICE credentials, replayed SRTP
/// (from Alice's own socket and from a stranger's) and a STUN flood from many
/// source addresses and ports; Alice also injects undecryptable RTCP. Proves
/// that the call is unaffected (all media arrives in order), that nothing is
/// ever sent back to the attacker, that replays and auth failures are counted,
/// that no panic is recorded and the server is not degraded, and that a new
/// participant can still join afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_traffic_during_a_call_does_not_disturb_it() {
    within("hostile traffic", async {
        const MEDIA: usize = 100;
        let server = TestServer::start().await;
        let mut alice = join_peer(&server, ROOM, "alice", &publisher_lines(), &[]).await;
        let mut bob = join_peer(&server, ROOM, "bob", &subscriber_lines(), &ALICE_TRACKS).await;
        let targets = server.local_addresses();
        let mut rng = Xorshift(0x5EED_CAFE_F00D_BEEF);
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Alice's first packets double as replay material.
        let mut audio = MediaSource::audio(AUDIO);
        let audio_template = audio.clone();
        let mut captured = Vec::new();
        for _ in 0..5 {
            captured.push(alice.client.send_media(&mut audio).await);
        }

        let hostile = hostile_datagrams(&mut rng, 600);
        let bad_checks: Vec<Vec<u8>> = [&alice, &bob]
            .iter()
            .map(|p| p.client.forged_binding_request(&p.answer, 0x77))
            .collect();
        let stunners = flood_sockets(150).await;

        let attack = async {
            for (i, d) in hostile.iter().enumerate() {
                for t in &targets {
                    attacker.send_to(d, t).await.unwrap();
                }
                if i % 25 == 0 {
                    for t in &targets {
                        for check in &bad_checks {
                            attacker.send_to(check, t).await.unwrap();
                        }
                        // Replayed SRTP from a stranger: not a known address.
                        attacker
                            .send_to(&captured[i % captured.len()], t)
                            .await
                            .unwrap();
                    }
                    tokio::task::yield_now().await;
                }
            }
            for sock in &stunners {
                for t in &targets {
                    sock.send_to(&bad_checks[0], t).await.unwrap();
                }
            }
        };
        let victim_side = async {
            let junk_rtcp = rng.bytes(60);
            for n in 0..MEDIA {
                alice.client.send_media(&mut audio).await;
                if n % 10 == 0 {
                    // Replays and undecryptable RTCP from Alice's own address.
                    for wire in &captured {
                        alice.client.send_wire(wire).await;
                    }
                    let mut garbage = junk_rtcp.clone();
                    garbage[0] = 0x81;
                    garbage[1] = 201;
                    alice.client.send_wire(&garbage).await;
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
        };
        tokio::join!(attack, victim_side);

        let total = 5 + MEDIA;
        let pooled = bob.pooled_ssrc("0");
        bob.client
            .wait_until("all media despite the attack", |i| {
                i.rtp_on(pooled).len() == total
            })
            .await;
        assert_forwarded(
            "bob audio",
            &bob.client.inbox.rtp_on(pooled),
            MLine::SUBSCRIBE_AUDIO_PT,
            &audio_template,
            1,
        );
        assert_eq!(bob.client.inbox.undecryptable, 0);

        // The attacker never receives a single byte back (no reflection).
        let mut buf = [0u8; 2048];
        tokio::time::sleep(QUIET_WINDOW).await;
        for sock in std::iter::once(&attacker).chain(&stunners) {
            assert!(
                sock.try_recv_from(&mut buf).is_err(),
                "server must not answer unauthenticated traffic"
            );
        }

        let snapshot = server.session_snapshot(&alice.session_id).unwrap();
        assert_eq!(
            snapshot.state,
            ConnectionState::Connected,
            "Alice's session survived"
        );
        assert!(
            snapshot.counters.replays >= 5,
            "replays counted: {:?}",
            snapshot.counters
        );
        assert!(
            snapshot.counters.srtp_auth_failures >= 1,
            "forged RTCP counted: {:?}",
            snapshot.counters
        );
        let stats = server.transport_stats();
        assert!(
            stats.stun_unauth_dropped + stats.stun_rate_limited > 0,
            "STUN flood noticed: {stats:?}"
        );
        common::assert_healthy(&server, server.config.worker_count());

        // A newcomer can still join, subscribe and receive afterwards.
        let mut carol = join_peer(&server, ROOM, "carol", &subscriber_lines(), &ALICE_TRACKS).await;
        let carol_ssrc = carol.pooled_ssrc("0");
        alice.client.send_media(&mut audio).await;
        carol
            .client
            .wait_until("media to the newcomer", |i| i.rtp_on(carol_ssrc).len() == 1)
            .await;

        server.finish().await;
    })
    .await;
}

/// Sockets on distinct loopback addresses (every 127.x.y.z is local).
async fn flood_sockets(count: u32) -> Vec<UdpSocket> {
    let mut sockets = Vec::new();
    for i in 1..=count {
        let ip = format!("127.2.{}.{}", i / 250, i % 250 + 1);
        if let Ok(s) = UdpSocket::bind((ip.as_str(), 0)).await {
            sockets.push(s);
        }
    }
    assert!(
        sockets.len() >= 10,
        "need many distinct sources, got {}",
        sockets.len()
    );
    sockets
}

// ---------------------------------------------------------------------------
// 7. Clean teardown
// ---------------------------------------------------------------------------

/// Shutdown with live sessions: connected publishers and subscribers in two
/// rooms plus sessions that never negotiated. Proves that every session gets
/// a Closed event with reason ServerShutdown (after its TrackRemoved), that the
/// event stream then ends, that all registries are empty, that a concurrent
/// second `shutdown()` returns, that new sessions are refused, and that every
/// UDP port can be bound again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_with_live_sessions_closes_everything_and_frees_the_ports() {
    within("teardown", async {
        let server = TestServer::start().await;
        let addresses = server.local_addresses();
        let mut alice = join_peer(&server, ROOM, "alice", &publisher_lines(), &[]).await;
        let bob = join_peer(&server, ROOM, "bob", &subscriber_lines(), &ALICE_TRACKS).await;
        let carol = join_peer(&server, ROOM, "carol", &subscriber_lines(), &ALICE_TRACKS).await;
        let zed = join_peer(
            &server,
            "room-2",
            "zed",
            &[MLine::publish_audio("0", AUDIO)],
            &[],
        )
        .await;
        let idle = [
            server.create_session("room-3", "idle-1").unwrap(),
            server.create_session("room-3", "idle-2").unwrap(),
        ];
        let mut audio = MediaSource::audio(AUDIO);
        stream(&mut alice, &mut audio, 5).await;
        assert_eq!(server.server_counters().0, 6);

        let second = server.server.clone();
        tokio::join!(
            server.server.shutdown(),
            async move { second.shutdown().await }
        );
        server.events.wait_ended().await;

        let events = server.finish().await;
        assert_events_well_formed(&events);
        let sessions = [
            &alice.session_id,
            &bob.session_id,
            &carol.session_id,
            &zed.session_id,
            &idle[0],
            &idle[1],
        ];
        for sid in sessions {
            let states = session_states(&events, sid);
            assert_eq!(
                states.last(),
                Some(&(ConnectionState::Closed, Some(CloseReason::ServerShutdown))),
                "session {sid}: {states:?}"
            );
            assert_eq!(
                states
                    .iter()
                    .filter(|(s, _)| *s == ConnectionState::Closed)
                    .count(),
                1
            );
        }
        assert_eq!(track_events(&events, "alice:0"), (1, 1));
        assert_eq!(server.server_counters().0, 0);
        assert!(
            server.create_session("room", "late").is_err(),
            "no new sessions after shutdown"
        );
        assert!(
            server
                .next_event_timeout(Duration::from_secs(5))
                .await
                .is_none(),
            "stream is over"
        );

        // Ports are released: every worker address binds again.
        for addr in addresses {
            eventually("UDP port is free again", || {
                std::net::UdpSocket::bind(addr).is_ok()
            })
            .await;
        }

        // Sending to a dead server is harmless for the client.
        alice.client.send_media(&mut audio).await;
    })
    .await;
}
