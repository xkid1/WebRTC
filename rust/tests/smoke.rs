//! Smoke tests: one small test per public area, each covering the main happy
//! path plus one error path. The whole file is meant to run in a few seconds
//! with no network beyond loopback, so it can gate every commit.
//!
//! The sans-IO modules are exercised through their public API only; the
//! server test starts a real `RtcServer` on `127.0.0.1:0`.
//!
//! The wasm bindings are a private module of the library (raw C ABI exports),
//! so they cannot be reached from an integration test. Their pure-compute
//! paths are covered by `cargo test --lib --no-default-features --features wasm`.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{build_offer, drain_events, session_states, MLine};
use rtcstack_core::libs::e2ee::{
    derive_pairwise_secret, safety_number, KeyPair, SframeReceiver, SframeSender,
};
use rtcstack_core::libs::ice::{IceCredentials, IceLiteAgent};
use rtcstack_core::libs::monitor::{quality_score, CloseReason, ConnectionState, StreamStats};
use rtcstack_core::libs::rtp::{
    build_pli, build_receiver_report, is_rtcp, ReportBlock, RtcpIter, RtcpType, RtpHeader,
};
use rtcstack_core::libs::sdp::{Codec, Direction, NegotiatedMedia, SessionDescription};
use rtcstack_core::libs::sfu::{Forward, RoomLimits, Router};
use rtcstack_core::libs::signaling::{Negotiation, SdpAction, SignalMessage, SignalingState};
use rtcstack_core::libs::srtp::{SrtpContext, SrtpKeys, AUTH_TAG_LEN};
use rtcstack_core::libs::stun::{is_stun, Class, Message, MessageBuilder, Method};
use rtcstack_core::libs::transport::{RtcServer, ServerConfig, ServerEvent};
use rtcstack_core::Error;

const SMALL_WAIT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// SDP
// ---------------------------------------------------------------------------

/// A client offer parses into the expected model and re-serializes to a
/// document that parses to the same text (the round trip is stable).
#[test]
fn sdp_offer_round_trips_through_parse_and_serialize() {
    let lines = [
        MLine::publish_audio("0", 1111),
        MLine::publish_video("1", 2222),
    ];
    let text = build_offer(
        "alice",
        "ufrag1234",
        "pwd-0123456789-0123456789",
        "sha-256 AA:BB",
        &lines,
    );

    let parsed = SessionDescription::parse(&text).expect("offer parses");
    assert_eq!(parsed.media.len(), 2);
    assert_eq!(parsed.media[0].mid(), Some("0"));
    assert_eq!(parsed.media[0].direction(), Direction::SendOnly);
    assert_eq!(parsed.media[1].kind, "video");
    assert_eq!(parsed.media[0].ssrcs()[0].ssrc, 1111);
    assert_eq!(parsed.bundle_mids(), vec!["0".to_string(), "1".to_string()]);

    let once = parsed.serialize();
    let twice = SessionDescription::parse(&once)
        .expect("serialized SDP parses")
        .serialize();
    assert_eq!(once, twice, "serialize(parse(serialize(x))) is stable");
}

/// Malformed or hostile SDP is rejected with an error, never a panic.
#[test]
fn sdp_parse_rejects_malformed_documents() {
    for bad in [
        "",
        "not sdp at all",
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n", // no v= line
        "v=0\r\nm=audio notaport UDP/TLS/RTP/SAVPF 111\r\n",
        "v=0\r\na=ssrc:99999999999 cname:x\r\n", // SSRC beyond u32
    ] {
        assert!(
            SessionDescription::parse(bad).is_err(),
            "must reject {bad:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// STUN
// ---------------------------------------------------------------------------

fn ice_request(password: &[u8]) -> Vec<u8> {
    MessageBuilder::new(Class::Request, Method::Binding, [9; 12])
        .username("server:client")
        .priority(1234)
        .ice_controlling(77)
        .use_candidate()
        .integrity(password)
        .fingerprint()
        .build()
}

/// A built request decodes with every attribute, and both MESSAGE-INTEGRITY
/// and FINGERPRINT verify; a wrong key or a flipped bit is detected.
#[test]
fn stun_message_round_trips_and_detects_tampering() {
    let wire = ice_request(b"correct-password-123456");
    assert!(is_stun(&wire));
    let msg = Message::decode(&wire).expect("decodes");
    assert_eq!(msg.username(), Some("server:client"));
    assert_eq!(msg.priority(), Some(1234));
    assert_eq!(msg.ice_tiebreaker(), Some((true, 77)));
    msg.verify_integrity(b"correct-password-123456")
        .expect("integrity");
    assert_eq!(msg.verify_fingerprint(), Ok(true));
    assert!(msg.verify_integrity(b"another-password-1234567").is_err());

    let mut flipped = wire.clone();
    flipped[24] ^= 0x01; // inside the USERNAME value
    let tampered = Message::decode(&flipped).expect("still well formed");
    assert!(
        tampered.verify_fingerprint().is_err(),
        "CRC catches the flip"
    );
    assert!(
        Message::decode(&wire[..wire.len() - 3]).is_err(),
        "truncation"
    );
}

// ---------------------------------------------------------------------------
// ICE-lite
// ---------------------------------------------------------------------------

fn lite_agent() -> IceLiteAgent {
    IceLiteAgent::new(IceCredentials {
        ufrag: "server".into(),
        pwd: "correct-password-123456".into(),
    })
}

/// A valid nominating check is answered with a signed success response and
/// selects the source; a bad password, or the same transaction id replayed
/// from a different source, gets an error (so the transport sends nothing).
#[test]
fn ice_lite_answers_valid_checks_and_drops_invalid_ones() {
    let mut agent = lite_agent();
    let from: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    let request = Message::decode(&ice_request(b"correct-password-123456")).unwrap();

    let outcome = agent.handle(&request, from).expect("valid check");
    assert!(outcome.authenticated && outcome.nominated);
    assert_eq!(agent.selected(), Some(from));
    let response = Message::decode(&outcome.response).unwrap();
    assert_eq!(response.class, Class::Success);
    assert_eq!(response.xor_mapped_address(), Some(from));
    response
        .verify_integrity(b"correct-password-123456")
        .unwrap();

    let other: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    assert_eq!(agent.handle(&request, other).unwrap_err(), Error::Replay);

    let forged = Message::decode(&ice_request(b"wrong-password-1234567")).unwrap();
    assert!(matches!(
        lite_agent().handle(&forged, from),
        Err(Error::Auth(_))
    ));
}

// ---------------------------------------------------------------------------
// SRTP
// ---------------------------------------------------------------------------

fn srtp_pair() -> (SrtpContext, SrtpContext) {
    let keys = SrtpKeys {
        master_key: [0x11; 16],
        master_salt: [0x22; 14],
    };
    (SrtpContext::new(&keys), SrtpContext::new(&keys))
}

fn rtp_packet(seq: u16) -> Vec<u8> {
    RtpHeader {
        marker: false,
        payload_type: 111,
        sequence: seq,
        timestamp: u32::from(seq) * 960,
        ssrc: 0xABCD,
        csrc_count: 0,
        has_extension: false,
        padding: false,
        header_len: 12,
    }
    .write(b"smoke payload")
}

/// RTP survives protect/unprotect; the wire form is encrypted and tagged; a
/// replay and a tampered packet are rejected.
#[test]
fn srtp_rtp_round_trip_rejects_replay_and_tampering() {
    let (mut sender, mut receiver) = srtp_pair();
    let plain = rtp_packet(1);
    let mut wire = plain.clone();
    sender.protect_rtp(&mut wire).unwrap();
    assert_eq!(wire.len(), plain.len() + AUTH_TAG_LEN);
    assert_ne!(&wire[12..plain.len()], &plain[12..], "payload is encrypted");

    let mut tampered = wire.clone();
    tampered[14] ^= 0x80;
    assert!(matches!(
        receiver.unprotect_rtp(&mut tampered),
        Err(Error::Auth(_))
    ));

    let mut replay = wire.clone();
    let mut decrypted = wire;
    receiver.unprotect_rtp(&mut decrypted).unwrap();
    assert_eq!(decrypted, plain);
    assert_eq!(receiver.unprotect_rtp(&mut replay), Err(Error::Replay));
}

/// RTCP gets the same guarantees through SRTCP.
#[test]
fn srtp_rtcp_round_trip_rejects_tampering() {
    let (mut sender, mut receiver) = srtp_pair();
    let plain = build_pli(1, 0xABCD);
    let mut wire = plain.clone();
    sender.protect_rtcp(&mut wire).unwrap();
    assert!(is_rtcp(&wire));

    let mut tampered = wire.clone();
    tampered[9] ^= 0x01;
    assert!(receiver.unprotect_rtcp(&mut tampered).is_err());
    receiver.unprotect_rtcp(&mut wire).unwrap();
    assert_eq!(wire, plain);
}

// ---------------------------------------------------------------------------
// SFrame
// ---------------------------------------------------------------------------

const BASE_KEY: [u8; 16] = [7; 16];

/// A frame encrypts, keeps its clear prefix readable, decrypts to the
/// original, and a tampered or replayed frame is refused.
#[test]
fn sframe_encrypts_decrypts_and_refuses_tampered_or_replayed_frames() {
    let mut sender = SframeSender::new(5, &BASE_KEY).unwrap();
    let mut receiver = SframeReceiver::new();
    receiver.set_key(5, &BASE_KEY).unwrap();

    let frame = b"\x90\x91encoded video frame".to_vec();
    let protected = sender.encrypt(&frame, 2).unwrap();
    assert_eq!(&protected[..2], &frame[..2], "clear prefix stays readable");
    assert_ne!(&protected[2..], &frame[2..]);

    let mut tampered = protected.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(receiver.decrypt(&tampered, 2).is_err());
    assert_eq!(receiver.decrypt(&protected, 2).unwrap(), (5, frame));
    assert!(receiver.decrypt(&protected, 2).is_err(), "replay refused");
}

/// Key rules: keys shorter than the minimum are rejected, rotation needs a
/// strictly increasing key id, and an unknown key id cannot decrypt.
#[test]
fn sframe_enforces_key_length_and_increasing_key_ids() {
    assert!(SframeSender::new(1, &[0u8; 15]).is_err(), "short key");
    let mut receiver = SframeReceiver::new();
    assert!(receiver.set_key(1, &[0u8; 8]).is_err());

    let mut sender = SframeSender::new(10, &BASE_KEY).unwrap();
    assert!(sender.rotate(10, &[8; 16]).is_err(), "same kid");
    assert!(sender.rotate(9, &[8; 16]).is_err(), "lower kid");
    assert_eq!(sender.kid(), 10, "a refused rotation changes nothing");
    sender.rotate(11, &[8; 16]).unwrap();
    assert_eq!(sender.kid(), 11);

    let frame = sender.encrypt(b"hello frame", 0).unwrap();
    assert!(matches!(
        receiver.decrypt(&frame, 0),
        Err(Error::NotFound(_))
    ));
}

// ---------------------------------------------------------------------------
// X25519 safety number
// ---------------------------------------------------------------------------

/// Both sides compute the same safety number and the same pairwise secret;
/// a different peer gives a different number; a low-order key is refused.
#[test]
fn safety_number_is_symmetric_and_pairwise_secret_rejects_low_order_keys() {
    let alice = KeyPair::from_seed([1; 32]);
    let bob = KeyPair::from_seed([2; 32]);
    let mallory = KeyPair::from_seed([3; 32]);

    let number = safety_number(&alice.public, &bob.public);
    assert_eq!(number, safety_number(&bob.public, &alice.public));
    assert_ne!(number, safety_number(&alice.public, &mallory.public));
    let groups: Vec<&str> = number.split(' ').collect();
    assert_eq!(groups.len(), 12);
    assert!(groups
        .iter()
        .all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit())));

    let ab = derive_pairwise_secret(&alice, &bob.public).unwrap();
    let ba = derive_pairwise_secret(&bob, &alice.public).unwrap();
    assert_eq!(*ab, *ba);
    assert!(derive_pairwise_secret(&alice, &[0u8; 32]).is_err());
}

// ---------------------------------------------------------------------------
// RTP / RTCP
// ---------------------------------------------------------------------------

/// RTP headers round trip; RTCP compound packets iterate; a truncated packet
/// is an error, not a panic.
#[test]
fn rtp_and_rtcp_parse_and_reject_truncation() {
    let packet = rtp_packet(42);
    let header = RtpHeader::parse(&packet).unwrap();
    assert_eq!(
        (header.sequence, header.ssrc, header.payload_type),
        (42, 0xABCD, 111)
    );
    assert_eq!(&packet[header.header_len..], b"smoke payload");
    assert!(RtpHeader::parse(&packet[..5]).is_err());
    assert!(!is_rtcp(&packet));

    let block = ReportBlock {
        ssrc: 0xABCD,
        highest_sequence: 42,
        ..Default::default()
    };
    let mut compound = build_receiver_report(7, &[block]);
    compound.extend_from_slice(&build_pli(7, 0xABCD));
    let kinds: Vec<RtcpType> = RtcpIter::new(&compound).map(|p| p.unwrap().kind).collect();
    assert_eq!(kinds, [RtcpType::ReceiverReport, RtcpType::PayloadFeedback]);
    let parsed = ReportBlock::parse(&compound[8..32]).unwrap();
    assert_eq!((parsed.ssrc, parsed.highest_sequence), (0xABCD, 42));

    let truncated = &compound[..compound.len() - 2];
    assert!(RtcpIter::new(truncated).any(|p| p.is_err()));
}

// ---------------------------------------------------------------------------
// Monitor
// ---------------------------------------------------------------------------

/// The quality score is bounded, falls with loss, and treats non-finite
/// input as the worst case; stream stats count loss from sequence gaps.
#[test]
fn monitor_scores_quality_and_counts_loss() {
    let clean = quality_score(0.0, 5.0, 40.0);
    let lossy = quality_score(20.0, 5.0, 40.0);
    assert!(
        (1.0..=5.0).contains(&clean) && clean > 4.0,
        "clean call: {clean}"
    );
    assert!(lossy < clean, "loss lowers the score: {lossy} vs {clean}");
    assert_eq!(quality_score(f64::NAN, 0.0, 0.0), 1.0);
    assert_eq!(quality_score(0.0, f64::INFINITY, 0.0), 1.0);

    let mut stats = StreamStats::new(1, 48_000);
    for (i, seq) in [1u16, 2, 3, 6, 7].into_iter().enumerate() {
        stats.on_packet(seq, u32::from(seq) * 960, 20 * i as u64, 100);
    }
    assert_eq!(stats.packets_received(), 5);
    assert_eq!(
        stats.packets_lost(),
        2,
        "sequence numbers 4 and 5 are missing"
    );
}

// ---------------------------------------------------------------------------
// SFU router
// ---------------------------------------------------------------------------

fn negotiated(mid: &str, direction: Direction, ssrc: Option<u32>, pt: u8) -> NegotiatedMedia {
    NegotiatedMedia {
        mid: mid.into(),
        kind: "audio".into(),
        direction,
        codec: Codec {
            payload_type: pt,
            name: "opus".into(),
            clock_rate: 48_000,
            channels: Some(2),
            fmtp: None,
            rtcp_fb: vec![],
        },
        remote_ssrcs: ssrc.into_iter().collect(),
        remote_msid: Some("stream track".into()),
    }
}

/// join -> publish -> subscribe -> route -> leave; bad ids and duplicate
/// peers are refused and leave no room behind.
#[test]
fn sfu_router_joins_publishes_subscribes_routes_and_leaves() {
    let mut router = Router::new(RoomLimits::default());
    router.join(1, "room", "alice").unwrap();
    router.join(2, "room", "bob").unwrap();
    assert!(
        router.join(3, "room", "alice").is_err(),
        "duplicate peer id"
    );
    assert!(
        router.join(4, "room", "a:b").is_err(),
        "':' is reserved in track ids"
    );
    assert!(router.join(5, "", "carol").is_err(), "empty room id");
    assert_eq!(router.members("room").len(), 2);

    let published = router
        .apply_negotiation(
            1,
            &[negotiated("0", Direction::RecvOnly, Some(1111), 111)],
            &HashMap::new(),
        )
        .unwrap();
    assert_eq!(published[0].track_id, "alice:0");

    let subscriptions = HashMap::from([("0".to_string(), "alice:0".to_string())]);
    router
        .apply_negotiation(
            2,
            &[negotiated("0", Direction::SendOnly, None, 109)],
            &subscriptions,
        )
        .unwrap();
    assert_eq!(
        router.route(1, 1111),
        [Forward {
            session: 2,
            payload_type: 109,
            ssrc: 1111
        }]
    );
    assert!(
        router.route(2, 1111).is_empty(),
        "a subscriber is not a publisher"
    );

    let bogus = HashMap::from([("0".to_string(), "nobody:0".to_string())]);
    assert!(matches!(
        router.apply_negotiation(
            2,
            &[negotiated("0", Direction::SendOnly, None, 109)],
            &bogus
        ),
        Err(Error::NotFound(_))
    ));

    let removed = router.leave(1);
    assert_eq!(removed.len(), 1);
    assert!(router.route(1, 1111).is_empty());
    router.leave(2);
    assert_eq!(router.session_count(), 0);
    assert!(router.tracks("room").is_empty());
}

// ---------------------------------------------------------------------------
// Signaling
// ---------------------------------------------------------------------------

/// The JSEP state machine walks a full offer/answer cycle and refuses
/// out-of-order actions; wire messages round trip through JSON.
#[test]
fn signaling_state_machine_and_messages() {
    let mut negotiation = Negotiation::default();
    assert_eq!(
        negotiation.apply(SdpAction::SetRemoteOffer),
        Ok(SignalingState::HaveRemoteOffer)
    );
    assert!(negotiation.apply(SdpAction::SetRemoteAnswer).is_err());
    assert_eq!(
        negotiation.apply(SdpAction::SetLocalAnswer),
        Ok(SignalingState::Stable)
    );
    assert_eq!(negotiation.version, 1);
    negotiation.apply(SdpAction::Close).unwrap();
    assert!(
        negotiation.apply(SdpAction::SetRemoteOffer).is_err(),
        "closed is final"
    );

    let join = SignalMessage::Join {
        room: "r".into(),
        peer_id: "alice".into(),
        token: None,
    };
    let json = serde_json::to_string(&join).unwrap();
    assert!(
        json.contains(r#""type":"join""#) && json.contains(r#""peerId":"alice""#),
        "{json}"
    );
    assert_eq!(serde_json::from_str::<SignalMessage>(&json).unwrap(), join);
    assert!(serde_json::from_str::<SignalMessage>(r#"{"type":"explode"}"#).is_err());
}

// ---------------------------------------------------------------------------
// ServerConfig
// ---------------------------------------------------------------------------

/// Defaults validate; zero or absurd values are rejected; JSON uses
/// camelCase and missing keys fall back to the defaults.
#[test]
fn server_config_validation_rejects_bad_values() {
    ServerConfig::default()
        .validate()
        .expect("defaults are valid");

    let bad = [
        ServerConfig {
            consent_timeout_ms: 0,
            ..Default::default()
        },
        ServerConfig {
            rtcp_interval_ms: 0,
            ..Default::default()
        },
        ServerConfig {
            max_sessions: 0,
            ..Default::default()
        },
        ServerConfig {
            workers: 100_000,
            ..Default::default()
        },
        ServerConfig {
            port: 65_535,
            workers: 4,
            ..Default::default()
        },
        ServerConfig {
            stun_rate_per_session: 0,
            ..Default::default()
        },
    ];
    for config in bad {
        assert!(
            matches!(config.validate(), Err(Error::Malformed(_))),
            "must be rejected: {config:?}"
        );
    }

    let parsed: ServerConfig =
        serde_json::from_str(r#"{"workers":3,"consentTimeoutMs":0}"#).unwrap();
    assert_eq!(parsed.workers, 3);
    assert_eq!(
        parsed.connect_timeout_ms,
        ServerConfig::default().connect_timeout_ms
    );
    assert!(
        parsed.validate().is_err(),
        "deserializing does not validate"
    );
}

// ---------------------------------------------------------------------------
// RtcServer
// ---------------------------------------------------------------------------

/// start -> create_session -> negotiate -> close -> shutdown on a real
/// socket: the answer is valid ICE-lite SDP that announces the server's
/// fingerprint and address, events arrive in order, and nothing is left.
#[tokio::test]
async fn server_lifecycle_start_negotiate_close_shutdown() {
    let server = RtcServer::start(common::loopback_config()).await.unwrap();
    let addresses = server.local_addresses();
    assert_eq!(addresses.len(), common::WORKERS);
    assert!(addresses
        .iter()
        .all(|a| a.ip().is_loopback() && a.port() != 0));

    let session = server.create_session("room", "alice").unwrap();
    let client = common::Client::new("alice").await;
    let offer = client.offer(&[MLine::publish_audio("0", 1111)]);
    let result = server.negotiate(&session, &offer, &HashMap::new()).unwrap();

    let answer = SessionDescription::parse(&result.answer).expect("answer is valid SDP");
    assert!(answer.attr("ice-lite").is_some(), "server is ICE-lite");
    let media = &answer.media[0];
    assert_eq!(media.attr("setup"), Some("passive"));
    assert_eq!(media.direction(), Direction::RecvOnly);
    assert_eq!(
        media.attr("fingerprint"),
        Some(server.fingerprint().as_str())
    );
    assert!(
        !result.answer.contains("alice"),
        "peer ids never appear in SDP"
    );
    assert_eq!(result.published.len(), 1);
    assert_eq!(server.room_tracks("room").len(), 1);

    let snapshot = server.session_snapshot(&session).unwrap();
    assert_eq!(
        (snapshot.state, snapshot.peer_id.as_str()),
        (ConnectionState::New, "alice")
    );
    assert_eq!(server.server_counters().0, 1);

    server.close_session(&session).await.unwrap();
    assert!(server.session_snapshot(&session).is_err());
    common::assert_registry_empty(&server);
    server.shutdown().await;
    server.shutdown().await; // idempotent

    let events = drain_events(&server).await;
    assert!(
        matches!(
            events.first(),
            Some(ServerEvent::SessionState {
                state: ConnectionState::New,
                ..
            })
        ),
        "{events:?}"
    );
    assert_eq!(
        session_states(&events, &session).last(),
        Some(&(ConnectionState::Closed, Some(CloseReason::Kicked)))
    );
    assert!(events
        .iter()
        .any(|e| matches!(e, ServerEvent::TrackRemoved { .. })));
    assert!(
        server.next_event_timeout(SMALL_WAIT).await.is_none(),
        "stream ended"
    );
    common::assert_healthy(&server, common::WORKERS);
}

/// The server refuses bad input with typed errors instead of panicking or
/// leaving state behind.
#[tokio::test]
async fn server_rejects_bad_ids_offers_and_unknown_sessions() {
    let server = RtcServer::start(ServerConfig {
        max_sessions: 1,
        ..common::loopback_config()
    })
    .await
    .unwrap();
    assert!(matches!(
        server.create_session("bad room!", "x"),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        server.create_session("room", ""),
        Err(Error::Malformed(_))
    ));
    let session = server.create_session("room", "alice").unwrap();
    assert!(matches!(
        server.create_session("room", "bob"),
        Err(Error::Limit(_))
    ));

    let no_subs = HashMap::new();
    assert!(server.negotiate(&session, "garbage", &no_subs).is_err());
    let no_fingerprint = "v=0\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
                          a=mid:0\r\na=sendonly\r\na=rtpmap:111 opus/48000/2\r\n";
    assert!(matches!(
        server.negotiate(&session, no_fingerprint, &no_subs),
        Err(Error::Auth(_))
    ));
    assert!(matches!(
        server.negotiate("424242", no_fingerprint, &no_subs),
        Err(Error::NotFound(_))
    ));
    assert!(server.close_session("not-a-number").await.is_err());
    assert!(server.session_snapshot("424242").is_err());

    assert!(
        RtcServer::start(ServerConfig {
            consent_timeout_ms: 0,
            ..common::loopback_config()
        })
        .await
        .is_err(),
        "invalid config is rejected at start"
    );
    server.shutdown().await;
    assert!(
        server.create_session("room", "late").is_err(),
        "no sessions after shutdown"
    );
    common::assert_registry_empty(&server);
}
