use super::*;

/// Trimmed Chrome-style offer: one published audio track, one published
/// video track (with RTX), one receive-only video slot and a data channel.
pub(crate) const CHROME_OFFER: &str = "v=0\r
o=- 4611731400430051336 2 IN IP4 127.0.0.1\r
s=-\r
t=0 0\r
a=group:BUNDLE 0 1 2 3\r
a=extmap-allow-mixed\r
a=msid-semantic: WMS stream1\r
m=audio 9 UDP/TLS/RTP/SAVPF 111 63\r
c=IN IP4 0.0.0.0\r
a=rtcp:9 IN IP4 0.0.0.0\r
a=ice-ufrag:ABCD\r
a=ice-pwd:abcdefghijklmnopqrstuvwx\r
a=ice-options:trickle\r
a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r
a=setup:actpass\r
a=mid:0\r
a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r
a=sendonly\r
a=msid:stream1 audio1\r
a=rtcp-mux\r
a=rtpmap:111 opus/48000/2\r
a=rtcp-fb:111 transport-cc\r
a=fmtp:111 minptime=10;useinbandfec=1\r
a=rtpmap:63 red/48000/2\r
a=ssrc:1111 cname:abc\r
a=ssrc:1111 msid:stream1 audio1\r
m=video 9 UDP/TLS/RTP/SAVPF 96 97 102\r
c=IN IP4 0.0.0.0\r
a=ice-ufrag:ABCD\r
a=ice-pwd:abcdefghijklmnopqrstuvwx\r
a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r
a=setup:actpass\r
a=mid:1\r
a=sendonly\r
a=msid:stream1 video1\r
a=rtcp-mux\r
a=rtcp-rsize\r
a=rtpmap:96 VP8/90000\r
a=rtcp-fb:96 goog-remb\r
a=rtcp-fb:96 nack\r
a=rtcp-fb:96 nack pli\r
a=rtcp-fb:96 ccm fir\r
a=rtpmap:97 rtx/90000\r
a=fmtp:97 apt=96\r
a=rtpmap:102 H264/90000\r
a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r
a=ssrc-group:FID 2222 3333\r
a=ssrc:2222 cname:abc\r
a=ssrc:3333 cname:abc\r
m=video 9 UDP/TLS/RTP/SAVPF 96 102\r
c=IN IP4 0.0.0.0\r
a=ice-ufrag:ABCD\r
a=ice-pwd:abcdefghijklmnopqrstuvwx\r
a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r
a=setup:actpass\r
a=mid:2\r
a=recvonly\r
a=rtcp-mux\r
a=rtpmap:96 VP8/90000\r
a=rtpmap:102 H264/90000\r
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r
c=IN IP4 0.0.0.0\r
a=ice-ufrag:ABCD\r
a=ice-pwd:abcdefghijklmnopqrstuvwx\r
a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r
a=setup:actpass\r
a=mid:3\r
a=sctp-port:5000\r
";

fn opts() -> AnswerOptions {
    let mut o = AnswerOptions {
        ice_ufrag: "srvU".into(),
        ice_pwd: "0123456789abcdefghijklmn".into(),
        fingerprint: "sha-256 AA:BB".into(),
        candidates: vec!["1 1 udp 2130706431 203.0.113.5 40000 typ host".into()],
        ..Default::default()
    };
    o.outbound.insert(
        "2".into(),
        OutboundTrack {
            ssrc: 9999,
            cname: "srv".into(),
            stream_id: "peerB".into(),
            track_id: "cam".into(),
        },
    );
    o
}

#[test]
fn parse_and_typed_accessors() {
    let sd = SessionDescription::parse(CHROME_OFFER).unwrap();
    assert_eq!(sd.media.len(), 4);
    assert_eq!(sd.bundle_mids(), vec!["0", "1", "2", "3"]);
    let video = &sd.media[1];
    assert_eq!(video.direction(), Direction::SendOnly);
    let codecs = video.codecs();
    assert_eq!(codecs[0].name, "VP8");
    assert_eq!(
        codecs[0].rtcp_fb,
        vec!["goog-remb", "nack", "nack pli", "ccm fir"]
    );
    // RTX SSRC 3333 is filtered out.
    assert_eq!(
        video.ssrcs().iter().map(|s| s.ssrc).collect::<Vec<_>>(),
        vec![2222]
    );
}

#[test]
fn serialize_roundtrip() {
    let sd = SessionDescription::parse(CHROME_OFFER).unwrap();
    let again = SessionDescription::parse(&sd.serialize()).unwrap();
    assert_eq!(sd, again);
}

#[test]
fn answer_mirrors_offer() {
    let offer = SessionDescription::parse(CHROME_OFFER).unwrap();
    let (answer, neg) = build_answer(&offer, &opts()).unwrap();
    assert!(answer.attr("ice-lite").is_some());
    assert_eq!(answer.bundle_mids(), vec!["0", "1", "2"]);
    assert_eq!(answer.media.len(), 4, "answer must keep every m-line");
    assert_eq!(answer.media[3].port, 0, "data channel rejected");

    assert_eq!(neg[0].direction, Direction::RecvOnly);
    assert_eq!(neg[0].codec.name, "opus");
    assert!(neg[0].codec.rtcp_fb.is_empty(), "transport-cc dropped");
    assert_eq!(neg[1].remote_ssrcs, vec![2222]);
    assert_eq!(neg[1].codec.rtcp_fb, vec!["nack", "nack pli", "ccm fir"]);
    assert_eq!(neg[2].direction, Direction::SendOnly);

    let text = answer.serialize();
    assert!(text.contains("a=setup:passive"));
    assert!(text.contains("a=ssrc:9999 cname:srv"));
    assert!(!text.contains("extmap"), "no header extensions negotiated");
    assert!(!text.contains("rtx"), "RTX not negotiated");
}

#[test]
fn rejects_offer_without_security() {
    let stripped: String = CHROME_OFFER
        .lines()
        .filter(|l| !l.starts_with("a=fingerprint"))
        .map(|l| format!("{l}\n"))
        .collect();
    let offer = SessionDescription::parse(&stripped).unwrap();
    assert!(matches!(
        build_answer(&offer, &opts()),
        Err(crate::Error::Auth(_))
    ));
}

#[test]
fn rejects_garbage() {
    assert!(SessionDescription::parse("hello").is_err());
    assert!(SessionDescription::parse("v=1\r\n").is_err());
}

fn offer_with(from: &str, to: &str) -> String {
    assert!(CHROME_OFFER.contains(from), "fixture lacks {from:?}");
    CHROME_OFFER.replace(from, to)
}

fn parse_err(text: &str) -> crate::Error {
    SessionDescription::parse(text).expect_err("offer must be rejected")
}

#[test]
fn lone_cr_line_injection_is_rejected() {
    let evil = offer_with("a=mid:0\r\n", "a=mid:0\ra=ice-ufrag:evil\r\n");
    assert!(matches!(parse_err(&evil), crate::Error::Malformed(_)));
    // Other control characters too (NUL, ESC, tab).
    for c in ['\0', '\x1b', '\t'] {
        let evil = offer_with("a=mid:0\r\n", &format!("a=mid:0{c}x\r\n"));
        assert!(SessionDescription::parse(&evil).is_err(), "{c:?}");
    }
    // Plain LF endings stay accepted.
    assert!(SessionDescription::parse(&CHROME_OFFER.replace("\r\n", "\n")).is_ok());
}

#[test]
fn bad_mid_msid_and_cname_tokens_are_rejected() {
    let long = "x".repeat(65);
    for (from, to) in [
        ("a=mid:0\r\n", "a=mid:a b\r\n"),
        ("a=mid:0\r\n", "a=mid:\r\n"),
        ("a=mid:0\r\n", "a=mid:a;b\r\n"),
        ("a=mid:0\r\n", "a=mid:a\"b\r\n"),
        ("a=mid:0\r\n", &format!("a=mid:{long}\r\n")),
        (
            "a=msid:stream1 audio1\r\n",
            "a=msid:stream1 audio1 extra\r\n",
        ),
        ("a=msid:stream1 audio1\r\n", "a=msid:stre,am1 audio1\r\n"),
        (
            "a=msid:stream1 audio1\r\n",
            &format!("a=msid:stream1 {long}\r\n"),
        ),
        ("a=ssrc:1111 cname:abc\r\n", "a=ssrc:1111 cname:a b\r\n"),
        (
            "a=ssrc:1111 cname:abc\r\n",
            &format!("a=ssrc:1111 cname:{long}\r\n"),
        ),
        (
            "a=ssrc:1111 msid:stream1 audio1\r\n",
            "a=ssrc:1111 msid:s\\x track\r\n",
        ),
        (
            "a=ssrc:1111 cname:abc\r\n",
            "a=ssrc:notanumber cname:abc\r\n",
        ),
    ] {
        let text = offer_with(from, to);
        assert!(
            matches!(parse_err(&text), crate::Error::Malformed(_)),
            "{to:?}"
        );
    }
    // Real-world shapes stay valid: Firefox braces, Chrome base64 cname.
    let ok = offer_with(
        "a=ssrc:1111 cname:abc\r\n",
        "a=ssrc:1111 cname:kM5g/P+a0=\r\n",
    )
    .replace("stream1", "{3f2a-9c1d}");
    SessionDescription::parse(&ok).unwrap();
}

#[test]
fn build_answer_revalidates_outbound_identifiers() {
    let offer = SessionDescription::parse(CHROME_OFFER).unwrap();
    for bad in ["a b", "alice:0", "x\r\na=ice-ufrag:evil", ""] {
        let mut o = opts();
        o.outbound.get_mut("2").unwrap().track_id = bad.into();
        assert!(build_answer(&offer, &o).is_err(), "{bad:?}");
    }
}

#[test]
fn format_flood_is_rejected_quickly() {
    let formats: String = (0..=MAX_FORMATS_PER_MEDIA)
        .map(|i| format!(" {i}"))
        .collect();
    let text = format!("v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF{formats}\r\n");
    assert!(matches!(parse_err(&text), crate::Error::Limit(_)));
    let ok: String = (0..MAX_FORMATS_PER_MEDIA)
        .map(|i| format!(" {i}"))
        .collect();
    SessionDescription::parse(&format!("v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF{ok}\r\n")).unwrap();
}

#[test]
fn attribute_and_ssrc_floods_are_rejected_quickly() {
    let mut text = String::from("v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:0\r\n");
    // ~250 KB of attributes, just under the byte cap.
    while text.len() < 250_000 {
        text.push_str("a=rtcp-fb:96 nack pli\r\n");
    }
    assert!(matches!(parse_err(&text), crate::Error::Limit(_)));

    let mut text = String::from("v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:0\r\n");
    for ssrc in 0..=MAX_SSRCS_PER_MEDIA {
        text.push_str(&format!("a=ssrc:{ssrc} cname:abc\r\n"));
    }
    assert!(matches!(parse_err(&text), crate::Error::Limit(_)));

    // Many lines for few SSRCs are fine and stay linear.
    let mut text = String::from("v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:0\r\n");
    for i in 0..400 {
        text.push_str(&format!("a=ssrc:{} cname:abc\r\n", i % 8));
    }
    let sd = SessionDescription::parse(&text).unwrap();
    assert_eq!(sd.media[0].ssrcs().len(), 8);
}

#[test]
fn setup_role_variants() {
    for offered in ["actpass", "active"] {
        let offer = SessionDescription::parse(&offer_with(
            "a=setup:actpass",
            &format!("a=setup:{offered}"),
        ))
        .unwrap();
        let (answer, _) = build_answer(&offer, &opts()).unwrap();
        assert!(answer.serialize().contains("a=setup:passive"), "{offered}");
    }
    // No a=setup at all defaults to active (RFC 4145): answer passive.
    let missing = CHROME_OFFER
        .lines()
        .filter(|l| !l.starts_with("a=setup"))
        .map(|l| format!("{l}\r\n"))
        .collect::<String>();
    let (answer, _) = build_answer(&SessionDescription::parse(&missing).unwrap(), &opts()).unwrap();
    assert!(answer.serialize().contains("a=setup:passive"));

    // passive offer: the server cannot be the DTLS client.
    // (Valid while SERVER_CAN_BE_DTLS_CLIENT is false; update with the const.)
    let passive =
        SessionDescription::parse(&offer_with("a=setup:actpass", "a=setup:passive")).unwrap();
    assert!(matches!(
        build_answer(&passive, &opts()),
        Err(crate::Error::Unsupported(_))
    ));
    let bogus =
        SessionDescription::parse(&offer_with("a=setup:actpass", "a=setup:holdconn")).unwrap();
    assert!(matches!(
        build_answer(&bogus, &opts()),
        Err(crate::Error::Malformed(_))
    ));
}

#[test]
fn subscriber_without_outbound_track_is_inactive() {
    let offer = SessionDescription::parse(CHROME_OFFER).unwrap();
    let mut o = opts();
    o.outbound.clear();
    let (answer, neg) = build_answer(&offer, &o).unwrap();
    // mid 2 offered recvonly: nothing to send, so inactive and no ssrc.
    assert_eq!(neg[2].direction, Direction::Inactive);
    let section = &answer.media[2];
    assert_eq!(section.direction(), Direction::Inactive);
    assert!(!section.has("ssrc") && !section.has("msid"));
    assert_eq!(
        neg[0].direction,
        Direction::RecvOnly,
        "publisher unaffected"
    );

    // sendrecv offer without a track falls back to recvonly.
    let sendrecv = offer_with("a=recvonly", "a=sendrecv");
    let (_, neg) = build_answer(&SessionDescription::parse(&sendrecv).unwrap(), &o).unwrap();
    assert_eq!(neg[2].direction, Direction::RecvOnly);
    // ...and with a track, sendrecv.
    let (_, neg) = build_answer(&SessionDescription::parse(&sendrecv).unwrap(), &opts()).unwrap();
    assert_eq!(neg[2].direction, Direction::SendRecv);
}

#[test]
fn ipv6_origin_serializes_as_ip6() {
    let text = offer_with(
        "o=- 4611731400430051336 2 IN IP4 127.0.0.1",
        "o=- 4611731400430051336 2 IN IP6 2001:db8::1",
    );
    let sd = SessionDescription::parse(&text).unwrap();
    assert_eq!(sd.origin.address, "2001:db8::1");
    let out = sd.serialize();
    assert!(out.contains("o=- 4611731400430051336 2 IN IP6 2001:db8::1\r\n"));
    assert_eq!(SessionDescription::parse(&out).unwrap(), sd);
    // IPv4 stays IP4.
    let v4 = SessionDescription::parse(CHROME_OFFER).unwrap().serialize();
    assert!(v4.contains("IN IP4 127.0.0.1"));
}

#[test]
fn extreme_clock_rates_are_ignored() {
    for rate in ["0", "192001", "4294967295", "99999999999", "abc", ""] {
        let text = offer_with(
            "a=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 goog-remb",
            &format!("a=rtpmap:96 VP8/{rate}\r\na=rtcp-fb:96 goog-remb"),
        );
        let sd = SessionDescription::parse(&text).unwrap();
        let names: Vec<_> = sd.media[1].codecs().into_iter().map(|c| c.name).collect();
        assert!(!names.contains(&"VP8".to_string()), "rate {rate:?}");
        assert!(names.contains(&"H264".to_string()));
        // build_answer falls through to the next acceptable codec.
        let (_, neg) = build_answer(&sd, &opts()).unwrap();
        assert_eq!(neg[1].codec.name, "H264");
    }
    let text = offer_with(
        "a=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 goog-remb",
        "a=rtpmap:96 VP8/192000\r\na=rtcp-fb:96 goog-remb",
    );
    let sd = SessionDescription::parse(&text).unwrap();
    assert_eq!(sd.media[1].codecs()[0].clock_rate, MAX_CLOCK_RATE);
}

const TRANSPORT: &str = "a=ice-ufrag:ABCD\r
a=ice-pwd:abcdefghijklmnopqrstuvwx\r
a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r
a=setup:actpass\r
";

/// Chrome `bundlePolicy: "max-bundle"` offer: only the first section carries
/// transport attributes, the others are `a=bundle-only` with port 0.
fn max_bundle_offer() -> String {
    format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1\r\n\
         m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n{TRANSPORT}\
         a=mid:0\r\na=sendonly\r\na=msid:s a1\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n\
         m=video 0 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=bundle-only\r\n\
         a=mid:1\r\na=sendonly\r\na=msid:s v1\r\na=rtcp-mux\r\na=rtpmap:96 VP8/90000\r\n"
    )
}

#[test]
fn bundle_only_sections_inherit_transport_from_the_bundle_tag() {
    let offer = SessionDescription::parse(&max_bundle_offer()).unwrap();
    assert!(!offer.media[1].is_rejected() && offer.media[1].attr("ice-ufrag").is_none());
    assert_eq!(offer.bundle_tag_mid().as_deref(), Some("0"));
    assert_eq!(
        offer.transport_attr(&offer.media[1], "ice-ufrag"),
        Some("ABCD")
    );
    let (answer, neg) = build_answer(&offer, &opts()).unwrap();
    assert_eq!(neg.len(), 2);
    assert_eq!(answer.bundle_mids(), vec!["0", "1"]);
    assert!(answer.media.iter().all(|m| m.port == 9));
    assert!(answer.serialize().matches("a=setup:passive").count() == 2);

    // A section outside the BUNDLE group gets no inheritance.
    let outside = max_bundle_offer().replace("BUNDLE 0 1", "BUNDLE 0");
    let offer = SessionDescription::parse(&outside).unwrap();
    assert!(matches!(
        build_answer(&offer, &opts()),
        Err(crate::Error::Auth(_))
    ));
}

#[test]
fn duplicate_mids_are_rejected() {
    // Two sections sharing a mid.
    let dup = offer_with("a=mid:1\r\n", "a=mid:0\r\n");
    assert!(matches!(parse_err(&dup), crate::Error::Malformed(_)));
    // Two a=mid lines in one section.
    let twice = offer_with("a=mid:1\r\n", "a=mid:1\r\na=mid:9\r\n");
    assert!(matches!(parse_err(&twice), crate::Error::Malformed(_)));
    // A deserialized offer bypasses parse: build_answer checks too.
    let mut offer = SessionDescription::parse(CHROME_OFFER).unwrap();
    for a in &mut offer.media[1].attributes {
        if a.key == "mid" {
            a.value = Some("0".into());
        }
    }
    assert!(matches!(
        build_answer(&offer, &opts()),
        Err(crate::Error::Malformed(_))
    ));
}

#[test]
fn channels_and_payload_types_are_bounded() {
    let sd = |from: &str, to: &str| SessionDescription::parse(&offer_with(from, to)).unwrap();
    for ch in ["0", "9", "256", "x"] {
        let o = sd(
            "a=rtpmap:111 opus/48000/2",
            &format!("a=rtpmap:111 opus/48000/{ch}"),
        );
        assert!(
            o.media[0].codecs().iter().all(|c| c.payload_type != 111),
            "channels {ch}"
        );
    }
    let o = sd("a=rtpmap:111 opus/48000/2", "a=rtpmap:111 opus/48000/8");
    assert_eq!(o.media[0].codecs()[0].channels, Some(8));
    // Payload types above 127 (RTCP range under rtcp-mux) are ignored.
    let o = sd(
        "UDP/TLS/RTP/SAVPF 96 97 102",
        "UDP/TLS/RTP/SAVPF 200 96 128 97 102",
    );
    let pts: Vec<_> = o.media[1].codecs().iter().map(|c| c.payload_type).collect();
    assert_eq!(pts, vec![96, 97, 102]);
    let o = sd("a=rtpmap:96 VP8/90000", "a=rtpmap:200 VP8/90000");
    assert!(o.media[1].formats.iter().all(|f| f != "200"));
}

#[test]
fn non_srtp_udp_profiles_are_rejected_in_the_answer() {
    for proto in ["TCP/DTLS/RTP/SAVPF", "RTP/AVP", "UDP/TLS/RTP/SAVP"] {
        let offer = SessionDescription::parse(&offer_with(
            "m=video 9 UDP/TLS/RTP/SAVPF 96 102",
            &format!("m=video 9 {proto} 96 102"),
        ))
        .unwrap();
        let (answer, neg) = build_answer(&offer, &opts()).unwrap();
        assert_eq!(answer.media[2].port, 0, "{proto}");
        assert_eq!(answer.media[2].protocol, proto, "echoed per RFC 3264");
        assert_eq!(neg.len(), 2, "section not negotiated");
    }
}

#[test]
fn control_characters_in_answer_options_are_rejected() {
    let offer = SessionDescription::parse(CHROME_OFFER).unwrap();
    let mutate: [fn(&mut AnswerOptions); 4] = [
        |o| o.ice_ufrag = "ab\r\na=x".into(),
        |o| o.ice_pwd = "0123456789abcdefghijklm\n".into(),
        |o| o.fingerprint = "sha-256 AA\0".into(),
        |o| {
            o.candidates
                .push("1 1 udp 1 1.2.3.4 5 typ host\r\na=x".into())
        },
    ];
    for f in mutate {
        let mut o = opts();
        f(&mut o);
        assert!(build_answer(&offer, &o).is_err());
    }
}

#[test]
fn msid_forms() {
    // "-" stream id (no stream) is a valid token.
    let sd =
        SessionDescription::parse(&offer_with("a=msid:stream1 audio1", "a=msid:- track1")).unwrap();
    assert_eq!(sd.media[0].attr("msid"), Some("- track1"));
    // One trailing space is tolerated and normalized away; a third field is not.
    let sd = SessionDescription::parse(&offer_with(
        "a=msid:stream1 audio1\r\n",
        "a=msid:stream1 audio1 \r\n",
    ))
    .unwrap();
    assert_eq!(sd.media[0].attr("msid"), Some("stream1 audio1"));
    let sd = SessionDescription::parse(&offer_with(
        "a=ssrc:1111 msid:stream1 audio1\r\n",
        "a=ssrc:1111 msid:stream1 audio1 \r\n",
    ))
    .unwrap();
    assert_eq!(
        sd.media[0].ssrcs()[0].msid.as_deref(),
        Some("stream1 audio1")
    );
    assert!(SessionDescription::parse(&offer_with(
        "a=msid:stream1 audio1\r\n",
        "a=msid:stream1 audio1  \r\n"
    ))
    .is_err());
}

#[test]
fn wildcard_rtcp_fb_keeps_sdp_order() {
    let text = offer_with(
        "a=rtcp-fb:96 goog-remb\r\na=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\na=rtcp-fb:96 ccm fir\r\n",
        "a=rtcp-fb:96 goog-remb\r\na=rtcp-fb:* transport-cc\r\na=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\na=rtcp-fb:* ccm fir\r\n",
    );
    let sd = SessionDescription::parse(&text).unwrap();
    let codecs = sd.media[1].codecs();
    assert_eq!(
        codecs[0].rtcp_fb,
        vec!["goog-remb", "transport-cc", "nack", "nack pli", "ccm fir"]
    );
    // The wildcard also applies to the other codecs on the m-line.
    assert_eq!(codecs[2].rtcp_fb, vec!["transport-cc", "ccm fir"]);
}

#[test]
fn mixed_setup_roles_are_unsupported() {
    // One section offering passive makes the server a DTLS client, which it
    // cannot be; the whole offer is refused rather than half-answered.
    let text = CHROME_OFFER.replacen("a=setup:actpass", "a=setup:passive", 1);
    let offer = SessionDescription::parse(&text).unwrap();
    assert!(matches!(
        build_answer(&offer, &opts()),
        Err(crate::Error::Unsupported(_))
    ));
}

/// A browser-sized video section: 35 payload types (rtx / red / ulpfec),
/// ~330 attributes, simulcast with FID groups.
fn chrome_sized_offer() -> String {
    let pts: Vec<u8> = (96..=127).chain([35, 36, 37]).collect();
    let formats: Vec<String> = pts.iter().map(u8::to_string).collect();
    let mut s = format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n\
         m=video 9 UDP/TLS/RTP/SAVPF {}\r\nc=IN IP4 0.0.0.0\r\n{TRANSPORT}\
         a=mid:0\r\na=sendonly\r\na=msid:stream1 video1\r\na=rtcp-mux\r\na=rtcp-rsize\r\n",
        formats.join(" ")
    );
    for i in 1..=15 {
        s.push_str(&format!(
            "a=extmap:{i} urn:ietf:params:rtp-hdrext:ext{i}\r\n"
        ));
    }
    for (n, pt) in pts.iter().enumerate() {
        match n % 5 {
            0 => {
                s.push_str(&format!("a=rtpmap:{pt} VP8/90000\r\n"));
                for fb in ["goog-remb", "transport-cc", "ccm fir", "nack", "nack pli"] {
                    s.push_str(&format!("a=rtcp-fb:{pt} {fb}\r\n"));
                }
            }
            1 => {
                s.push_str(&format!(
                    "a=rtpmap:{pt} rtx/90000\r\na=fmtp:{pt} apt={}\r\n",
                    pts[n - 1]
                ));
            }
            2 => s.push_str(&format!("a=rtpmap:{pt} red/90000\r\n")),
            3 => s.push_str(&format!("a=rtpmap:{pt} ulpfec/90000\r\n")),
            _ => {
                s.push_str(&format!("a=rtpmap:{pt} H264/90000\r\n"));
                s.push_str(&format!(
                    "a=fmtp:{pt} level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n"
                ));
                for fb in ["goog-remb", "transport-cc", "ccm fir", "nack", "nack pli"] {
                    s.push_str(&format!("a=rtcp-fb:{pt} {fb}\r\n"));
                }
            }
        }
    }
    s.push_str("a=ssrc-group:SIM 100 101 102\r\n");
    for (primary, rtx) in [(100, 200), (101, 201), (102, 202)] {
        s.push_str(&format!("a=ssrc-group:FID {primary} {rtx}\r\n"));
        for ssrc in [primary, rtx] {
            s.push_str(&format!("a=ssrc:{ssrc} cname:kM5gP7/r+a0=\r\n"));
            s.push_str(&format!("a=ssrc:{ssrc} msid:stream1 video1\r\n"));
        }
    }
    // Pad to ~330 attributes with candidates, as a browser would.
    let have = s.matches("\r\na=").count();
    for i in 0..(330usize.saturating_sub(have)) {
        s.push_str(&format!(
            "a=candidate:{i} 1 udp 2113937151 192.0.2.1 {} typ host\r\n",
            40000 + i
        ));
    }
    s
}

#[test]
fn chrome_sized_offer_parses_and_answers() {
    let text = chrome_sized_offer();
    let offer = SessionDescription::parse(&text).unwrap();
    let m = &offer.media[0];
    assert_eq!(m.formats.len(), 35);
    assert!(m.attributes.len() > 300 && m.attributes.len() <= MAX_ATTRIBUTES_PER_SECTION);
    assert_eq!(m.codecs().len(), 35);
    assert_eq!(
        m.ssrcs().iter().map(|s| s.ssrc).collect::<Vec<_>>(),
        vec![100, 101, 102],
        "RTX ssrcs filtered, SIM group ignored"
    );
    let (answer, neg) = build_answer(&offer, &opts()).unwrap();
    assert_eq!(neg[0].codec.name, "VP8");
    assert_eq!(neg[0].remote_ssrcs, vec![100, 101, 102]);
    assert_eq!(neg[0].remote_msid.as_deref(), Some("stream1 video1"));
    assert_eq!(answer.media[0].formats.len(), 1);
}

/// Tiny deterministic xorshift64* so the fuzz loop needs no dependency.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        // `n` is always non-zero and far below 2^32 here.
        (self.next() % n.max(1) as u64) as usize
    }
}

const FUZZ_LINES: &[&str] = &[
    "a=mid:",
    "a=mid:0",
    "a=setup:passive",
    "a=setup:",
    "a=rtpmap:96 VP8/0",
    "a=rtpmap:96 opus/48000/0",
    "a=rtpmap:255 x/99999999999999999999",
    "a=rtpmap: ",
    "a=fmtp:",
    "a=rtcp-fb:* ",
    "a=rtcp-fb:96",
    "a=ssrc:4294967296 cname:x",
    "a=ssrc:1 msid:a b c",
    "a=ssrc-group:FID",
    "a=ssrc-group:FID 1",
    "a=group:BUNDLE",
    "a=group:BUNDLE  0  ",
    "a=msid:",
    "a=bundle-only",
    "a=sendrecv",
    "a=inactive",
    "m=video",
    "m=audio 99999 UDP/TLS/RTP/SAVPF 111",
    "m=video 0 UDP/TLS/RTP/SAVPF",
    "m= 9 x",
    "o=- 1 2 IN IP4",
    "o=a b 99999999999999999999 IN IP6 ::1 extra",
    "c=",
    "=",
    "x=",
    "v=0",
    "a=:",
    "a=candidate:\u{0}",
];

fn mutate_offer(rng: &mut XorShift, seed: &str) -> String {
    let mut bytes = seed.as_bytes().to_vec();
    for _ in 0..=rng.below(6) {
        let len = bytes.len();
        match rng.below(7) {
            // Overwrite a byte with anything, including control / non-UTF-8.
            0 => {
                let i = rng.below(len);
                if let Some(b) = bytes.get_mut(i) {
                    *b = rng.next().to_le_bytes()[0];
                }
            }
            // Delete a range.
            1 => {
                let start = rng.below(len);
                let end = (start + rng.below(40)).min(len);
                bytes.drain(start..end);
            }
            // Truncate.
            2 => bytes.truncate(rng.below(len)),
            // Insert a hostile line at a random line start.
            3 => {
                let line = FUZZ_LINES[rng.below(FUZZ_LINES.len())];
                let at = bytes[..rng.below(len)]
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map_or(0, |p| p + 1);
                let mut ins = format!("{line}\r\n").into_bytes();
                ins.extend_from_slice(&bytes[at..]);
                bytes.truncate(at);
                bytes.extend_from_slice(&ins);
            }
            // Duplicate a chunk (attribute / format floods, duplicate mids).
            4 => {
                let start = rng.below(len);
                let end = (start + rng.below(200)).min(len);
                let chunk = bytes[start..end].to_vec();
                for _ in 0..=rng.below(5) {
                    bytes.extend_from_slice(&chunk);
                }
            }
            // Splice a digit run into a number position.
            5 => {
                let i = rng.below(len);
                let num = ["0", "255", "256", "65536", "4294967296", "-1"][rng.below(6)];
                bytes.splice(i..i, num.bytes());
            }
            // Swap two bytes (re-orders delimiters).
            _ => {
                let (a, b) = (rng.below(len), rng.below(len));
                bytes.swap(a, b);
            }
        }
        if bytes.is_empty() {
            bytes.push(b'v');
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Mutations that bypass `parse` (a deserialized offer reaches build_answer).
fn mutate_model(rng: &mut XorShift, sd: &mut SessionDescription) {
    const VALUES: &[&str] = &[
        "",
        " ",
        "96",
        "96 VP8/0",
        "* ",
        "x y z",
        "\r\n",
        "4294967296 cname:x",
    ];
    for _ in 0..=rng.below(4) {
        let idx = rng.below(sd.media.len());
        let Some(m) = sd.media.get_mut(idx) else {
            return;
        };
        match rng.below(4) {
            0 => {
                let n = m.attributes.len().max(1);
                if let Some(a) = m.attributes.get_mut(rng.below(n)) {
                    a.value = Some(VALUES[rng.below(VALUES.len())].to_string());
                }
            }
            1 => m
                .formats
                .push(["999", "-1", "", "96", "200"][rng.below(5)].to_string()),
            2 => m
                .attributes
                .push(Attribute::new("rtpmap", VALUES[rng.below(VALUES.len())])),
            _ => m.port = [0, 9, u16::MAX][rng.below(3)],
        }
    }
}

#[test]
fn random_and_mutated_offers_never_panic() {
    let seeds = [
        CHROME_OFFER.to_string(),
        max_bundle_offer(),
        chrome_sized_offer(),
    ];
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let (mut parsed, mut answered) = (0u32, 0u32);
    for i in 0..10_000 {
        let seed = &seeds[i % seeds.len()];
        let text = if i % 10 == 0 {
            // Pure noise.
            let n = rng.below(300);
            (0..n)
                .map(|_| char::from((rng.next() & 0x7F) as u8))
                .collect()
        } else {
            mutate_offer(&mut rng, seed)
        };
        let Ok(mut offer) = SessionDescription::parse(&text) else {
            continue;
        };
        parsed += 1;
        if i % 3 == 0 {
            mutate_model(&mut rng, &mut offer);
        }
        for m in &offer.media {
            let _ = (m.codecs(), m.ssrcs(), m.direction(), m.is_rejected());
        }
        let _ = (offer.bundle_mids(), offer.bundle_tag_mid());
        if build_answer(&offer, &opts()).is_ok() {
            answered += 1;
        }
        let _ = SessionDescription::parse(&offer.serialize());
    }
    // Guard against a vacuous test: mutations must leave many valid offers.
    assert!(parsed > 500, "only {parsed} offers parsed");
    assert!(answered > 100, "only {answered} offers answered");
}
