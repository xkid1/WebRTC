//! End-to-end pipeline over real UDP sockets:
//! signaling (offer/answer) → ICE-lite checks → DTLS (fingerprint pinned)
//! → SRTP media forwarded through the SFU → RTCP feedback → monitoring
//! → termination. Two simulated browser endpoints talk to one server.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rtcstack_core::libs::dtls::{handshake, parse_fingerprint, DtlsIdentity, PacketConn};
use rtcstack_core::libs::ice::Candidate;
use rtcstack_core::libs::monitor::{CloseReason, ConnectionState};
use rtcstack_core::libs::rtp::{build_pli, is_rtcp, RtcpIter, RtcpType, RtpHeader};
use rtcstack_core::libs::sdp::SessionDescription;
use rtcstack_core::libs::srtp::SrtpContext;
use rtcstack_core::libs::stun::{Class, Message, MessageBuilder, Method};
use rtcstack_core::libs::transport::{RtcServer, ServerConfig, ServerEvent};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

const T: Duration = Duration::from_secs(5);

fn offer(ufrag: &str, pwd: &str, fp: &str, dir: &str, pt: u8, ssrc: Option<u32>) -> String {
    let mut s = format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n\
         m=audio 9 UDP/TLS/RTP/SAVPF {pt}\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\n\
         a=fingerprint:{fp}\r\na=setup:actpass\r\na=mid:0\r\na={dir}\r\na=rtcp-mux\r\na=rtpmap:{pt} opus/48000/2\r\n"
    );
    if let Some(ssrc) = ssrc {
        s.push_str(&format!(
            "a=msid:streamA audioA\r\na=ssrc:{ssrc} cname:alice\r\n"
        ));
    }
    s
}

struct Client {
    ufrag: String,
    pwd: String,
    identity: DtlsIdentity,
    socket: Arc<UdpSocket>,
    media_rx: mpsc::Receiver<Vec<u8>>,
    srtp_in: Option<SrtpContext>,
    srtp_out: Option<SrtpContext>,
    dtls_rx: Option<mpsc::Receiver<Vec<u8>>>,
    stun_rx: mpsc::Receiver<Vec<u8>>,
}

impl Client {
    async fn new(name: &str) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (dtls_tx, dtls_rx) = mpsc::channel(256);
        let (media_tx, media_rx) = mpsc::channel(256);
        let (stun_tx, stun_rx) = mpsc::channel(16);
        let s = socket.clone();
        // Client-side RFC 7983 demux.
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, _)) = s.recv_from(&mut buf).await {
                let p = buf[..n].to_vec();
                let _ = match p[0] {
                    0..=3 => stun_tx.send(p).await,
                    20..=63 => dtls_tx.send(p).await,
                    _ => media_tx.send(p).await,
                };
            }
        });
        Self {
            ufrag: format!("{name}Ufr"),
            pwd: format!("{name}-password-0123456789"),
            identity: DtlsIdentity::generate().unwrap(),
            socket,
            media_rx,
            srtp_in: None,
            srtp_out: None,
            dtls_rx: Some(dtls_rx),
            stun_rx,
        }
    }

    /// Run ICE (as controlling full agent) + DTLS client against the answer.
    async fn connect(&mut self, answer: &str) -> SocketAddr {
        let sd = SessionDescription::parse(answer).unwrap();
        let m = &sd.media[0];
        let (su, sp) = (m.attr("ice-ufrag").unwrap(), m.attr("ice-pwd").unwrap());
        let server_fp = parse_fingerprint(m.attr("fingerprint").unwrap()).unwrap();
        let server: SocketAddr = Candidate::parse(m.attr("candidate").unwrap())
            .unwrap()
            .address;

        let check = MessageBuilder::new(Class::Request, Method::Binding, [1; 12])
            .username(&format!("{su}:{}", self.ufrag))
            .priority(2_130_706_431)
            .ice_controlling(7)
            .use_candidate()
            .integrity(sp.as_bytes())
            .fingerprint()
            .build();
        self.socket.send_to(&check, server).await.unwrap();
        let resp =
            Message::decode(&timeout(T, self.stun_rx.recv()).await.unwrap().unwrap()).unwrap();
        assert_eq!(resp.class, Class::Success);
        resp.verify_integrity(sp.as_bytes())
            .expect("server signs with its ICE password");
        assert_eq!(
            resp.xor_mapped_address(),
            Some(self.socket.local_addr().unwrap())
        );

        let conn = Arc::new(PacketConn::new(
            self.dtls_rx.take().unwrap(),
            self.socket.clone(),
            Arc::new(RwLock::new(server)),
        ));
        let res = handshake(conn, &self.identity, server_fp, true, T)
            .await
            .expect("DTLS client handshake");
        self.srtp_in = Some(SrtpContext::new(&res.remote_keys));
        self.srtp_out = Some(SrtpContext::new(&res.local_keys));
        std::mem::forget(res.conn); // keep DTLS association alive for the test
        server
    }

    async fn recv_rtp(&mut self) -> Vec<u8> {
        loop {
            let mut p = timeout(T, self.media_rx.recv())
                .await
                .expect("media timeout")
                .unwrap();
            if is_rtcp(&p) {
                continue;
            }
            self.srtp_in
                .as_mut()
                .unwrap()
                .unprotect_rtp(&mut p)
                .unwrap();
            return p;
        }
    }

    async fn recv_feedback(&mut self) -> (RtcpType, u32) {
        loop {
            let mut p = timeout(T, self.media_rx.recv())
                .await
                .expect("rtcp timeout")
                .unwrap();
            if !is_rtcp(&p) {
                continue;
            }
            self.srtp_in
                .as_mut()
                .unwrap()
                .unprotect_rtcp(&mut p)
                .unwrap();
            for pkt in RtcpIter::new(&p) {
                let pkt = pkt.unwrap();
                if pkt.kind == RtcpType::PayloadFeedback {
                    return (pkt.kind, pkt.media_ssrc().unwrap());
                }
            }
        }
    }
}

impl Client {
    /// Next sender report: `(sender ssrc, rtp timestamp)`.
    async fn recv_sender_report(&mut self) -> (u32, u32) {
        loop {
            let mut p = timeout(T, self.media_rx.recv())
                .await
                .expect("sender report timeout")
                .unwrap();
            if !is_rtcp(&p) {
                continue;
            }
            self.srtp_in
                .as_mut()
                .unwrap()
                .unprotect_rtcp(&mut p)
                .unwrap();
            for pkt in RtcpIter::new(&p) {
                let pkt = pkt.unwrap();
                if pkt.kind == RtcpType::SenderReport {
                    let ts = u32::from_be_bytes(pkt.raw[16..20].try_into().unwrap());
                    return (pkt.sender_ssrc().unwrap(), ts);
                }
            }
        }
    }

    /// STUN check from `socket` (any local socket) with USE-CANDIDATE.
    async fn nominate_from(&self, socket: &UdpSocket, answer: &str, txid: u8) -> Message {
        let sd = SessionDescription::parse(answer).unwrap();
        let m = &sd.media[0];
        let (su, sp) = (m.attr("ice-ufrag").unwrap(), m.attr("ice-pwd").unwrap());
        let server = Candidate::parse(m.attr("candidate").unwrap())
            .unwrap()
            .address;
        let check = MessageBuilder::new(Class::Request, Method::Binding, [txid; 12])
            .username(&format!("{su}:{}", self.ufrag))
            .priority(2_130_706_431)
            .ice_controlling(7)
            .use_candidate()
            .integrity(sp.as_bytes())
            .fingerprint()
            .build();
        socket.send_to(&check, server).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = timeout(T, socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        Message::decode(&buf[..n]).unwrap()
    }
}

/// SSRC the server announced to a subscriber (`a=ssrc:<n> cname:...`).
fn announced_ssrc(answer: &str) -> u32 {
    let sd = SessionDescription::parse(answer).unwrap();
    let found = sd.media[0]
        .attrs("ssrc")
        .find_map(|v| v.split(' ').next()?.parse().ok());
    found.expect("answer announces an SSRC")
}

fn rtp_packet(ssrc: u32, seq: u16, ts: u32) -> Vec<u8> {
    RtpHeader {
        marker: false,
        payload_type: 111,
        sequence: seq,
        timestamp: ts,
        ssrc,
        csrc_count: 0,
        has_extension: false,
        padding: false,
        header_len: 12,
    }
    .write(format!("opus-frame-{seq}").as_bytes())
}

fn loopback_config() -> ServerConfig {
    ServerConfig {
        bind_ip: "127.0.0.1".parse().unwrap(),
        workers: 2,
        stats_interval_ms: 0,
        ..Default::default()
    }
}

/// Alice publishes ssrc 1111; Bob subscribes. Both connected.
struct Pair {
    alice: Client,
    bob: Client,
    a_sid: String,
    b_sid: String,
    a_answer: String,
    a_server: SocketAddr,
    pooled: u32,
}

async fn connected_pair(server: &RtcServer) -> Pair {
    let mut alice = Client::new("alice").await;
    let a_sid = server.create_session("room-1", "alice").unwrap();
    let a_offer = offer(
        &alice.ufrag,
        &alice.pwd,
        &alice.identity.fingerprint_sdp(),
        "sendonly",
        111,
        Some(1111),
    );
    let a_res = server.negotiate(&a_sid, &a_offer, &HashMap::new()).unwrap();
    let a_server = alice.connect(&a_res.answer).await;
    wait_state(server, &a_sid, ConnectionState::Connected).await;

    let mut bob = Client::new("bob").await;
    let b_sid = server.create_session("room-1", "bob").unwrap();
    let b_offer = offer(
        &bob.ufrag,
        &bob.pwd,
        &bob.identity.fingerprint_sdp(),
        "recvonly",
        109,
        None,
    );
    let subs = HashMap::from([("0".to_string(), "alice:0".to_string())]);
    let b_res = server.negotiate(&b_sid, &b_offer, &subs).unwrap();
    bob.connect(&b_res.answer).await;
    wait_state(server, &b_sid, ConnectionState::Connected).await;
    Pair {
        pooled: announced_ssrc(&b_res.answer),
        alice,
        bob,
        a_sid,
        b_sid,
        a_answer: a_res.answer,
        a_server,
    }
}

/// Poll `cond` until it holds or the deadline passes (no fixed sleeps).
async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + T;
    while !cond() {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_state(server: &RtcServer, sid: &str, want: ConnectionState) -> Option<CloseReason> {
    loop {
        match server.next_event_timeout(T).await.expect("event timeout") {
            ServerEvent::SessionState {
                session_id,
                state,
                reason,
                ..
            } if session_id == sid && state == want => return reason,
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_pipeline() {
    let server = RtcServer::start(loopback_config()).await.unwrap();
    assert_eq!(server.local_addresses().len(), 2);

    // --- Alice publishes an audio track (pt 111).
    let mut alice = Client::new("alice").await;
    let a_sid = server.create_session("room-1", "alice").unwrap();
    let a_offer = offer(
        &alice.ufrag,
        &alice.pwd,
        &alice.identity.fingerprint_sdp(),
        "sendonly",
        111,
        Some(1111),
    );
    let a_res = server.negotiate(&a_sid, &a_offer, &HashMap::new()).unwrap();
    assert_eq!(a_res.published.len(), 1);
    let track_id = a_res.published[0].track_id.clone();
    assert_eq!(track_id, "alice:0");
    assert!(
        a_res.answer.contains("a=ice-lite")
            && a_res.answer.contains("a=setup:passive")
            && a_res.answer.contains("a=recvonly")
    );
    let a_server = alice.connect(&a_res.answer).await;
    wait_state(&server, &a_sid, ConnectionState::Connected).await;

    // --- Bob subscribes on a recvonly m-line that negotiated a different PT (109).
    let mut bob = Client::new("bob").await;
    let b_sid = server.create_session("room-1", "bob").unwrap();
    let b_offer = offer(
        &bob.ufrag,
        &bob.pwd,
        &bob.identity.fingerprint_sdp(),
        "recvonly",
        109,
        None,
    );
    let subs = HashMap::from([("0".to_string(), track_id.clone())]);
    let b_res = server.negotiate(&b_sid, &b_offer, &subs).unwrap();
    // The subscriber is told a server-owned (pooled) SSRC, not Alice's 1111,
    // and SDP-safe ids: the internal track id `alice:0` must not leak into
    // `a=msid` (':' is not an RFC 4566 token character).
    let pooled = announced_ssrc(&b_res.answer);
    assert_ne!(pooled, 1111);
    let ssrc_line = b_res
        .answer
        .lines()
        .find(|l| l.starts_with(&format!("a=ssrc:{pooled} cname:")))
        .expect("subscriber learns the pooled SSRC and a cname");
    assert!(
        !ssrc_line.contains("alice") && ssrc_line.contains("cname:c"),
        "the cname is a keyed hash, not the peer id: {ssrc_line}"
    );
    let msid = SessionDescription::parse(&b_res.answer).unwrap().media[0]
        .attr("msid")
        .expect("subscriber m-section carries an msid")
        .to_string();
    let (stream_id, track_id) = msid.split_once(' ').unwrap();
    assert!(!msid.contains("alice") && !track_id.contains(':'));
    assert!(stream_id.starts_with('s') && track_id.starts_with('t'));
    assert!(b_res.answer.contains("a=sendonly"));
    bob.connect(&b_res.answer).await;
    wait_state(&server, &b_sid, ConnectionState::Connected).await;

    // --- Media: Alice -> SFU -> Bob, with payload-type rewrite.
    let mut wire = Vec::new();
    for seq in 1..=5u16 {
        let mut p = RtpHeader {
            marker: false,
            payload_type: 111,
            sequence: seq,
            timestamp: seq as u32 * 960,
            ssrc: 1111,
            csrc_count: 0,
            has_extension: false,
            padding: false,
            header_len: 12,
        }
        .write(format!("opus-frame-{seq}").as_bytes());
        alice
            .srtp_out
            .as_mut()
            .unwrap()
            .protect_rtp(&mut p)
            .unwrap();
        alice.socket.send_to(&p, a_server).await.unwrap();
        wire.push(p);
    }
    for seq in 1..=5u16 {
        let p = bob.recv_rtp().await;
        let h = RtpHeader::parse(&p).unwrap();
        assert_eq!((h.sequence, h.payload_type, h.ssrc), (seq, 109, pooled));
        assert_eq!(&p[h.header_len..], format!("opus-frame-{seq}").as_bytes());
    }

    // --- RTCP: Bob asks for a keyframe; Alice receives the PLI.
    let mut pli = build_pli(0xB0B, pooled);
    bob.srtp_out
        .as_mut()
        .unwrap()
        .protect_rtcp(&mut pli)
        .unwrap();
    let b_server = Candidate::parse(
        SessionDescription::parse(&b_res.answer).unwrap().media[0]
            .attr("candidate")
            .unwrap(),
    )
    .unwrap()
    .address;
    bob.socket.send_to(&pli, b_server).await.unwrap();
    assert_eq!(
        alice.recv_feedback().await,
        (RtcpType::PayloadFeedback, 1111)
    );

    // --- Security: replayed and forged packets are dropped and counted.
    alice.socket.send_to(&wire[0], a_server).await.unwrap();
    let mut forged = wire[1].clone();
    forged[20] ^= 0xFF;
    forged[3] = 99; // new seq so it is not a replay
    alice.socket.send_to(&forged, a_server).await.unwrap();
    eventually("replay and forgery are counted", || {
        let c = server.session_snapshot(&a_sid).unwrap().counters;
        c.replays >= 1 && c.srtp_auth_failures >= 1
    })
    .await;
    let snap = server.session_snapshot(&a_sid).unwrap();
    assert_eq!(snap.counters.replays, 1);
    assert_eq!(snap.counters.srtp_auth_failures, 1);
    assert_eq!(snap.inbound[0].packets_received, 5);
    assert_eq!(snap.state, ConnectionState::Connected);

    // A check with the wrong password gets no answer and changes nothing.
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let su = SessionDescription::parse(&a_res.answer).unwrap().media[0]
        .attr("ice-ufrag")
        .unwrap()
        .to_string();
    let bad = MessageBuilder::new(Class::Request, Method::Binding, [2; 12])
        .username(&format!("{su}:{}", alice.ufrag))
        .ice_controlling(1)
        .use_candidate()
        .integrity(b"not-the-password-xxxxxx")
        .fingerprint()
        .build();
    attacker.send_to(&bad, a_server).await.unwrap();
    let mut buf = [0u8; 512];
    assert!(
        timeout(Duration::from_millis(300), attacker.recv_from(&mut buf))
            .await
            .is_err(),
        "unauthenticated STUN gets no reply (no reflection primitive)"
    );
    assert_eq!(
        server.session_snapshot(&a_sid).unwrap().remote_address,
        Some(alice.socket.local_addr().unwrap().to_string())
    );

    // --- Termination.
    server.close_session(&b_sid).await.unwrap();
    assert_eq!(
        wait_state(&server, &b_sid, ConnectionState::Closed).await,
        Some(CloseReason::Kicked)
    );
    assert!(server.session_snapshot(&b_sid).is_err());
    server.shutdown().await;
    assert_eq!(server.server_counters().0, 0);
    // Event stream drains (Alice's close) and then ends instead of hanging.
    let mut drained = 0;
    while timeout(T, server.next_event())
        .await
        .expect("next_event must not hang after shutdown")
        .is_some()
    {
        drained += 1;
    }
    assert!(drained >= 1);
}

#[tokio::test]
async fn admission_control() {
    let config = ServerConfig {
        bind_ip: "127.0.0.1".parse().unwrap(),
        workers: 1,
        max_sessions: 1,
        ..Default::default()
    };
    let server = RtcServer::start(config).await.unwrap();
    assert!(
        server.create_session("bad room!", "x").is_err(),
        "ids are validated"
    );
    server.create_session("r", "a").unwrap();
    assert!(
        server.create_session("r", "b").is_err(),
        "max_sessions enforced"
    );
    server.shutdown().await;
}

/// A renegotiation of a connected session used to call `tokio::spawn` from
/// the caller's thread, which panics (and aborts the Node process) when the
/// caller has no runtime, as the napi `negotiate` does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renegotiating_a_connected_session_works_without_a_runtime() {
    let server = RtcServer::start(loopback_config()).await.unwrap();
    let p = connected_pair(&server).await;
    let offer = offer(
        &p.alice.ufrag,
        &p.alice.pwd,
        &p.alice.identity.fingerprint_sdp(),
        "sendonly",
        111,
        Some(1111),
    );
    let (s2, sid) = (server.clone(), p.a_sid.clone());
    let result = std::thread::spawn(move || {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "the test thread must have no runtime context"
        );
        s2.negotiate(&sid, &offer, &HashMap::new())
    })
    .join()
    .expect("negotiate must not panic without a runtime");
    assert!(result.is_ok(), "{result:?}");
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_removes_every_trace_of_a_session() {
    let server = RtcServer::start(loopback_config()).await.unwrap();
    let p = connected_pair(&server).await;
    let before = server.registry_sizes();
    assert_eq!(
        (before.sessions, before.by_ufrag, before.router_sessions),
        (2, 2, 2)
    );
    assert_eq!(before.by_addr, 2);
    server.close_session(&p.b_sid).await.unwrap();
    let mid = server.registry_sizes();
    assert_eq!(
        (mid.sessions, mid.by_ufrag, mid.by_addr, mid.router_sessions),
        (1, 1, 1, 1)
    );
    server.close_session(&p.a_sid).await.unwrap();
    let end = server.registry_sizes();
    assert_eq!(
        (end.sessions, end.by_ufrag, end.by_addr, end.router_sessions),
        (0, 0, 0, 0)
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_with_live_sessions_frees_everything() {
    let server = RtcServer::start(loopback_config()).await.unwrap();
    let _p = connected_pair(&server).await;
    server.create_session("room-2", "idle-1").unwrap();
    server.create_session("room-2", "idle-2").unwrap();
    assert_eq!(server.server_counters().0, 4);
    server.shutdown().await;
    let sizes = server.registry_sizes();
    assert_eq!(
        (
            sizes.sessions,
            sizes.by_ufrag,
            sizes.by_addr,
            sizes.router_sessions
        ),
        (0, 0, 0, 0)
    );
    assert!(server.create_session("room-2", "late").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_consent_is_reaped_by_the_tick() {
    let server = RtcServer::start(ServerConfig {
        consent_timeout_ms: 1_500,
        ..loopback_config()
    })
    .await
    .unwrap();
    let mut alice = Client::new("alice").await;
    let sid = server.create_session("room-1", "alice").unwrap();
    let o = offer(
        &alice.ufrag,
        &alice.pwd,
        &alice.identity.fingerprint_sdp(),
        "sendonly",
        111,
        Some(1111),
    );
    let res = server.negotiate(&sid, &o, &HashMap::new()).unwrap();
    alice.connect(&res.answer).await;
    wait_state(&server, &sid, ConnectionState::Connected).await;
    // No further checks arrive: consent lapses and the tick closes the session.
    assert_eq!(
        wait_state(&server, &sid, ConnectionState::Closed).await,
        Some(CloseReason::ConsentExpired)
    );
    assert!(server.session_snapshot(&sid).is_err());
    server.shutdown().await;
}

/// A nomination (even a perfectly valid, replayed one) from a new address
/// must not redirect media until SRTP authenticates from that address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replayed_nomination_does_not_move_the_remote_until_srtp_authenticates() {
    let server = RtcServer::start(loopback_config()).await.unwrap();
    let mut p = connected_pair(&server).await;
    let original = p.alice.socket.local_addr().unwrap().to_string();
    let remote = |s: &RtcServer| s.session_snapshot(&p.a_sid).unwrap().remote_address;

    // Attacker re-sends a nomination from its own address: answered, ignored.
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resp = p.alice.nominate_from(&attacker, &p.a_answer, 0x31).await;
    assert_eq!(resp.class, Class::Success);
    // ...and cannot authenticate any media.
    let mut junk = rtp_packet(1111, 9, 9 * 960);
    junk.extend_from_slice(&[0xAA; 10]);
    attacker.send_to(&junk, p.a_server).await.unwrap();
    // The junk packet reaches the server only if the attacker's address is
    // routable to the session; either way it must not authenticate.
    let failures = || {
        server
            .session_snapshot(&p.a_sid)
            .unwrap()
            .counters
            .srtp_auth_failures
    };
    eventually("junk SRTP is rejected", || failures() >= 1).await;
    assert_eq!(remote(&server), Some(original.clone()));

    // The real client migrates: nominates from a new socket, then proves
    // possession of the SRTP keys from it.
    let moved = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resp = p.alice.nominate_from(&moved, &p.a_answer, 0x32).await;
    assert_eq!(resp.class, Class::Success);
    assert_eq!(
        remote(&server),
        Some(original.clone()),
        "a nomination alone must not switch"
    );
    let mut pkt = rtp_packet(1111, 6, 6 * 960);
    p.alice
        .srtp_out
        .as_mut()
        .unwrap()
        .protect_rtp(&mut pkt)
        .unwrap();
    moved.send_to(&pkt, p.a_server).await.unwrap();
    let want = Some(moved.local_addr().unwrap().to_string());
    eventually("the switch completes", || remote(&server) == want).await;
    assert_eq!(
        remote(&server),
        want,
        "authenticated SRTP completes the switch"
    );
    assert!(server.transport_stats().address_changes >= 1);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn feedback_from_a_non_subscriber_is_not_forwarded() {
    let server = RtcServer::start(loopback_config()).await.unwrap();
    let mut p = connected_pair(&server).await;
    let mut carol = Client::new("carol").await;
    let c_sid = server.create_session("room-1", "carol").unwrap();
    let c_offer = offer(
        &carol.ufrag,
        &carol.pwd,
        &carol.identity.fingerprint_sdp(),
        "recvonly",
        109,
        None,
    );
    let c_res = server.negotiate(&c_sid, &c_offer, &HashMap::new()).unwrap();
    let c_server = carol.connect(&c_res.answer).await;
    wait_state(&server, &c_sid, ConnectionState::Connected).await;

    // Carol guesses both the publisher's SSRC and Bob's announced SSRC.
    for media in [1111, p.pooled] {
        let mut pli = build_pli(0xC0C, media);
        carol
            .srtp_out
            .as_mut()
            .unwrap()
            .protect_rtcp(&mut pli)
            .unwrap();
        carol.socket.send_to(&pli, c_server).await.unwrap();
    }
    assert!(
        timeout(Duration::from_millis(500), p.alice.recv_feedback())
            .await
            .is_err(),
        "Alice must not receive feedback from a non-subscriber"
    );
    assert!(server.transport_stats().feedback_unauthorized >= 2);
    server.shutdown().await;
}

/// Alice changes SSRC (republish): Bob keeps receiving on his announced
/// SSRC with continuing sequence numbers and sender reports, without
/// renegotiating.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publisher_ssrc_change_keeps_delivering_to_subscribers() {
    let server = RtcServer::start(loopback_config()).await.unwrap();
    let mut p = connected_pair(&server).await;
    for seq in 1..=3u16 {
        let mut pkt = rtp_packet(1111, seq, u32::from(seq) * 960);
        p.alice
            .srtp_out
            .as_mut()
            .unwrap()
            .protect_rtp(&mut pkt)
            .unwrap();
        p.alice.socket.send_to(&pkt, p.a_server).await.unwrap();
        assert_eq!(
            RtpHeader::parse(&p.bob.recv_rtp().await).unwrap().sequence,
            seq
        );
    }

    let o = offer(
        &p.alice.ufrag,
        &p.alice.pwd,
        &p.alice.identity.fingerprint_sdp(),
        "sendonly",
        111,
        Some(2222),
    );
    server.negotiate(&p.a_sid, &o, &HashMap::new()).unwrap();
    for (i, seq) in (1..=3u16).enumerate() {
        let mut pkt = rtp_packet(2222, seq, 5_000_000 + u32::from(seq) * 960);
        p.alice
            .srtp_out
            .as_mut()
            .unwrap()
            .protect_rtp(&mut pkt)
            .unwrap();
        p.alice.socket.send_to(&pkt, p.a_server).await.unwrap();
        let h = RtpHeader::parse(&p.bob.recv_rtp().await).unwrap();
        assert_eq!(h.ssrc, p.pooled, "announced SSRC never changes");
        assert_eq!(h.sequence, 4 + i as u16, "sequence numbers keep increasing");
        assert!(
            h.timestamp > 3 * 960 && h.timestamp < 1_000_000,
            "timestamp continues"
        );
    }

    // A sender report on the new SSRC reaches Bob under the announced SSRC.
    let mut sr = vec![0x80, 200, 0, 6];
    sr.extend_from_slice(&2222u32.to_be_bytes());
    sr.extend_from_slice(&[0; 8]); // NTP
    sr.extend_from_slice(&5_002_880u32.to_be_bytes());
    sr.extend_from_slice(&[0; 8]); // counts
    p.alice
        .srtp_out
        .as_mut()
        .unwrap()
        .protect_rtcp(&mut sr)
        .unwrap();
    p.alice.socket.send_to(&sr, p.a_server).await.unwrap();
    let (ssrc, ts) = p.bob.recv_sender_report().await;
    assert_eq!(ssrc, p.pooled);
    assert!(
        ts < 1_000_000,
        "SR timestamp is on the subscriber's timeline"
    );
    server.shutdown().await;
}

/// Dropping the last handle without `shutdown()` must release the sockets:
/// the background tasks only hold weak references.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_server_releases_its_socket() {
    let server = RtcServer::start(ServerConfig {
        workers: 1,
        ..loopback_config()
    })
    .await
    .unwrap();
    let addr = server.local_addresses()[0];
    server.create_session("room-1", "alice").unwrap();
    drop(server);
    let deadline = std::time::Instant::now() + T;
    while UdpSocket::bind(addr).await.is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "socket {addr} still bound after the last handle was dropped"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Startup STUN lookups run in parallel, are bounded by the configured
/// timeout, and a silent STUN server only costs that timeout once.
///
/// Runs on paused (virtual) time, so the assertion is exact and independent
/// of machine speed.
#[tokio::test(start_paused = true)]
async fn unreachable_stun_server_delays_startup_by_one_timeout_not_per_worker() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let started = tokio::time::Instant::now();
    let server = RtcServer::start(ServerConfig {
        workers: 4,
        stun_server: Some(silent.local_addr().unwrap()),
        stun_gather_timeout_ms: 300,
        ..loopback_config()
    })
    .await
    .unwrap();
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_millis(600),
        "4 workers x 300 ms must overlap, took {took:?}"
    );
    assert_eq!(server.local_addresses().len(), 4);
    server.shutdown().await;
}

#[tokio::test]
async fn invalid_config_is_rejected_at_start() {
    let bad = ServerConfig {
        consent_timeout_ms: 0,
        ..loopback_config()
    };
    assert!(RtcServer::start(bad).await.is_err());
}

/// Spoofed STUN from many sources that do not know a live ufrag must not
/// touch the per-source limiter, so a legitimate new client still connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stun_flood_from_many_sources_does_not_block_a_legitimate_client() {
    let server = RtcServer::start(loopback_config()).await.unwrap();
    let targets = server.local_addresses();
    for i in 1..=300u32 {
        // Every 127.x.y.z is local, so each socket is a distinct source IP.
        let ip = format!("127.1.{}.{}", i / 250, i % 250 + 1);
        let Ok(sock) = UdpSocket::bind((ip.as_str(), 0)).await else {
            continue;
        };
        let junk = MessageBuilder::new(Class::Request, Method::Binding, [(i % 255) as u8; 12])
            .username("unknownU:attacker")
            .fingerprint()
            .build();
        for t in &targets {
            sock.send_to(&junk, t).await.unwrap();
        }
    }
    let p = connected_pair(&server).await;
    assert_eq!(
        server.transport_stats().stun_rate_limited,
        0,
        "unknown ufrags are dropped before the limiter"
    );
    drop(p);
    server.shutdown().await;
}
