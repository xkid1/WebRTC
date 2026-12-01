//! Transport tests that need access to internals (no DTLS handshake: SRTP
//! contexts are installed directly and media is injected after "decryption").

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::config::ServerConfig;
use super::locks::lock;
use super::negotiate::RollbackOnDrop;
use super::path::CheckKind;
use super::server::{Inner, RtcServer};
use super::session::Session;
use super::supervise::supervise;
use crate::libs::dtls::DtlsIdentity;
use crate::libs::monitor::{CloseReason, ConnectionState};
use crate::libs::rtp::{build_pli, RtcpIter, RtpHeader};
use crate::libs::sdp::SessionDescription;
use crate::libs::signaling::{SdpAction, SignalingState};
use crate::libs::srtp::{SrtpContext, SrtpKeys};
use crate::libs::stun::{Class, MessageBuilder, Method};
use crate::utils::error::Error;

const OPUS_PT: u8 = 111;

fn offer(fingerprint: &str, dir: &str, ssrc: Option<u32>) -> String {
    let mut s = format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n\
         m=audio 9 UDP/TLS/RTP/SAVPF {OPUS_PT}\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd\r\n\
         a=ice-pwd:0123456789012345678901\r\na=fingerprint:{fingerprint}\r\na=setup:actpass\r\n\
         a=mid:0\r\na={dir}\r\na=rtcp-mux\r\na=rtpmap:{OPUS_PT} opus/48000/2\r\n"
    );
    if let Some(ssrc) = ssrc {
        s.push_str(&format!(
            "a=msid:streamA audioA\r\na=ssrc:{ssrc} cname:alice\r\n"
        ));
    }
    s
}

fn test_keys() -> SrtpKeys {
    SrtpKeys {
        master_key: [7; 16],
        master_salt: [9; 14],
    }
}

fn pooled_ssrc(answer: &str) -> u32 {
    let sd = SessionDescription::parse(answer).unwrap();
    let found = sd.media[0]
        .attrs("ssrc")
        .find_map(|v| v.split(' ').next()?.parse().ok());
    found.expect("answer announces an SSRC")
}

struct Harness {
    server: RtcServer,
    fingerprint: String,
}

impl Harness {
    async fn new(config: ServerConfig) -> Self {
        let server = RtcServer::start(ServerConfig {
            bind_ip: "127.0.0.1".parse().unwrap(),
            workers: 1,
            stats_interval_ms: 0,
            // Long enough that a slow CI machine can never reap a session
            // mid-test (the tick loop really runs).
            connect_timeout_ms: 3_600_000,
            consent_timeout_ms: 3_600_000,
            ..config
        })
        .await
        .unwrap();
        let fingerprint = DtlsIdentity::generate().unwrap().fingerprint_sdp();
        Self {
            server,
            fingerprint,
        }
    }

    fn inner(&self) -> &Arc<Inner> {
        &self.server.inner
    }

    fn session(&self, peer: &str) -> (String, Arc<Session>) {
        let id = self.server.create_session("room", peer).unwrap();
        let s = self.inner().session(&id).unwrap();
        (id, s)
    }

    fn publish(&self, id: &str, ssrc: u32) -> String {
        let offer = offer(&self.fingerprint, "sendonly", Some(ssrc));
        self.server
            .negotiate(id, &offer, &HashMap::new())
            .unwrap()
            .answer
    }

    fn subscribe(&self, id: &str, track: &str) -> String {
        let offer = offer(&self.fingerprint, "recvonly", None);
        let subs = HashMap::from([("0".to_string(), track.to_string())]);
        self.server.negotiate(id, &offer, &subs).unwrap().answer
    }

    /// Give `s` an SRTP send context and a reachable, consenting address.
    async fn make_reachable(&self, s: &Session) -> (UdpSocket, SrtpContext) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = sock.local_addr().unwrap();
        s.apply_check(addr, CheckKind::Nominating, Instant::now(), |_| {})
            .unwrap();
        *lock(&s.srtp_out) = Some(SrtpContext::new(&test_keys()));
        (sock, SrtpContext::new(&test_keys()))
    }
}

fn rtp(ssrc: u32, seq: u16, ts: u32) -> Vec<u8> {
    RtpHeader {
        marker: false,
        payload_type: OPUS_PT,
        sequence: seq,
        timestamp: ts,
        ssrc,
        csrc_count: 0,
        has_extension: false,
        padding: false,
        header_len: 12,
    }
    .write(b"payload")
}

async fn recv_rtp(sock: &UdpSocket, rx: &mut SrtpContext) -> RtpHeader {
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("media must arrive")
        .unwrap();
    buf.truncate(n);
    rx.unprotect_rtp(&mut buf).expect("valid SRTP");
    RtpHeader::parse(&buf).unwrap()
}

#[tokio::test]
async fn publisher_ssrc_churn_past_the_srtp_cap_keeps_delivering() {
    let h = Harness::new(ServerConfig::default()).await;
    let (alice_id, alice) = h.session("alice");
    let (bob_id, bob) = h.session("bob");
    let (sock, mut rx) = h.make_reachable(&bob).await;

    let mut pooled = None;
    let mut last_seq: Option<u16> = None;
    for i in 0..1_300u32 {
        h.publish(&alice_id, 10_000 + i);
        let answer = h.subscribe(&bob_id, "alice:0");
        let p = pooled_ssrc(&answer);
        assert_eq!(*pooled.get_or_insert(p), p, "the announced SSRC is stable");

        let pkt = rtp(10_000 + i, 1, 1_000); // every new source restarts at seq 1
        h.inner().forward_media(&alice, &pkt, Instant::now()).await;
        let got = recv_rtp(&sock, &mut rx).await;
        assert_eq!(got.ssrc, p);
        if let Some(prev) = last_seq {
            assert_eq!(got.sequence, prev.wrapping_add(1), "continuous at i={i}");
        }
        last_seq = Some(got.sequence);
    }
    let tracked = lock(&bob.srtp_out).as_ref().unwrap().ssrc_count();
    assert!(tracked <= 2, "send context stays tiny, tracks {tracked}");
    assert_eq!(h.server.transport_stats().srtp_send_errors, 0);
    h.server.shutdown().await;
}

#[tokio::test]
async fn publisher_ssrc_change_delivers_immediately_without_resubscribing() {
    let h = Harness::new(ServerConfig::default()).await;
    let (alice_id, alice) = h.session("alice");
    let (bob_id, bob) = h.session("bob");
    let (sock, mut rx) = h.make_reachable(&bob).await;
    h.publish(&alice_id, 1111);
    let pooled = pooled_ssrc(&h.subscribe(&bob_id, "alice:0"));

    for seq in 1..=5u16 {
        h.inner()
            .forward_media(
                &alice,
                &rtp(1111, 40_000 + seq, u32::from(seq) * 960),
                Instant::now(),
            )
            .await;
        assert_eq!(recv_rtp(&sock, &mut rx).await.sequence, 40_000 + seq);
    }
    // Alice renegotiates with a new SSRC; Bob does not renegotiate.
    h.publish(&alice_id, 2222);
    h.inner()
        .forward_media(&alice, &rtp(2222, 3, 7), Instant::now())
        .await;
    let got = recv_rtp(&sock, &mut rx).await;
    assert_eq!((got.ssrc, got.sequence), (pooled, 40_006));
    assert!(got.timestamp > 5 * 960, "timestamp continues forward");
    h.server.shutdown().await;
}

#[tokio::test]
async fn feedback_is_authorised_rewritten_and_rate_limited() {
    let h = Harness::new(ServerConfig::default()).await;
    let (alice_id, alice) = h.session("alice");
    let (bob_id, bob) = h.session("bob");
    let (_carol_id, carol) = h.session("carol");
    h.publish(&alice_id, 1111);
    let pooled = pooled_ssrc(&h.subscribe(&bob_id, "alice:0"));
    let now = Instant::now();

    // Carol does not subscribe: nothing is forwarded, whatever SSRC she uses.
    for media in [pooled, 1111] {
        let out = h.inner().plan_rtcp(&carol, &build_pli(0xBAD, media), now);
        assert!(out.is_empty());
    }
    assert!(h.server.transport_stats().feedback_unauthorized >= 2);

    // Bob's PLI becomes a PLI from the server to Alice for her current SSRC.
    let out = h.inner().plan_rtcp(&bob, &build_pli(0xBAD, pooled), now);
    assert_eq!(out.len(), 1);
    let (dst, data) = &out[0];
    assert_eq!(dst.id, alice.id);
    let pkt = RtcpIter::new(data).next().unwrap().unwrap();
    assert_eq!(pkt.sender_ssrc(), Some(alice.rtcp_ssrc), "no attacker SSRC");
    assert_eq!(pkt.media_ssrc(), Some(1111));

    // A second request within 500 ms is coalesced, then released by the tick.
    assert!(h
        .inner()
        .plan_rtcp(&bob, &build_pli(0xBAD, pooled), now)
        .is_empty());
    let later = now + Duration::from_millis(600);
    assert_eq!(
        alice.take_pending_keyframes(later, super::egress::KEYFRAME_MIN_INTERVAL),
        vec![1111]
    );
    h.server.shutdown().await;
}

#[tokio::test]
async fn feedback_per_packet_cap_applies() {
    let h = Harness::new(ServerConfig::default()).await;
    let (alice_id, _alice) = h.session("alice");
    let (bob_id, bob) = h.session("bob");
    h.publish(&alice_id, 1111);
    let pooled = pooled_ssrc(&h.subscribe(&bob_id, "alice:0"));
    let mut compound = Vec::new();
    for _ in 0..20 {
        compound.extend_from_slice(&build_pli(1, pooled));
    }
    let _ = h.inner().plan_rtcp(&bob, &compound, Instant::now());
    // 8 handled (1 sent, 7 coalesced), 12 over the cap.
    assert_eq!(h.server.transport_stats().feedback_capped, 12);
    h.server.shutdown().await;
}

#[tokio::test]
async fn second_concurrent_negotiation_is_rejected() {
    let h = Harness::new(ServerConfig::default()).await;
    let (_id, s) = h.session("alice");
    let first = s.begin_negotiation().unwrap();
    assert!(s.begin_negotiation().is_err());
    drop(first);
    assert!(s.begin_negotiation().is_ok());
    h.server.shutdown().await;
}

#[tokio::test]
async fn negotiation_failure_leaves_the_session_usable() {
    let h = Harness::new(ServerConfig::default()).await;
    let (id, _s) = h.session("alice");
    let bad = h.server.negotiate(
        &id,
        &offer(&h.fingerprint, "recvonly", None),
        &HashMap::from([("0".into(), "nobody:0".into())]),
    );
    assert!(bad.is_err());
    h.publish(&id, 1111); // not stuck in have-remote-offer
    h.server.shutdown().await;
}

/// Feedback handling (outbound -> router) racing a renegotiation (router ->
/// outbound) on one session must never deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn feedback_and_renegotiation_do_not_deadlock() {
    let h = Harness::new(ServerConfig::default()).await;
    let (alice_id, _alice) = h.session("alice");
    let (bob_id, bob) = h.session("bob");
    h.publish(&alice_id, 1111);
    let pooled = pooled_ssrc(&h.subscribe(&bob_id, "alice:0"));
    let (done_tx, done_rx) = std::sync::mpsc::channel();

    let (inner, bob2, tx) = (h.inner().clone(), bob.clone(), done_tx.clone());
    let feedback = std::thread::spawn(move || {
        for _ in 0..2_000 {
            let _ = inner.plan_rtcp(&bob2, &build_pli(1, pooled), Instant::now());
        }
        tx.send("feedback").unwrap();
    });
    let (server, fp) = (h.server.clone(), h.fingerprint.clone());
    let renegotiate = std::thread::spawn(move || {
        let offer = offer(&fp, "recvonly", None);
        let subs = HashMap::from([("0".to_string(), "alice:0".to_string())]);
        for _ in 0..500 {
            server.negotiate(&bob_id, &offer, &subs).unwrap();
        }
        done_tx.send("negotiate").unwrap();
    });
    for _ in 0..2 {
        done_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("deadlock: feedback and negotiation did not finish");
    }
    feedback.join().unwrap();
    renegotiate.join().unwrap();
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_panicking_loop_is_restarted_and_counted() {
    let h = Harness::new(ServerConfig::default()).await;
    let runs = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let r = runs.clone();
    supervise("test", Arc::downgrade(h.inner()), None, move || {
        let r = r.clone();
        async move {
            if r.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                panic!("boom");
            }
        }
    })
    .await;
    assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(h.server.transport_stats().task_panics, 2);
    h.server.shutdown().await;
}

fn nack(media_ssrc: u32, seqs: &[u16]) -> Vec<u8> {
    let mut p = vec![0x81, 205, 0, (2 + seqs.len()) as u8];
    p.extend_from_slice(&0xBAD0_BAD0u32.to_be_bytes());
    p.extend_from_slice(&media_ssrc.to_be_bytes());
    for s in seqs {
        p.extend_from_slice(&s.to_be_bytes());
        p.extend_from_slice(&[0, 0]);
    }
    p
}

#[tokio::test]
async fn nacks_are_translated_windowed_and_budgeted() {
    let h = Harness::new(ServerConfig::default()).await;
    let (alice_id, alice) = h.session("alice");
    let (bob_id, bob) = h.session("bob");
    let (sock, mut rx) = h.make_reachable(&bob).await;
    h.publish(&alice_id, 1111);
    let pooled = pooled_ssrc(&h.subscribe(&bob_id, "alice:0"));
    for seq in 100..105u16 {
        h.inner()
            .forward_media(&alice, &rtp(1111, seq, 0), Instant::now())
            .await;
        recv_rtp(&sock, &mut rx).await;
    }
    let now = Instant::now();

    // Recent packet: forwarded under Alice's numbering and identity.
    let out = h.inner().plan_rtcp(&bob, &nack(pooled, &[102]), now);
    assert_eq!(out.len(), 1);
    let pkt = RtcpIter::new(&out[0].1).next().unwrap().unwrap();
    assert!(pkt.is_nack());
    assert_eq!(pkt.sender_ssrc(), Some(alice.rtcp_ssrc));
    assert_eq!(pkt.media_ssrc(), Some(1111));
    assert_eq!(u16::from_be_bytes([out[0].1[12], out[0].1[13]]), 102);

    // Never sent, or far behind: dropped.
    assert!(h
        .inner()
        .plan_rtcp(&bob, &nack(pooled, &[5_000, 40_000]), now)
        .is_empty());

    // After the source re-anchors, old numbers no longer reach the publisher.
    h.publish(&alice_id, 2222);
    h.inner()
        .forward_media(&alice, &rtp(2222, 7, 0), Instant::now())
        .await;
    recv_rtp(&sock, &mut rx).await;
    assert!(h
        .inner()
        .plan_rtcp(&bob, &nack(pooled, &[102]), now)
        .is_empty());

    // The per-session budget bounds how many entries a flood can forward.
    let mut forwarded = 0usize;
    for _ in 0..100 {
        let seqs: Vec<u16> = vec![105; 8];
        for (_, data) in h.inner().plan_rtcp(&bob, &nack(pooled, &seqs), now) {
            forwarded += (data.len() - 12) / 4;
        }
    }
    assert!(
        forwarded <= 70,
        "forwarded {forwarded} NACK entries in one instant"
    );
    assert!(h.server.transport_stats().feedback_capped > 0);
    h.server.shutdown().await;
}

#[tokio::test]
async fn an_exhausted_send_context_closes_the_session() {
    let h = Harness::new(ServerConfig::default()).await;
    let (id, s) = h.session("alice");
    // A plain protect failure is only counted.
    h.inner()
        .on_protect_error(&s, "rtp", &Error::State("index reused".into()));
    assert!(h.server.session_snapshot(&id).is_ok());
    // An exhausted ROC / SRTCP index needs a new handshake: close.
    h.inner()
        .on_protect_error(&s, "rtp", &Error::Limit("rekey required".into()));
    let mut closed = None;
    for _ in 0..10 {
        let Some(ev) = h.server.next_event_timeout(Duration::from_secs(2)).await else {
            break;
        };
        if let super::events::ServerEvent::SessionState {
            state: ConnectionState::Closed,
            reason,
            ..
        } = ev
        {
            closed = Some(reason);
            break;
        }
    }
    assert!(
        matches!(closed, Some(Some(CloseReason::DtlsFailed))),
        "{closed:?}"
    );
    assert!(h.server.session_snapshot(&id).is_err());
    assert_eq!(h.server.transport_stats().srtp_send_errors, 2);
    h.server.shutdown().await;
}

/// Starting DTLS for a session that is already closed must leave nothing
/// behind, and closing a session whose handshake is in flight must stop the
/// task (it holds an `Arc<Session>`, which is the leak the race used to cause).
#[tokio::test]
async fn close_and_dtls_start_do_not_race_into_a_leak() {
    let h = Harness::new(ServerConfig::default()).await;

    // close first, then a late start (what a late STUN check does)
    let (id, s) = h.session("alice");
    h.server.close_session(&id).await.unwrap();
    h.inner().start_dtls(s.clone());
    assert!(lock(&s.dtls_tx).is_none() && lock(&s.dtls_task).is_none());

    // start first (handshake waits for a peer that never answers), then close
    let (id, s) = h.session("bob");
    *lock(&s.remote_fingerprint) = Some([7; 32]);
    h.inner().start_dtls(s.clone());
    assert!(lock(&s.dtls_task).is_some());
    h.server.close_session(&id).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Arc::strong_count(&s) > 1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        Arc::strong_count(&s),
        1,
        "the aborted DTLS task released the session"
    );
    assert!(lock(&s.dtls_tx).is_none() && lock(&s.dtls_task).is_none());
    h.server.shutdown().await;
}

fn panicking_after(
    run_for: Duration,
    runs: Arc<std::sync::atomic::AtomicU32>,
) -> impl Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    move || {
        let runs = runs.clone();
        Box::pin(async move {
            runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(run_for).await;
            panic!("boom");
        })
    }
}

/// A loop that crashes constantly is abandoned for a while: its worker is
/// marked dead and the server degrades (no new sessions)...
#[tokio::test(start_paused = true)]
async fn a_loop_that_keeps_panicking_degrades_the_server() {
    let h = Harness::new(ServerConfig::default()).await;
    let runs = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let task = tokio::spawn(supervise(
        "recv",
        Arc::downgrade(h.inner()),
        Some(0),
        panicking_after(Duration::ZERO, runs.clone()),
    ));
    tokio::time::sleep(Duration::from_secs(10)).await; // restart delays sum to 5.5 s
    assert_eq!(
        runs.load(std::sync::atomic::Ordering::SeqCst),
        11,
        "1 + MAX_RESTARTS runs"
    );
    let stats = h.server.transport_stats();
    assert!(stats.degraded);
    assert_eq!(stats.recv_workers_alive, 0);
    assert_eq!(stats.degraded_events, 1);
    assert!(
        matches!(h.server.create_session("room", "late"), Err(Error::State(m)) if m.contains("degraded"))
    );
    task.abort();
    h.server.shutdown().await;
}

/// ...and it recovers once the loop has run stably again.
#[tokio::test(start_paused = true)]
async fn the_server_recovers_when_the_loop_runs_stably_again() {
    let h = Harness::new(ServerConfig::default()).await;
    let runs = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let r = runs.clone();
    let task = tokio::spawn(supervise(
        "recv",
        Arc::downgrade(h.inner()),
        Some(0),
        move || {
            let r = r.clone();
            async move {
                // Panics for the first 11 runs, then behaves.
                if r.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 11 {
                    panic!("boom");
                }
                std::future::pending::<()>().await;
            }
        },
    ));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(h.server.transport_stats().degraded);
    // 30 s cool-down, then a 60 s stable run heals it.
    tokio::time::sleep(Duration::from_secs(120)).await;
    let stats = h.server.transport_stats();
    assert!(!stats.degraded, "recovered");
    assert_eq!(stats.recv_workers_alive, 1);
    assert_eq!(stats.degraded_events, 1, "the episode stays counted");
    h.server.create_session("room", "after").unwrap();
    task.abort();
    h.server.shutdown().await;
}

/// Panics far apart in time are separate incidents, not one crash streak.
#[tokio::test(start_paused = true)]
async fn restart_budget_decays_after_a_stable_run() {
    let h = Harness::new(ServerConfig::default()).await;
    let runs = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let r = runs.clone();
    let task = tokio::spawn(supervise(
        "tick",
        Arc::downgrade(h.inner()),
        None,
        panicking_after(Duration::from_secs(61), runs),
    ));
    // 15 panics, each after a 61 s run: far beyond MAX_RESTARTS if it never decayed.
    tokio::time::sleep(Duration::from_secs(15 * 70)).await;
    assert!(r.load(std::sync::atomic::Ordering::SeqCst) >= 15);
    assert!(!h.server.transport_stats().degraded);
    task.abort();
    h.server.shutdown().await;
}

/// A panic between `SetRemoteOffer` and `SetLocalAnswer` (which napi's
/// `catch_unwind` turns into a JS error) must not leave the session stuck in
/// have-remote-offer. Triggering a panic inside `negotiate` itself would need
/// a test-only fault hook, so this exercises the guard `negotiate` uses.
#[tokio::test]
async fn a_panic_during_negotiation_rolls_the_jsep_state_back() {
    let h = Harness::new(ServerConfig::default()).await;
    let (_id, s) = h.session("alice");
    lock(&s.negotiation)
        .apply(SdpAction::SetRemoteOffer)
        .unwrap();
    assert_eq!(
        lock(&s.negotiation).state(),
        SignalingState::HaveRemoteOffer
    );
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _rollback = RollbackOnDrop::armed(&s);
        panic!("simulated failure mid-negotiation");
    }));
    assert!(unwound.is_err());
    assert_eq!(lock(&s.negotiation).state(), SignalingState::Stable);
    // And the session can negotiate again.
    h.publish(&_id, 1111);
    h.server.shutdown().await;
}

fn stun_check(ufrag: &str, key: &[u8], txid: u8) -> Vec<u8> {
    MessageBuilder::new(Class::Request, Method::Binding, [txid; 12])
        .username(&format!("{ufrag}:peer"))
        .priority(1)
        .ice_controlling(7)
        .integrity(key)
        .fingerprint()
        .build()
}

/// Feed one STUN datagram to the server as if it came from `from`.
async fn stun_from(h: &Harness, from: SocketAddr, pkt: &[u8]) {
    h.inner().on_stun(0, pkt, from, Instant::now()).await;
}

fn ice_of(s: &Session) -> (String, String) {
    let ice = lock(&s.ice);
    (ice.local.ufrag.clone(), ice.local.pwd.clone())
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// An attacker that sends bad checks drains only its own budget; the real
/// peer, including from a brand-new address, is still verified.
#[tokio::test]
async fn an_attacker_drains_only_its_own_stun_failure_budget() {
    let h = Harness::new(ServerConfig::default()).await;
    let (_id, s) = h.session("alice");
    let (ufrag, pwd) = ice_of(&s);
    let attacker = addr("127.0.0.9:4000");
    for txid in 1..60u8 {
        stun_from(
            &h,
            attacker,
            &stun_check(&ufrag, b"wrong-password-xxxxxxxx", txid),
        )
        .await;
    }
    assert!(
        h.server.transport_stats().stun_unauth_dropped > 0,
        "attacker is cut off"
    );
    let before = s.counters.snapshot().stun_requests;
    // The real peer shows up from a new address: verified and accepted.
    stun_from(
        &h,
        addr("127.0.0.2:5000"),
        &stun_check(&ufrag, pwd.as_bytes(), 100),
    )
    .await;
    assert_eq!(s.counters.snapshot().stun_requests, before + 1);
    assert_eq!(h.server.registry_sizes().by_addr, 1);
    h.server.shutdown().await;
}

/// Replaying the peer's valid checks from another IP (cleartext on the wire)
/// fails as a replay for the attacker's source only.
#[tokio::test]
async fn replayed_checks_from_another_ip_do_not_starve_the_peer() {
    let h = Harness::new(ServerConfig::default()).await;
    let (_id, s) = h.session("alice");
    let (ufrag, pwd) = ice_of(&s);
    let peer = addr("127.0.0.2:5000");
    let captured = stun_check(&ufrag, pwd.as_bytes(), 7);
    stun_from(&h, peer, &captured).await;
    let accepted = s.counters.snapshot().stun_requests;
    assert_eq!(accepted, 1);
    let attacker = addr("127.0.0.9:4000");
    for _ in 0..60 {
        stun_from(&h, attacker, &captured).await; // Err(Replay) from another source
    }
    assert_eq!(
        s.counters.snapshot().stun_requests,
        accepted,
        "replays are never accepted"
    );
    assert!(
        h.server.transport_stats().stun_unauth_dropped > 0,
        "attacker is cut off"
    );
    // The peer keeps working, from its known and from a new address.
    stun_from(&h, peer, &stun_check(&ufrag, pwd.as_bytes(), 8)).await;
    stun_from(
        &h,
        addr("127.0.0.3:6000"),
        &stun_check(&ufrag, pwd.as_bytes(), 9),
    )
    .await;
    assert_eq!(s.counters.snapshot().stun_requests, accepted + 2);
    h.server.shutdown().await;
}

/// A datagram whose handling panics closes only the session it belongs to;
/// the receive loop keeps serving everyone else.
#[tokio::test]
async fn a_panicking_datagram_closes_only_its_own_session() {
    let h = Harness::new(ServerConfig::default()).await;
    let (a_id, a) = h.session("alice");
    let (_b_id, b) = h.session("bob");
    let target = h.server.local_addresses()[0];
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (s, sock) in [(&a, &sock_a), (&b, &sock_b)] {
        let from = sock.local_addr().unwrap();
        let check = super::stun::Check {
            idx: 0,
            from,
            kind: CheckKind::Nominating,
        };
        s.apply_check(from, CheckKind::Nominating, Instant::now(), |u| {
            h.inner().update_routes(s, &check, u)
        })
        .unwrap();
    }
    *lock(&h.inner().test_panic_from) = Some(sock_a.local_addr().unwrap());
    sock_a.send_to(&[0x80; 40], target).await.unwrap(); // RTP-looking datagram
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.server.session_snapshot(&a_id).is_ok() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        h.server.session_snapshot(&a_id).is_err(),
        "the offending session is closed"
    );
    assert_eq!(h.server.transport_stats().session_panics, 1);

    // The worker still serves the other session.
    let before = b.counters.snapshot().packets_in;
    sock_b.send_to(&[0x80; 40], target).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while b.counters.snapshot().packets_in == before && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(b.counters.snapshot().packets_in, before + 1);
    let stats = h.server.transport_stats();
    assert_eq!(
        (stats.task_panics, stats.recv_workers_alive, stats.degraded),
        (0, 1, false)
    );

    // A panic before any session is known counts as pre-auth and is dropped.
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    *lock(&h.inner().test_panic_from) = Some(stranger.local_addr().unwrap());
    stranger.send_to(&[0x80; 40], target).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.server.transport_stats().pre_auth_panics == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.server.transport_stats().pre_auth_panics, 1);
    h.server.shutdown().await;
}
