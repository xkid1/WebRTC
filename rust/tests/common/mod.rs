//! Shared helpers for the smoke, end-to-end and leak tests.
//!
//! * [`Client`] is a scripted browser: real UDP socket, ICE controlling
//!   checks, a DTLS *client* handshake with the server fingerprint pinned,
//!   and SRTP contexts keyed from that handshake. Everything it receives is
//!   decrypted into an [`Inbox`] that tests poll with [`Client::wait_until`].
//! * [`Peer`] couples a client with its server session (create, negotiate,
//!   connect, renegotiate).
//! * [`EventLog`] collects the server event stream so tests can assert on
//!   ordering and completeness.
//! * [`assert_healthy`] and [`assert_registry_empty`] are the shared
//!   "nothing went wrong, nothing is left behind" checks.
//!
//! Everything binds to `127.0.0.1:0`; no test uses a fixed port.

// Each test binary compiles this module separately and uses a different
// subset of it, so unused-item warnings would be noise.
#![allow(dead_code)]

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use rtcstack_core::libs::dtls::{
    handshake, parse_fingerprint, DtlsIdentity, HandshakeResult, PacketConn,
};
use rtcstack_core::libs::ice::Candidate;
use rtcstack_core::libs::monitor::{CloseReason, ConnectionState};
use rtcstack_core::libs::rtp::{build_pli, is_rtcp, ReportBlock, RtcpIter, RtcpType, RtpHeader};
use rtcstack_core::libs::sdp::SessionDescription;
use rtcstack_core::libs::srtp::SrtpContext;
use rtcstack_core::libs::stun::{Class, Message, MessageBuilder, Method};
use rtcstack_core::libs::transport::{NegotiateResult, RtcServer, ServerConfig, ServerEvent};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

/// Generous per-wait deadline: tests poll, so a healthy run never waits this
/// long, and a slow CI machine does not turn into a flake.
pub const DEADLINE: Duration = Duration::from_secs(15);
/// Hard cap for one whole scenario.
pub const SCENARIO_TIMEOUT: Duration = Duration::from_secs(90);
/// Polling interval of [`eventually`].
const POLL: Duration = Duration::from_millis(10);
/// Window used to prove that something does NOT happen. Absence can only be
/// observed over time; this is the one place the tests wait on the clock.
pub const QUIET_WINDOW: Duration = Duration::from_millis(400);
/// Number of UDP workers every test server starts.
pub const WORKERS: usize = 2;

// ---------------------------------------------------------------------------
// Polling and scenario helpers
// ---------------------------------------------------------------------------

/// Poll `cond` until it holds, or panic with `what` after [`DEADLINE`].
pub async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(POLL).await;
    }
}

/// Run a whole scenario under a hard timeout so a hang fails the test
/// instead of stalling the suite.
pub async fn within<T>(name: &str, scenario: impl Future<Output = T>) -> T {
    timeout(SCENARIO_TIMEOUT, scenario)
        .await
        .unwrap_or_else(|_| panic!("scenario '{name}' exceeded {SCENARIO_TIMEOUT:?}"))
}

/// Server config for tests: loopback only, ephemeral ports, fast RTCP.
pub fn loopback_config() -> ServerConfig {
    ServerConfig {
        bind_ip: "127.0.0.1".parse().expect("literal IP"),
        port: 0,
        workers: WORKERS,
        stats_interval_ms: 0,
        rtcp_interval_ms: 200,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Offers and answers
// ---------------------------------------------------------------------------

/// Media kind of an m-section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Audio,
    Video,
}

/// One m-section of a client offer.
#[derive(Debug, Clone)]
pub struct MLine {
    pub mid: String,
    pub kind: MediaKind,
    pub direction: &'static str,
    pub pt: u8,
    pub ssrc: Option<u32>,
}

impl MLine {
    /// Payload type a publisher uses for audio (Opus).
    pub const PUBLISH_AUDIO_PT: u8 = 111;
    /// Payload type a publisher uses for video (VP8).
    pub const PUBLISH_VIDEO_PT: u8 = 96;
    /// Payload type a subscriber negotiates for audio: differs from the
    /// publisher's so the PT rewrite is observable.
    pub const SUBSCRIBE_AUDIO_PT: u8 = 109;
    /// Payload type a subscriber negotiates for video.
    pub const SUBSCRIBE_VIDEO_PT: u8 = 100;

    fn new(mid: &str, kind: MediaKind, direction: &'static str, pt: u8, ssrc: Option<u32>) -> Self {
        Self {
            mid: mid.into(),
            kind,
            direction,
            pt,
            ssrc,
        }
    }

    pub fn publish_audio(mid: &str, ssrc: u32) -> Self {
        Self::new(
            mid,
            MediaKind::Audio,
            "sendonly",
            Self::PUBLISH_AUDIO_PT,
            Some(ssrc),
        )
    }

    pub fn publish_video(mid: &str, ssrc: u32) -> Self {
        Self::new(
            mid,
            MediaKind::Video,
            "sendonly",
            Self::PUBLISH_VIDEO_PT,
            Some(ssrc),
        )
    }

    pub fn subscribe_audio(mid: &str) -> Self {
        Self::new(
            mid,
            MediaKind::Audio,
            "recvonly",
            Self::SUBSCRIBE_AUDIO_PT,
            None,
        )
    }

    pub fn subscribe_video(mid: &str) -> Self {
        Self::new(
            mid,
            MediaKind::Video,
            "recvonly",
            Self::SUBSCRIBE_VIDEO_PT,
            None,
        )
    }

    /// The same m-section, no longer sending or receiving (unpublish).
    pub fn stopped(mut self) -> Self {
        self.direction = "inactive";
        self.ssrc = None;
        self
    }

    /// Track id the server assigns to this m-section of `peer`.
    pub fn track_id(peer: &str, mid: &str) -> String {
        format!("{peer}:{mid}")
    }
}

/// Parsed facts of a server answer a client needs to connect.
#[derive(Debug, Clone)]
pub struct AnswerInfo {
    pub sdp: SessionDescription,
    pub ice_ufrag: String,
    pub ice_pwd: String,
    pub fingerprint: [u8; 32],
    pub server: SocketAddr,
}

impl AnswerInfo {
    /// Parse an answer produced by `RtcServer::negotiate`.
    pub fn parse(answer: &str) -> Self {
        let sdp = SessionDescription::parse(answer).expect("answer is valid SDP");
        let first = sdp.media.first().expect("answer has an m-section");
        let attr = |k: &str| {
            first
                .attr(k)
                .unwrap_or_else(|| panic!("answer lacks a={k}"))
        };
        let server = Candidate::parse(attr("candidate"))
            .expect("answer candidate parses")
            .address;
        Self {
            ice_ufrag: attr("ice-ufrag").to_string(),
            ice_pwd: attr("ice-pwd").to_string(),
            fingerprint: parse_fingerprint(attr("fingerprint")).expect("answer fingerprint"),
            server,
            sdp,
        }
    }

    /// SSRC the server announced for the subscriber m-section `mid`.
    pub fn ssrc_for_mid(&self, mid: &str) -> Option<u32> {
        let m = self.sdp.media.iter().find(|m| m.mid() == Some(mid))?;
        m.attrs("ssrc")
            .find_map(|v| v.split(' ').next()?.parse().ok())
    }
}

// ---------------------------------------------------------------------------
// Decrypted inbox
// ---------------------------------------------------------------------------

/// A received, decrypted RTP packet.
#[derive(Debug, Clone)]
pub struct RtpRx {
    pub ssrc: u32,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub payload: Vec<u8>,
}

/// A received sender report.
#[derive(Debug, Clone, Copy)]
pub struct SenderReportRx {
    pub ssrc: u32,
    pub rtp_timestamp: u32,
}

/// A received feedback message (PLI, FIR, NACK).
#[derive(Debug, Clone, Copy)]
pub struct FeedbackRx {
    pub kind: RtcpType,
    pub fmt: u8,
    pub sender_ssrc: u32,
    pub media_ssrc: u32,
}

/// Everything a client has received and decrypted so far.
#[derive(Debug, Default)]
pub struct Inbox {
    pub rtp: Vec<RtpRx>,
    pub sender_reports: Vec<SenderReportRx>,
    pub receiver_reports: Vec<ReportBlock>,
    pub feedback: Vec<FeedbackRx>,
    /// Packets that failed SRTP/SRTCP authentication on this side.
    pub undecryptable: usize,
}

impl Inbox {
    /// One-line description for failure messages: RTP packets per SSRC with
    /// their sequence range, plus the RTCP and error counts.
    pub fn summary(&self) -> String {
        let mut per_ssrc: Vec<(u32, usize, u16, u16)> = Vec::new();
        for p in &self.rtp {
            match per_ssrc.iter_mut().find(|e| e.0 == p.ssrc) {
                Some(e) => {
                    e.1 += 1;
                    e.3 = p.sequence;
                }
                None => per_ssrc.push((p.ssrc, 1, p.sequence, p.sequence)),
            }
        }
        format!(
            "rtp (ssrc, count, first seq, last seq) = {per_ssrc:?}, sr={}, rr={}, feedback={}, undecryptable={}",
            self.sender_reports.len(),
            self.receiver_reports.len(),
            self.feedback.len(),
            self.undecryptable
        )
    }

    /// RTP packets received on `ssrc`, in arrival order.
    pub fn rtp_on(&self, ssrc: u32) -> Vec<&RtpRx> {
        self.rtp.iter().filter(|p| p.ssrc == ssrc).collect()
    }

    /// Picture-loss/full-intra requests received about `media_ssrc`.
    pub fn keyframe_requests_for(&self, media_ssrc: u32) -> Vec<&FeedbackRx> {
        self.feedback
            .iter()
            .filter(|f| {
                f.kind == RtcpType::PayloadFeedback
                    && (f.fmt == 1 || f.fmt == 4)
                    && f.media_ssrc == media_ssrc
            })
            .collect()
    }
}

/// Assert `packets` carry strictly consecutive sequence numbers (wrapping).
pub fn assert_consecutive(label: &str, packets: &[&RtpRx]) {
    for pair in packets.windows(2) {
        assert_eq!(
            pair[1].sequence,
            pair[0].sequence.wrapping_add(1),
            "{label}: sequence numbers must be continuous ({} then {})",
            pair[0].sequence,
            pair[1].sequence
        );
    }
}

// ---------------------------------------------------------------------------
// Media source
// ---------------------------------------------------------------------------

/// A scripted RTP sender: one SSRC with its own sequence and timestamp.
#[derive(Debug, Clone)]
pub struct MediaSource {
    pub ssrc: u32,
    pub payload_type: u8,
    pub next_sequence: u16,
    pub next_timestamp: u32,
    pub timestamp_step: u32,
    pub label: &'static str,
}

impl MediaSource {
    pub fn audio(ssrc: u32) -> Self {
        Self {
            ssrc,
            payload_type: MLine::PUBLISH_AUDIO_PT,
            next_sequence: 1,
            next_timestamp: 960,
            timestamp_step: 960,
            label: "opus",
        }
    }

    pub fn video(ssrc: u32) -> Self {
        Self {
            ssrc,
            payload_type: MLine::PUBLISH_VIDEO_PT,
            next_sequence: 1,
            next_timestamp: 3000,
            timestamp_step: 3000,
            label: "vp8",
        }
    }

    /// Start at `sequence` (e.g. to exercise a fresh stream after republish).
    pub fn starting_at(mut self, sequence: u16, timestamp: u32) -> Self {
        self.next_sequence = sequence;
        self.next_timestamp = timestamp;
        self
    }

    /// Payload bytes of the packet with sequence number `sequence`.
    pub fn payload_for(&self, sequence: u16) -> Vec<u8> {
        format!("{}-{}-{sequence}", self.label, self.ssrc).into_bytes()
    }

    /// Build the next plaintext RTP packet and advance the counters.
    pub fn next_packet(&mut self) -> Vec<u8> {
        let packet = RtpHeader {
            marker: false,
            payload_type: self.payload_type,
            sequence: self.next_sequence,
            timestamp: self.next_timestamp,
            ssrc: self.ssrc,
            csrc_count: 0,
            has_extension: false,
            padding: false,
            header_len: 12,
        }
        .write(&self.payload_for(self.next_sequence));
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.next_timestamp = self.next_timestamp.wrapping_add(self.timestamp_step);
        packet
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// A scripted browser endpoint talking to the server over real UDP + DTLS.
pub struct Client {
    pub name: String,
    pub ufrag: String,
    pub pwd: String,
    pub identity: DtlsIdentity,
    pub socket: Arc<UdpSocket>,
    pub inbox: Inbox,
    /// SSRC this client puts in RTCP it originates.
    pub rtcp_ssrc: u32,
    pub server: Option<SocketAddr>,
    media_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    stun_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    dtls_rx: Option<mpsc::Receiver<Vec<u8>>>,
    srtp_in: Option<SrtpContext>,
    srtp_out: Option<SrtpContext>,
    dtls: Option<HandshakeResult>,
    demux: JoinHandle<()>,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.demux.abort();
    }
}

impl Client {
    /// Bind a socket on `127.0.0.1:0` and start the RFC 7983 demultiplexer.
    pub async fn new(name: &str) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind client"));
        let (dtls_tx, dtls_rx) = mpsc::channel(256);
        let (media_tx, media_rx) = mpsc::unbounded_channel();
        let (stun_tx, stun_rx) = mpsc::unbounded_channel();
        let demux = tokio::spawn(demultiplex(socket.clone(), dtls_tx, media_tx, stun_tx));
        let tag = name
            .bytes()
            .fold(0x5EED_u32, |a, b| a.wrapping_mul(31) ^ u32::from(b));
        Self {
            name: name.into(),
            ufrag: format!("{name}Ufr"),
            pwd: format!("{name}-password-0123456789"),
            identity: DtlsIdentity::generate().expect("client certificate"),
            socket,
            inbox: Inbox::default(),
            rtcp_ssrc: 0xC000_0000 | (tag & 0x00FF_FFFF),
            server: None,
            media_rx,
            stun_rx,
            dtls_rx: Some(dtls_rx),
            srtp_in: None,
            srtp_out: None,
            dtls: None,
            demux,
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().expect("client local addr")
    }

    /// Build an offer for `lines` with this client's ICE and DTLS identity.
    pub fn offer(&self, lines: &[MLine]) -> String {
        build_offer(
            &self.name,
            &self.ufrag,
            &self.pwd,
            &self.identity.fingerprint_sdp(),
            lines,
        )
    }

    /// ICE check (controlling, nominating) then the pinned DTLS handshake.
    pub async fn connect(&mut self, answer: &AnswerInfo) {
        let check = self.binding_request(answer, 1, true);
        self.socket
            .send_to(&check, answer.server)
            .await
            .expect("send ICE check");
        let raw = timeout(DEADLINE, self.stun_rx.recv())
            .await
            .expect("ICE check answered in time")
            .expect("demux alive");
        let response = Message::decode(&raw).expect("STUN response decodes");
        assert_eq!(response.class, Class::Success, "ICE check must succeed");
        response
            .verify_integrity(answer.ice_pwd.as_bytes())
            .expect("server signs with its ICE password");
        assert_eq!(response.xor_mapped_address(), Some(self.local_addr()));

        let conn = Arc::new(PacketConn::new(
            self.dtls_rx.take().expect("connect is called once"),
            self.socket.clone(),
            Arc::new(RwLock::new(answer.server)),
        ));
        let result = handshake(conn, &self.identity, answer.fingerprint, true, DEADLINE)
            .await
            .expect("DTLS client handshake");
        self.srtp_in = Some(SrtpContext::new(&result.remote_keys));
        self.srtp_out = Some(SrtpContext::new(&result.local_keys));
        self.dtls = Some(result);
        self.server = Some(answer.server);
    }

    /// A signed binding request addressed to `answer`'s server credentials.
    pub fn binding_request(&self, answer: &AnswerInfo, txid: u8, nominate: bool) -> Vec<u8> {
        self.binding_request_signed_with(answer, txid, nominate, answer.ice_pwd.as_bytes())
    }

    /// Same as [`Client::binding_request`] but signed with the wrong password:
    /// right ufrag, valid fingerprint, failing MESSAGE-INTEGRITY.
    pub fn forged_binding_request(&self, answer: &AnswerInfo, txid: u8) -> Vec<u8> {
        self.binding_request_signed_with(answer, txid, true, b"not-the-server-password")
    }

    fn binding_request_signed_with(
        &self,
        answer: &AnswerInfo,
        txid: u8,
        nominate: bool,
        password: &[u8],
    ) -> Vec<u8> {
        let mut builder = MessageBuilder::new(Class::Request, Method::Binding, [txid; 12])
            .username(&format!("{}:{}", answer.ice_ufrag, self.ufrag))
            .priority(2_130_706_431)
            .ice_controlling(7);
        if nominate {
            builder = builder.use_candidate();
        }
        builder.integrity(password).fingerprint().build()
    }

    /// Encrypt `rtp` and send it to the server.
    pub async fn send_rtp(&mut self, rtp: &[u8]) -> Vec<u8> {
        let mut wire = rtp.to_vec();
        self.srtp_out
            .as_mut()
            .expect("connected")
            .protect_rtp(&mut wire)
            .expect("protect RTP");
        self.send_wire(&wire).await;
        wire
    }

    /// Generate the next packet of `source`, protect and send it; returns the
    /// SRTP bytes (useful for replay tests).
    pub async fn send_media(&mut self, source: &mut MediaSource) -> Vec<u8> {
        let packet = source.next_packet();
        self.send_rtp(&packet).await
    }

    /// Send already-protected bytes to the server unchanged.
    pub async fn send_wire(&self, wire: &[u8]) {
        let server = self.server.expect("connected");
        self.socket
            .send_to(wire, server)
            .await
            .expect("send to server");
    }

    /// Send a sender report for `ssrc` carrying `rtp_timestamp`.
    pub async fn send_sender_report(&mut self, ssrc: u32, rtp_timestamp: u32) {
        let mut sr = vec![0x80, 200, 0, 6];
        sr.extend_from_slice(&ssrc.to_be_bytes());
        sr.extend_from_slice(&[0x83, 0xAA, 0x7E, 0x80, 0, 0, 0, 0]); // NTP
        sr.extend_from_slice(&rtp_timestamp.to_be_bytes());
        sr.extend_from_slice(&[0; 8]); // packet and octet counts
        self.srtp_out
            .as_mut()
            .expect("connected")
            .protect_rtcp(&mut sr)
            .expect("protect SR");
        self.send_wire(&sr).await;
    }

    /// Ask for a keyframe of `media_ssrc` (the SSRC the server announced).
    pub async fn send_pli(&mut self, media_ssrc: u32) {
        let mut pli = build_pli(self.rtcp_ssrc, media_ssrc);
        self.srtp_out
            .as_mut()
            .expect("connected")
            .protect_rtcp(&mut pli)
            .expect("protect PLI");
        self.send_wire(&pli).await;
    }

    /// Receive and decrypt everything already queued, without waiting.
    pub fn drain(&mut self) {
        while let Ok(packet) = self.media_rx.try_recv() {
            self.ingest(packet);
        }
    }

    /// Receive until `done(&inbox)` holds; panics with `what` after
    /// [`DEADLINE`].
    pub async fn wait_until(&mut self, what: &str, mut done: impl FnMut(&Inbox) -> bool) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            self.drain();
            if done(&self.inbox) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "{}: timed out waiting for: {what} ({})",
                self.name,
                self.inbox.summary()
            );
            match timeout(
                remaining.min(Duration::from_millis(50)),
                self.media_rx.recv(),
            )
            .await
            {
                Ok(Some(packet)) => self.ingest(packet),
                Ok(None) => panic!("{}: demultiplexer stopped", self.name),
                Err(_) => {}
            }
        }
    }

    /// Keep receiving for `window` (to prove that nothing more arrives).
    pub async fn listen_for(&mut self, window: Duration) {
        let end = Instant::now() + window;
        loop {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if let Ok(Some(packet)) = timeout(remaining, self.media_rx.recv()).await {
                self.ingest(packet);
            }
        }
        self.drain();
    }

    fn ingest(&mut self, mut packet: Vec<u8>) {
        let Some(srtp) = self.srtp_in.as_mut() else {
            return;
        };
        let rtcp = is_rtcp(&packet);
        let decrypted = if rtcp {
            srtp.unprotect_rtcp(&mut packet)
        } else {
            srtp.unprotect_rtp(&mut packet)
        };
        if decrypted.is_err() {
            self.inbox.undecryptable += 1;
        } else if rtcp {
            self.ingest_rtcp(&packet);
        } else {
            self.ingest_rtp(&packet);
        }
    }

    fn ingest_rtp(&mut self, packet: &[u8]) {
        let Ok(h) = RtpHeader::parse(packet) else {
            self.inbox.undecryptable += 1;
            return;
        };
        self.inbox.rtp.push(RtpRx {
            ssrc: h.ssrc,
            payload_type: h.payload_type,
            sequence: h.sequence,
            timestamp: h.timestamp,
            payload: packet[h.header_len..].to_vec(),
        });
    }

    fn ingest_rtcp(&mut self, compound: &[u8]) {
        for pkt in RtcpIter::new(compound).flatten() {
            let sender_ssrc = pkt.sender_ssrc().unwrap_or(0);
            match pkt.kind {
                RtcpType::SenderReport => {
                    if let Some(ts) = pkt.raw.get(16..20) {
                        self.inbox.sender_reports.push(SenderReportRx {
                            ssrc: sender_ssrc,
                            rtp_timestamp: u32::from_be_bytes([ts[0], ts[1], ts[2], ts[3]]),
                        });
                    }
                }
                RtcpType::ReceiverReport => {
                    for i in 0..usize::from(pkt.fmt) {
                        let start = 8 + i * 24;
                        if let Some(block) = pkt.raw.get(start..start + 24) {
                            if let Ok(b) = ReportBlock::parse(block) {
                                self.inbox.receiver_reports.push(b);
                            }
                        }
                    }
                }
                RtcpType::PayloadFeedback | RtcpType::TransportFeedback => {
                    self.inbox.feedback.push(FeedbackRx {
                        kind: pkt.kind,
                        fmt: pkt.fmt,
                        sender_ssrc,
                        media_ssrc: pkt.media_ssrc().unwrap_or(0),
                    });
                }
                _ => {}
            }
        }
    }

    /// Close the DTLS association and stop the demultiplexer, so the
    /// client's tasks and socket are released (leak tests need this).
    pub async fn close(mut self) {
        if let Some(result) = self.dtls.take() {
            // Best effort: the server may already be gone.
            let _ = timeout(Duration::from_secs(2), result.conn.close()).await;
        }
        self.demux.abort();
        let _ = (&mut self.demux).await;
    }
}

/// Client-side RFC 7983 demultiplexer: STUN, DTLS and SRTP/SRTCP.
async fn demultiplex(
    socket: Arc<UdpSocket>,
    dtls: mpsc::Sender<Vec<u8>>,
    media: mpsc::UnboundedSender<Vec<u8>>,
    stun: mpsc::UnboundedSender<Vec<u8>>,
) {
    let mut buf = vec![0u8; 2048];
    while let Ok((n, _)) = socket.recv_from(&mut buf).await {
        let packet = buf[..n].to_vec();
        match packet[0] {
            0..=3 => {
                let _ = stun.send(packet);
            }
            20..=63 => {
                // A closed DTLS side (after `close`) just drops records.
                let _ = dtls.send(packet).await;
            }
            128..=191 => {
                let _ = media.send(packet);
            }
            _ => {}
        }
    }
}

/// Build a BUNDLEd offer with one m-section per entry of `lines`.
pub fn build_offer(
    name: &str,
    ufrag: &str,
    pwd: &str,
    fingerprint: &str,
    lines: &[MLine],
) -> String {
    let mids: Vec<&str> = lines.iter().map(|l| l.mid.as_str()).collect();
    let mut sdp = format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE {}\r\n",
        mids.join(" ")
    );
    for line in lines {
        let (kind, rtpmap) = match line.kind {
            MediaKind::Audio => ("audio", "opus/48000/2"),
            MediaKind::Video => ("video", "VP8/90000"),
        };
        let pt = line.pt;
        sdp.push_str(&format!(
            "m={kind} 9 UDP/TLS/RTP/SAVPF {pt}\r\nc=IN IP4 0.0.0.0\r\n\
             a=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\na=fingerprint:{fingerprint}\r\n\
             a=setup:actpass\r\na=mid:{mid}\r\na={dir}\r\na=rtcp-mux\r\na=rtpmap:{pt} {rtpmap}\r\n",
            mid = line.mid,
            dir = line.direction,
        ));
        if line.kind == MediaKind::Video {
            sdp.push_str(&format!(
                "a=rtcp-fb:{pt} nack\r\na=rtcp-fb:{pt} nack pli\r\n"
            ));
        }
        if let Some(ssrc) = line.ssrc {
            sdp.push_str(&format!(
                "a=msid:{name}-stream {name}-track{mid}\r\na=ssrc:{ssrc} cname:{name}\r\n",
                mid = line.mid
            ));
        }
    }
    sdp
}

// ---------------------------------------------------------------------------
// Peer = client + server session
// ---------------------------------------------------------------------------

/// A connected participant: its client, its server session and the last
/// answer it received.
pub struct Peer {
    pub name: String,
    pub room: String,
    pub session_id: String,
    pub client: Client,
    pub answer: AnswerInfo,
}

impl Peer {
    /// SSRC the server announced for this peer's subscriber m-section `mid`.
    pub fn pooled_ssrc(&self, mid: &str) -> u32 {
        self.answer
            .ssrc_for_mid(mid)
            .unwrap_or_else(|| panic!("{}: no announced SSRC for mid {mid}", self.name))
    }

    /// Track id this peer publishes on `mid`.
    pub fn track_id(&self, mid: &str) -> String {
        MLine::track_id(&self.name, mid)
    }

    /// Send a renegotiation offer and adopt the answer. Errors (unknown
    /// track, malformed offer) are returned for the failure-path tests.
    pub fn renegotiate(
        &mut self,
        server: &RtcServer,
        lines: &[MLine],
        subscriptions: &[(&str, &str)],
    ) -> rtcstack_core::Result<NegotiateResult> {
        let offer = self.client.offer(lines);
        let result =
            server.negotiate(&self.session_id, &offer, &subscription_map(subscriptions))?;
        self.answer = AnswerInfo::parse(&result.answer);
        Ok(result)
    }

    /// Close the session on the server, then release the client.
    pub async fn leave(self, server: &RtcServer) {
        server
            .close_session(&self.session_id)
            .await
            .expect("close session");
        self.client.close().await;
    }
}

pub fn subscription_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(mid, track)| ((*mid).to_string(), (*track).to_string()))
        .collect()
}

/// Create a session, negotiate, connect (ICE + DTLS) and wait until the
/// server reports it connected.
pub async fn join_peer(
    server: &RtcServer,
    room: &str,
    name: &str,
    lines: &[MLine],
    subscriptions: &[(&str, &str)],
) -> Peer {
    let mut client = Client::new(name).await;
    let session_id = server.create_session(room, name).expect("create session");
    let offer = client.offer(lines);
    let result = server
        .negotiate(&session_id, &offer, &subscription_map(subscriptions))
        .expect("negotiate");
    let answer = AnswerInfo::parse(&result.answer);
    client.connect(&answer).await;
    eventually("server reports the session connected", || {
        server
            .session_snapshot(&session_id)
            .is_ok_and(|s| s.state == ConnectionState::Connected)
    })
    .await;
    Peer {
        name: name.into(),
        room: room.into(),
        session_id,
        client,
        answer,
    }
}

// ---------------------------------------------------------------------------
// Server wrapper, events and health checks
// ---------------------------------------------------------------------------

/// Collects the server's event stream in a background task so tests can
/// assert on completeness and order after the fact.
pub struct EventLog {
    events: Arc<Mutex<Vec<ServerEvent>>>,
    task: JoinHandle<()>,
}

impl EventLog {
    pub fn spawn(server: &RtcServer) -> Self {
        let events = Arc::new(Mutex::new(Vec::new()));
        let (sink, server) = (events.clone(), server.clone());
        let task = tokio::spawn(async move {
            while let Some(event) = server.next_event().await {
                sink.lock().expect("event sink").push(event);
            }
        });
        Self { events, task }
    }

    pub fn snapshot(&self) -> Vec<ServerEvent> {
        self.events.lock().expect("event sink").clone()
    }

    /// Wait until `pred` holds over the events seen so far.
    pub async fn wait_for(&self, what: &str, pred: impl Fn(&[ServerEvent]) -> bool) {
        eventually(what, || pred(&self.events.lock().expect("event sink"))).await;
    }

    /// Wait until the stream ended (the server shut down and drained).
    pub async fn wait_ended(&self) {
        eventually("event stream ends after shutdown", || {
            self.task.is_finished()
        })
        .await;
    }
}

impl Drop for EventLog {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A started server plus its event log. On drop (also when a test fails) the
/// server is shut down in the background and the log task stops.
pub struct TestServer {
    pub server: RtcServer,
    pub events: EventLog,
    pub config: ServerConfig,
}

impl std::ops::Deref for TestServer {
    type Target = RtcServer;

    fn deref(&self) -> &RtcServer {
        &self.server
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let server = self.server.clone();
            runtime.spawn(async move { server.shutdown().await });
        }
    }
}

impl TestServer {
    pub async fn start() -> Self {
        Self::start_with(loopback_config()).await
    }

    pub async fn start_with(config: ServerConfig) -> Self {
        let server = RtcServer::start(config.clone())
            .await
            .expect("server starts");
        let events = EventLog::spawn(&server);
        Self {
            server,
            events,
            config,
        }
    }

    /// Wait for `session_id` to be reported in `state`.
    pub async fn wait_state(&self, session_id: &str, state: ConnectionState) {
        let id = session_id.to_string();
        self.events
            .wait_for(&format!("session {id} reaches {state:?}"), move |evs| {
                evs.iter().any(|e| {
                    matches!(e,
                    ServerEvent::SessionState { session_id, state: s, .. }
                        if *session_id == id && *s == state)
                })
            })
            .await;
    }

    /// Shut down and verify the invariants every scenario must end with:
    /// the stream ended, the events are well formed, nothing was dropped or
    /// left behind, and no task panicked.
    pub async fn finish(&self) -> Vec<ServerEvent> {
        self.server.shutdown().await;
        self.events.wait_ended().await;
        let events = self.events.snapshot();
        assert_events_well_formed(&events);
        assert_registry_empty(&self.server);
        assert_healthy(&self.server, self.config.worker_count());
        events
    }
}

/// No panics, no degradation, no poisoned locks, no dropped events, and all
/// receive workers alive.
pub fn assert_healthy(server: &RtcServer, expected_workers: usize) {
    let stats = server.transport_stats();
    assert_eq!(stats.task_panics, 0, "task panics: {stats:?}");
    assert_eq!(stats.session_panics, 0, "session panics: {stats:?}");
    assert_eq!(stats.pre_auth_panics, 0, "pre-auth panics: {stats:?}");
    assert_eq!(stats.lock_poisoned, 0, "poisoned locks: {stats:?}");
    assert!(!stats.degraded, "server degraded: {stats:?}");
    assert_eq!(stats.events_dropped, 0, "events dropped: {stats:?}");
    assert_eq!(stats.recv_errors, 0, "UDP receive errors: {stats:?}");
    assert_eq!(
        stats.recv_workers_alive, expected_workers as u64,
        "every receive worker alive: {stats:?}"
    );
}

/// Every internal table is empty.
pub fn assert_registry_empty(server: &RtcServer) {
    let sizes = server.registry_sizes();
    assert_eq!(
        (
            sizes.sessions,
            sizes.by_ufrag,
            sizes.by_addr,
            sizes.router_sessions
        ),
        (0, 0, 0, 0),
        "registry must be empty: {sizes:?}"
    );
}

/// Pull whatever events are queued right now, without waiting.
pub async fn drain_events(server: &RtcServer) -> Vec<ServerEvent> {
    let mut events = Vec::new();
    while let Ok(Some(event)) = timeout(Duration::ZERO, server.next_event()).await {
        events.push(event);
    }
    events
}

fn state_rank(state: ConnectionState) -> u8 {
    match state {
        ConnectionState::New => 0,
        ConnectionState::Checking => 1,
        ConnectionState::Connecting => 2,
        ConnectionState::Connected => 3,
        ConnectionState::Failed => 4,
        ConnectionState::Closed => 5,
    }
}

/// States `session_id` went through, in order, with the close reason.
pub fn session_states(
    events: &[ServerEvent],
    session_id: &str,
) -> Vec<(ConnectionState, Option<CloseReason>)> {
    events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::SessionState {
                session_id: id,
                state,
                reason,
                ..
            } if id == session_id => Some((*state, *reason)),
            _ => None,
        })
        .collect()
}

/// Structural invariants of a complete event stream:
/// * per session: starts with `New`, states never go backwards, exactly one
///   `Closed` (with a reason) and nothing after it;
/// * per track: published before removed, never published twice without a
///   removal between, and removed before its publisher's `Closed`.
pub fn assert_events_well_formed(events: &[ServerEvent]) {
    let mut closed: HashMap<&str, usize> = HashMap::new();
    let mut last_rank: HashMap<&str, u8> = HashMap::new();
    let mut live_tracks: HashMap<(&str, &str), usize> = HashMap::new();
    for (i, event) in events.iter().enumerate() {
        match event {
            ServerEvent::SessionState {
                session_id,
                state,
                reason,
                ..
            } => {
                let id = session_id.as_str();
                assert!(
                    !closed.contains_key(id),
                    "event after Closed for session {id} at {i}"
                );
                let rank = state_rank(*state);
                match last_rank.insert(id, rank) {
                    None => assert_eq!(*state, ConnectionState::New, "first state of {id}"),
                    Some(prev) => assert!(rank >= prev, "state of {id} went backwards at {i}"),
                }
                if *state == ConnectionState::Closed {
                    assert!(reason.is_some(), "Closed without a reason for {id}");
                    closed.insert(id, i);
                }
            }
            ServerEvent::TrackPublished { track } => {
                let key = (track.room.as_str(), track.track_id.as_str());
                let live = live_tracks.entry(key).or_default();
                assert_eq!(*live, 0, "track {key:?} published twice");
                *live = 1;
            }
            ServerEvent::TrackRemoved { track } => {
                let key = (track.room.as_str(), track.track_id.as_str());
                let live = live_tracks.entry(key).or_default();
                assert_eq!(*live, 1, "track {key:?} removed without being published");
                *live = 0;
                let publisher = track.publisher.to_string();
                assert!(
                    !closed.contains_key(publisher.as_str()),
                    "track {} removed after its publisher closed",
                    track.track_id
                );
            }
            ServerEvent::Stats { .. } => {}
        }
    }
    for (id, rank) in last_rank {
        assert_eq!(
            rank,
            state_rank(ConnectionState::Closed),
            "session {id} never closed"
        );
    }
    assert!(
        live_tracks.values().all(|live| *live == 0),
        "a published track was never removed: {live_tracks:?}"
    );
}
