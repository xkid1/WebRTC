//! Answer generation for a selective forwarding unit acting as ICE-lite,
//! DTLS server (`a=setup:passive`) answerer.
//!
//! Design choices (documented so they can be changed deliberately):
//! * The server only acts as DTLS server. Offers with `a=setup:actpass` (or
//!   `active`) are answered `passive`; an offer with `a=setup:passive` needs
//!   the server to be the DTLS client and is rejected with
//!   [`Error::Unsupported`] (see [`SERVER_CAN_BE_DTLS_CLIENT`]).
//! * A subscriber m-section with no outbound track is answered `inactive`.
//! * All media is BUNDLEd on one transport, RTCP is muxed.
//! * No RTP header extensions are accepted, so demultiplexing is SSRC based
//!   and forwarded packets never carry a foreign MID.
//! * One codec per m-section, chosen from the caller's preference list, so
//!   the router only has to rewrite the payload type.
//! * Data channels (`m=application`) are rejected server-side; use the
//!   signaling channel or peer-to-peer data channels instead.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::model::{
    check_cname, check_token, Attribute, Codec, Direction, MediaDescription, Origin,
    SessionDescription,
};
use crate::utils::error::{Error, Result};

/// The only RTP transport profile the server answers with.
const ANSWER_PROTOCOL: &str = "UDP/TLS/RTP/SAVPF";

/// Whether the transport can run the DTLS handshake as client. It cannot:
/// `transport/server.rs` always calls `dtls::handshake(.., is_client = false, ..)`.
/// Flip this only together with that call site.
pub const SERVER_CAN_BE_DTLS_CLIENT: bool = false;

/// A track the server will send on a given mid (subscription).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundTrack {
    pub ssrc: u32,
    pub cname: String,
    pub stream_id: String,
    pub track_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerOptions {
    pub ice_ufrag: String,
    pub ice_pwd: String,
    /// `sha-256 AA:BB:...`
    pub fingerprint: String,
    /// Values of `a=candidate:` lines (without the `candidate:` prefix).
    pub candidates: Vec<String>,
    pub ice_lite: bool,
    /// Preferred codec names, most preferred first (case-insensitive).
    pub audio_codecs: Vec<String>,
    pub video_codecs: Vec<String>,
    /// mid -> track the server sends on that m-section.
    #[serde(default)]
    pub outbound: HashMap<String, OutboundTrack>,
    pub session_id: String,
}

impl Default for AnswerOptions {
    fn default() -> Self {
        Self {
            ice_ufrag: String::new(),
            ice_pwd: String::new(),
            fingerprint: String::new(),
            candidates: Vec::new(),
            ice_lite: true,
            audio_codecs: vec!["opus".into()],
            video_codecs: vec!["VP8".into(), "H264".into(), "VP9".into(), "AV1".into()],
            outbound: HashMap::new(),
            session_id: "1".into(),
        }
    }
}

/// What was agreed for one m-section; consumed by the router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiatedMedia {
    pub mid: String,
    pub kind: String,
    /// Direction from the server's point of view.
    pub direction: Direction,
    pub codec: Codec,
    /// SSRCs the remote announced it will send.
    pub remote_ssrcs: Vec<u32>,
    pub remote_msid: Option<String>,
}

const ALLOWED_FEEDBACK: &[&str] = &["nack", "nack pli", "ccm fir"];

fn choose_codec(m: &MediaDescription, prefs: &[String]) -> Option<Codec> {
    let offered = m.codecs();
    for pref in prefs {
        let mut candidates = offered.iter().filter(|c| c.name.eq_ignore_ascii_case(pref));
        // For H.264 prefer packetization-mode=1 (what every browser decodes).
        let pick = if pref.eq_ignore_ascii_case("H264") {
            let all: Vec<&Codec> = candidates.collect();
            all.iter()
                .find(|c| {
                    c.fmtp
                        .as_deref()
                        .is_some_and(|f| f.contains("packetization-mode=1"))
                })
                .or(all.first())
                .copied()
                .cloned()
        } else {
            candidates.next().cloned()
        };
        if let Some(mut c) = pick {
            c.rtcp_fb
                .retain(|fb| ALLOWED_FEEDBACK.contains(&fb.as_str()));
            return Some(c);
        }
    }
    None
}

/// Answer `a=setup` role for an offered one (RFC 5763 §5, RFC 4145 §4.1).
/// A missing attribute defaults to `active` per RFC 4145, i.e. we answer `passive`.
fn answer_setup(offered: Option<&str>) -> Result<&'static str> {
    match offered.unwrap_or("actpass") {
        "actpass" | "active" => Ok("passive"),
        "passive" if SERVER_CAN_BE_DTLS_CLIENT => Ok("active"),
        "passive" => Err(Error::Unsupported(
            "offer has a=setup:passive but the server cannot act as DTLS client; \
             offer actpass or active"
                .into(),
        )),
        other => Err(Error::Malformed(format!(
            "unsupported a=setup value {other:?}"
        ))),
    }
}

/// Direction the server uses: reverse of the offer, and never claim to send
/// when there is no outbound track to send.
fn answer_direction(offered: Direction, has_outbound: bool) -> Direction {
    let reversed = offered.reverse();
    match (reversed.sends() && !has_outbound, reversed.receives()) {
        (false, _) => reversed,
        (true, true) => Direction::RecvOnly,
        (true, false) => Direction::Inactive,
    }
}

fn rejected(m: &MediaDescription) -> MediaDescription {
    let mut attributes = Vec::new();
    if let Some(mid) = m.mid() {
        attributes.push(Attribute::new("mid", mid));
    }
    attributes.push(Attribute::flag("inactive"));
    MediaDescription {
        kind: m.kind.clone(),
        port: 0,
        protocol: m.protocol.clone(),
        formats: m.formats.iter().take(1).cloned().collect(),
        connection: Some("IN IP4 0.0.0.0".into()),
        attributes,
    }
}

/// Build an answer for a remote offer. Returns the answer and the
/// negotiated parameters of each accepted m-section.
pub fn build_answer(
    offer: &SessionDescription,
    opts: &AnswerOptions,
) -> Result<(SessionDescription, Vec<NegotiatedMedia>)> {
    if opts.ice_ufrag.len() < 4 || opts.ice_pwd.len() < 22 {
        return Err(Error::State(
            "ICE credentials too short (RFC 8445 §5.3)".into(),
        ));
    }
    // Values below are written into this answer; keep them injection-free
    // even when the caller did not build them through `SessionDescription::parse`.
    for t in opts.outbound.values() {
        check_token("outbound stream id", &t.stream_id)?;
        check_token("outbound track id", &t.track_id)?;
        check_cname(&t.cname)?;
    }
    // Defence in depth: these strings are written verbatim into the answer.
    let server_strings = [&opts.ice_ufrag, &opts.ice_pwd, &opts.fingerprint]
        .into_iter()
        .chain(&opts.candidates);
    for v in server_strings {
        if v.chars().any(char::is_control) {
            return Err(Error::State(
                "answer options contain control characters".into(),
            ));
        }
    }
    let mut seen_mids = HashSet::new();
    let mut media = Vec::with_capacity(offer.media.len());
    let mut negotiated = Vec::new();
    let mut bundle = Vec::new();
    let mut setup_role: Option<&'static str> = None;

    for m in &offer.media {
        let Some(mid) = m.mid().map(str::to_string) else {
            return Err(Error::Unsupported(
                "m-section without a=mid (JSEP requires it)".into(),
            ));
        };
        check_token("mid", &mid)?;
        if !seen_mids.insert(mid.clone()) {
            return Err(Error::Malformed("duplicate a=mid in offer".into()));
        }
        // `a=bundle-only` sections may inherit transport attributes (RFC 8843).
        if offer.transport_attr(m, "fingerprint").is_none()
            || offer.transport_attr(m, "ice-ufrag").is_none()
        {
            return Err(Error::Auth(
                "offer lacks DTLS fingerprint or ICE credentials".into(),
            ));
        }
        let prefs = match m.kind.as_str() {
            "audio" => &opts.audio_codecs,
            "video" => &opts.video_codecs,
            _ => {
                media.push(rejected(m));
                continue;
            }
        };
        let offered_dir = m.direction();
        // The answer is always plain UDP DTLS-SRTP; ICE-TCP is not implemented.
        let usable = !m.is_rejected() && m.protocol == ANSWER_PROTOCOL;
        let Some(codec) = usable.then(|| choose_codec(m, prefs)).flatten() else {
            media.push(rejected(m));
            continue;
        };
        let setup = answer_setup(offer.transport_attr(m, "setup"))?;
        if *setup_role.get_or_insert(setup) != setup {
            return Err(Error::Unsupported(
                "offer mixes a=setup roles inside one BUNDLE".into(),
            ));
        }
        let outbound = opts.outbound.get(&mid);
        let direction = answer_direction(offered_dir, outbound.is_some());

        let mut a = vec![
            Attribute::new("rtcp", "9 IN IP4 0.0.0.0"),
            Attribute::new("ice-ufrag", opts.ice_ufrag.clone()),
            Attribute::new("ice-pwd", opts.ice_pwd.clone()),
            Attribute::new("fingerprint", opts.fingerprint.clone()),
            Attribute::new("setup", setup),
            Attribute::new("mid", mid.clone()),
            Attribute::flag(direction.as_str()),
            Attribute::flag("rtcp-mux"),
        ];
        if m.has("rtcp-rsize") {
            a.push(Attribute::flag("rtcp-rsize"));
        }
        let pt = codec.payload_type;
        let mut rtpmap = format!("{pt} {}/{}", codec.name, codec.clock_rate);
        if let Some(ch) = codec.channels {
            rtpmap.push_str(&format!("/{ch}"));
        }
        a.push(Attribute::new("rtpmap", rtpmap));
        for fb in &codec.rtcp_fb {
            a.push(Attribute::new("rtcp-fb", format!("{pt} {fb}")));
        }
        if let Some(f) = &codec.fmtp {
            a.push(Attribute::new("fmtp", format!("{pt} {f}")));
        }
        if let (Some(t), true) = (outbound, direction.sends()) {
            a.push(Attribute::new(
                "msid",
                format!("{} {}", t.stream_id, t.track_id),
            ));
            a.push(Attribute::new(
                "ssrc",
                format!("{} cname:{}", t.ssrc, t.cname),
            ));
            a.push(Attribute::new(
                "ssrc",
                format!("{} msid:{} {}", t.ssrc, t.stream_id, t.track_id),
            ));
        }
        for c in &opts.candidates {
            a.push(Attribute::new("candidate", c.clone()));
        }
        a.push(Attribute::flag("end-of-candidates"));

        let ssrcs = m.ssrcs();
        negotiated.push(NegotiatedMedia {
            mid: mid.clone(),
            kind: m.kind.clone(),
            direction,
            remote_msid: m
                .attr("msid")
                .map(str::to_string)
                .or_else(|| ssrcs.first().and_then(|s| s.msid.clone())),
            remote_ssrcs: ssrcs.iter().map(|s| s.ssrc).collect(),
            codec,
        });
        bundle.push(mid);
        media.push(MediaDescription {
            kind: m.kind.clone(),
            port: 9,
            protocol: ANSWER_PROTOCOL.into(),
            formats: vec![pt.to_string()],
            connection: Some("IN IP4 0.0.0.0".into()),
            attributes: a,
        });
    }

    let mut attributes = Vec::new();
    if opts.ice_lite {
        attributes.push(Attribute::flag("ice-lite"));
    }
    if !bundle.is_empty() {
        attributes.push(Attribute::new(
            "group",
            format!("BUNDLE {}", bundle.join(" ")),
        ));
    }
    attributes.push(Attribute::new("msid-semantic", " WMS *"));

    let answer = SessionDescription {
        origin: Origin {
            session_id: opts.session_id.clone(),
            ..Origin::default()
        },
        session_name: "-".into(),
        connection: None,
        attributes,
        media,
    };
    Ok((answer, negotiated))
}
