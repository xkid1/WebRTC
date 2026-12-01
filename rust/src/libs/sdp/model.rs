use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

use crate::utils::error::{malformed, Error, Result};

const MAX_SDP_BYTES: usize = 256 * 1024;
const MAX_MEDIA_SECTIONS: usize = 256;
/// Maximum payload formats on one `m=` line. Bounds `codecs()` work.
pub const MAX_FORMATS_PER_MEDIA: usize = 64;
/// Maximum `a=` lines in the session section or in one media section.
pub const MAX_ATTRIBUTES_PER_SECTION: usize = 512;
/// Maximum distinct SSRCs announced with `a=ssrc:` in one section.
pub const MAX_SSRCS_PER_MEDIA: usize = 64;
/// Maximum length of mid / msid identifiers / cname values.
pub const MAX_IDENTIFIER_LEN: usize = 64;
/// Highest dynamic RTP payload type (7 bits).
pub const MAX_PAYLOAD_TYPE: u8 = 127;
/// Highest channel count accepted from an `a=rtpmap` line.
pub const MAX_CHANNELS: u8 = 8;
/// Largest RTP clock rate accepted from an `a=rtpmap` line. Anything larger
/// (or zero) is nonsense and would overflow RTP timestamp / jitter math.
pub const MAX_CLOCK_RATE: u32 = 192_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribute {
    pub key: String,
    pub value: Option<String>,
}

impl Attribute {
    pub fn new(key: &str, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: Some(value.into()),
        }
    }
    pub fn flag(key: &str) -> Self {
        Self {
            key: key.into(),
            value: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    pub username: String,
    pub session_id: String,
    pub session_version: u64,
    pub address: String,
}

impl Default for Origin {
    fn default() -> Self {
        Self {
            username: "-".into(),
            session_id: "0".into(),
            session_version: 2,
            address: "127.0.0.1".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::SendRecv => "sendrecv",
            Direction::SendOnly => "sendonly",
            Direction::RecvOnly => "recvonly",
            Direction::Inactive => "inactive",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "sendrecv" => Direction::SendRecv,
            "sendonly" => Direction::SendOnly,
            "recvonly" => Direction::RecvOnly,
            "inactive" => Direction::Inactive,
            _ => return None,
        })
    }
    /// Direction the answerer uses in response to this offered direction.
    pub fn reverse(self) -> Self {
        match self {
            Direction::SendOnly => Direction::RecvOnly,
            Direction::RecvOnly => Direction::SendOnly,
            d => d,
        }
    }
    pub fn sends(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::SendOnly)
    }
    pub fn receives(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::RecvOnly)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Codec {
    pub payload_type: u8,
    pub name: String,
    pub clock_rate: u32,
    pub channels: Option<u8>,
    pub fmtp: Option<String>,
    pub rtcp_fb: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsrcInfo {
    pub ssrc: u32,
    pub cname: Option<String>,
    pub msid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDescription {
    pub kind: String,
    pub port: u16,
    pub protocol: String,
    pub formats: Vec<String>,
    pub connection: Option<String>,
    pub attributes: Vec<Attribute>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDescription {
    pub origin: Origin,
    pub session_name: String,
    pub connection: Option<String>,
    pub attributes: Vec<Attribute>,
    pub media: Vec<MediaDescription>,
}

fn find<'a>(attrs: &'a [Attribute], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.key == key)
        .map(|a| a.value.as_deref().unwrap_or(""))
}

fn find_all<'a>(attrs: &'a [Attribute], key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    attrs
        .iter()
        .filter(move |a| a.key == key)
        .filter_map(|a| a.value.as_deref())
}

impl MediaDescription {
    pub fn attr(&self, key: &str) -> Option<&str> {
        find(&self.attributes, key)
    }
    pub fn attrs<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        find_all(&self.attributes, key)
    }
    pub fn has(&self, key: &str) -> bool {
        self.attributes.iter().any(|a| a.key == key)
    }
    pub fn mid(&self) -> Option<&str> {
        self.attr("mid")
    }
    pub fn direction(&self) -> Direction {
        self.attributes
            .iter()
            .find_map(|a| Direction::parse(&a.key))
            .unwrap_or(Direction::SendRecv)
    }
    pub fn is_rejected(&self) -> bool {
        self.port == 0 && !self.has("bundle-only")
    }

    /// Codecs in preference order (order of the m= line formats). Codecs
    /// whose rtpmap clock rate is missing, 0 or above [`MAX_CLOCK_RATE`] are
    /// skipped. Runs in O(formats + attributes).
    pub fn codecs(&self) -> Vec<Codec> {
        let mut rtpmaps: HashMap<u8, &str> = HashMap::new();
        let mut fmtps: HashMap<u8, &str> = HashMap::new();
        // (attribute index, feedback) so per-PT and wildcard entries keep SDP order.
        let mut feedback: HashMap<u8, Vec<(usize, &str)>> = HashMap::new();
        let mut wildcard_feedback: Vec<(usize, &str)> = Vec::new();
        for (idx, a) in self.attributes.iter().enumerate() {
            let Some((pt_text, rest)) = a.value.as_deref().and_then(|v| v.split_once(' ')) else {
                continue;
            };
            match a.key.as_str() {
                "rtpmap" | "fmtp" => {
                    let Ok(pt) = pt_text.parse::<u8>() else {
                        continue;
                    };
                    let map = if a.key == "rtpmap" {
                        &mut rtpmaps
                    } else {
                        &mut fmtps
                    };
                    map.entry(pt).or_insert(rest);
                }
                "rtcp-fb" if pt_text == "*" => wildcard_feedback.push((idx, rest)),
                "rtcp-fb" => {
                    if let Ok(pt) = pt_text.parse::<u8>() {
                        feedback.entry(pt).or_default().push((idx, rest));
                    }
                }
                _ => {}
            }
        }

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for fmt in &self.formats {
            // 128..=223 is unusable: 192..=223 collides with RTCP under rtcp-mux.
            let Some(pt) = fmt.parse::<u8>().ok().filter(|p| *p <= MAX_PAYLOAD_TYPE) else {
                continue;
            };
            if !seen.insert(pt) {
                continue;
            }
            let Some(map) = rtpmaps.get(&pt) else {
                continue;
            };
            let mut parts = map.split('/');
            let name = parts.next().unwrap_or_default().to_string();
            let Some(clock_rate) = parts
                .next()
                .and_then(|c| c.parse::<u32>().ok())
                .filter(|c| (1..=MAX_CLOCK_RATE).contains(c))
            else {
                continue;
            };
            let channels = match parts.next() {
                None => None,
                Some(c) => match c.parse::<u8>() {
                    Ok(n) if (1..=MAX_CHANNELS).contains(&n) => Some(n),
                    _ => continue,
                },
            };
            let mut fb: Vec<(usize, &str)> = feedback.get(&pt).cloned().unwrap_or_default();
            fb.extend_from_slice(&wildcard_feedback);
            fb.sort_by_key(|(idx, _)| *idx);
            out.push(Codec {
                payload_type: pt,
                name,
                clock_rate,
                channels,
                fmtp: fmtps.get(&pt).map(|v| (*v).to_string()),
                rtcp_fb: fb.into_iter().map(|(_, v)| v.to_string()).collect(),
            });
        }
        out
    }

    /// Signalled SSRCs (`a=ssrc:`), grouped by SSRC. O(attributes).
    pub fn ssrcs(&self) -> Vec<SsrcInfo> {
        let mut out: Vec<SsrcInfo> = Vec::new();
        let mut index: HashMap<u32, usize> = HashMap::new();
        for v in self.attrs("ssrc") {
            let (id, rest) = v.split_once(' ').unwrap_or((v, ""));
            let Ok(ssrc) = id.parse::<u32>() else {
                continue;
            };
            let idx = *index.entry(ssrc).or_insert(out.len());
            if idx == out.len() {
                out.push(SsrcInfo {
                    ssrc,
                    cname: None,
                    msid: None,
                });
            }
            let Some(info) = out.get_mut(idx) else {
                continue;
            };
            if let Some(c) = rest.strip_prefix("cname:") {
                info.cname = Some(c.to_string());
            } else if let Some(m) = rest.strip_prefix("msid:") {
                info.msid = Some(m.to_string());
            }
        }
        // RTX/FEC SSRCs are listed in ssrc-group; keep only primaries.
        let secondaries: HashSet<u32> = self
            .attrs("ssrc-group")
            .filter_map(|g| g.strip_prefix("FID ").or_else(|| g.strip_prefix("FEC-FR ")))
            .filter_map(|g| g.split(' ').nth(1)?.parse().ok())
            .collect();
        out.retain(|s| !secondaries.contains(&s.ssrc));
        out
    }
}

/// RFC 4566 `token-char`; also the charset of RFC 5888 mids and RFC 8830
/// msid identifiers.
fn is_token_char(c: char) -> bool {
    matches!(c, '\x21' | '\x23'..='\x27' | '\x2A' | '\x2B' | '\x2D' | '\x2E' | '\x30'..='\x39' | '\x41'..='\x5A' | '\x5E'..='\x7E')
}

fn check_identifier(
    what: &str,
    value: &str,
    max_len: usize,
    allowed: impl Fn(char) -> bool,
) -> Result<()> {
    if value.is_empty() || value.len() > max_len || !value.chars().all(allowed) {
        return Err(malformed(format!(
            "SDP: {what} must be 1..={max_len} allowed characters"
        )));
    }
    Ok(())
}

/// mid, msid stream id and msid track id: RFC 4566 tokens, 1..=64 chars.
/// These values are echoed into other peers' answers, so they must never
/// carry separators or control characters.
pub(crate) fn check_token(what: &str, value: &str) -> Result<()> {
    check_identifier(what, value, MAX_IDENTIFIER_LEN, is_token_char).map_err(|_| {
        malformed(format!(
            "SDP: {what} must be 1..={MAX_IDENTIFIER_LEN} RFC 4566 token characters \
             (no whitespace, quotes or any of , / : ; < = > ? @ [ \\ ] ( ))"
        ))
    })
}

/// CNAME: any visible ASCII without whitespace. Wider than a token because
/// Chrome's random CNAMEs use the base64 alphabet (`/`, `+`).
pub(crate) fn check_cname(value: &str) -> Result<()> {
    check_identifier("cname", value, MAX_IDENTIFIER_LEN, |c| c.is_ascii_graphic())
}

/// `<stream-id> [<track-id>]` (a=msid value or the tail of `a=ssrc:N msid:`).
pub(crate) fn check_msid(value: &str) -> Result<()> {
    // A single trailing space is removed by `normalize_msid_value` at parse time.
    let mut parts = value.split(' ');
    check_token("msid stream id", parts.next().unwrap_or(""))?;
    if let Some(track) = parts.next() {
        check_token("msid track id", track)?;
    }
    if parts.next().is_some() {
        return Err(malformed("SDP: msid has too many fields"));
    }
    Ok(())
}

/// Drop the single trailing space some stacks put after an msid track id, so
/// downstream parsing of the stored value never sees an empty third field.
fn normalize_msid_value(a: &mut Attribute) {
    let is_msid = a.key == "msid"
        || (a.key == "ssrc" && a.value.as_deref().is_some_and(|v| v.contains(" msid:")));
    if let (true, Some(v)) = (is_msid, a.value.as_mut()) {
        if v.ends_with(' ') {
            v.pop();
        }
    }
}

/// Validate attributes whose values are re-emitted to other peers. Returns
/// the SSRC for `a=ssrc:` lines so the caller can bound distinct SSRCs.
fn check_attribute(a: &Attribute) -> Result<Option<u32>> {
    let value = a.value.as_deref().unwrap_or("");
    match a.key.as_str() {
        "mid" => check_token("mid", value).map(|()| None),
        "msid" => check_msid(value).map(|()| None),
        "ssrc" => {
            let (id, rest) = value.split_once(' ').unwrap_or((value, ""));
            let ssrc = id
                .parse::<u32>()
                .map_err(|_| malformed("SDP: bad a=ssrc id"))?;
            if let Some(c) = rest.strip_prefix("cname:") {
                check_cname(c)?;
            } else if let Some(m) = rest.strip_prefix("msid:") {
                check_msid(m)?;
            }
            Ok(Some(ssrc))
        }
        _ => Ok(None),
    }
}

impl SessionDescription {
    pub fn attr(&self, key: &str) -> Option<&str> {
        find(&self.attributes, key)
    }

    /// Look up an attribute on the media section, falling back to session level.
    pub fn media_or_session<'a>(&'a self, m: &'a MediaDescription, key: &str) -> Option<&'a str> {
        m.attr(key).or_else(|| self.attr(key))
    }

    /// The BUNDLE tag: first mid of the first `a=group:BUNDLE` line.
    pub fn bundle_tag_mid(&self) -> Option<String> {
        self.bundle_mids().into_iter().next()
    }

    /// Transport-level attribute (`ice-ufrag`, `ice-pwd`, `fingerprint`,
    /// `setup`) for a media section: its own value, else the session-level
    /// one, else - for a section inside the BUNDLE group - the one on the
    /// bundle-tag section (RFC 8843 §7.1: `a=bundle-only` sections may omit them).
    pub fn transport_attr<'a>(&'a self, m: &'a MediaDescription, key: &str) -> Option<&'a str> {
        if let Some(v) = self.media_or_session(m, key) {
            return Some(v);
        }
        let bundle = self.bundle_mids();
        let mid = m.mid()?;
        if !bundle.iter().any(|b| b == mid) {
            return None;
        }
        let tag = bundle.first()?;
        self.media
            .iter()
            .find(|t| t.mid() == Some(tag.as_str()))
            .and_then(|t| t.attr(key))
    }

    pub fn bundle_mids(&self) -> Vec<String> {
        self.attributes
            .iter()
            .filter(|a| a.key == "group")
            .filter_map(|a| a.value.as_deref()?.strip_prefix("BUNDLE "))
            .flat_map(|g| g.split(' ').map(str::to_string))
            .collect()
    }

    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_SDP_BYTES {
            return Err(malformed("SDP too large"));
        }
        let mut sd = SessionDescription {
            origin: Origin::default(),
            session_name: "-".into(),
            connection: None,
            attributes: Vec::new(),
            media: Vec::new(),
        };
        let mut saw_version = false;
        // Distinct SSRCs seen in the current section (reset at each m=).
        let mut section_ssrcs: HashSet<u32> = HashSet::new();
        // Mids seen so far and whether the current section already has one.
        let mut mids: HashSet<String> = HashSet::new();
        let mut section_has_mid = false;
        for (lineno, line) in text.lines().enumerate() {
            // `lines()` already strips one CRLF/LF terminator, so any control
            // character left (a lone CR, NUL, ...) is line injection.
            if line.chars().any(char::is_control) {
                return Err(malformed(format!(
                    "SDP line {}: control character",
                    lineno.saturating_add(1)
                )));
            }
            if line.is_empty() {
                continue;
            }
            let (t, v) = line
                .split_once('=')
                .filter(|(t, _)| t.len() == 1)
                .ok_or_else(|| {
                    malformed(format!(
                        "SDP line {}: expected <type>=<value>",
                        lineno.saturating_add(1)
                    ))
                })?;
            match t {
                "v" => {
                    if v != "0" {
                        return Err(malformed("SDP version must be 0"));
                    }
                    saw_version = true;
                }
                "o" => {
                    let p: Vec<&str> = v.split(' ').collect();
                    // <username> <sess-id> <sess-version> <nettype> <addrtype> <address>
                    let [username, session_id, version, _, _, address] = p.as_slice() else {
                        return Err(malformed("bad o= line"));
                    };
                    sd.origin = Origin {
                        username: (*username).into(),
                        session_id: (*session_id).into(),
                        session_version: version
                            .parse()
                            .map_err(|_| malformed("bad session version"))?,
                        address: (*address).into(),
                    };
                }
                "s" => sd.session_name = v.into(),
                "c" => match sd.media.last_mut() {
                    Some(m) => m.connection = Some(v.into()),
                    None => sd.connection = Some(v.into()),
                },
                "m" => {
                    if sd.media.len() >= MAX_MEDIA_SECTIONS {
                        return Err(malformed("too many m= sections"));
                    }
                    let p: Vec<&str> = v.split(' ').collect();
                    // <media> <port>[/<n>] <proto> <fmt> ...
                    let [kind, port_text, protocol, formats @ ..] = p.as_slice() else {
                        return Err(malformed("bad m= line"));
                    };
                    if formats.len() > MAX_FORMATS_PER_MEDIA {
                        return Err(Error::Limit("too many formats on m= line".into()));
                    }
                    section_ssrcs.clear();
                    section_has_mid = false;
                    let port = port_text
                        .split('/')
                        .next()
                        .unwrap_or("0")
                        .parse()
                        .map_err(|_| malformed("bad m= port"))?;
                    sd.media.push(MediaDescription {
                        kind: (*kind).into(),
                        port,
                        protocol: (*protocol).into(),
                        formats: formats.iter().map(|s| s.to_string()).collect(),
                        connection: None,
                        attributes: Vec::new(),
                    });
                }
                "a" => {
                    let mut a = match v.split_once(':') {
                        Some((k, val)) => Attribute {
                            key: k.into(),
                            value: Some(val.into()),
                        },
                        None => Attribute::flag(v),
                    };
                    normalize_msid_value(&mut a);
                    if a.key == "mid" && !sd.media.is_empty() {
                        let mid = a.value.clone().unwrap_or_default();
                        if section_has_mid || !mids.insert(mid) {
                            return Err(malformed("SDP: duplicate a=mid"));
                        }
                        section_has_mid = true;
                    }
                    if let Some(ssrc) = check_attribute(&a)? {
                        section_ssrcs.insert(ssrc);
                        if section_ssrcs.len() > MAX_SSRCS_PER_MEDIA {
                            return Err(Error::Limit("too many SSRCs in section".into()));
                        }
                    }
                    let target = match sd.media.last_mut() {
                        Some(m) => &mut m.attributes,
                        None => &mut sd.attributes,
                    };
                    if target.len() >= MAX_ATTRIBUTES_PER_SECTION {
                        return Err(Error::Limit("too many attributes in section".into()));
                    }
                    target.push(a);
                }
                // t=, b=, i=, u=, e=, p=, z=, k= are accepted and ignored.
                _ => {}
            }
        }
        if !saw_version {
            return Err(malformed("missing v= line"));
        }
        Ok(sd)
    }

    pub fn serialize(&self) -> String {
        let mut s = String::with_capacity(2048);
        let o = &self.origin;
        let addr_type = if o.address.parse::<Ipv6Addr>().is_ok() {
            "IP6"
        } else {
            "IP4"
        };
        let _ = write!(
            s,
            "v=0\r\no={} {} {} IN {} {}\r\ns={}\r\n",
            o.username, o.session_id, o.session_version, addr_type, o.address, self.session_name
        );
        if let Some(c) = &self.connection {
            let _ = write!(s, "c={c}\r\n");
        }
        s.push_str("t=0 0\r\n");
        write_attrs(&mut s, &self.attributes);
        for m in &self.media {
            let _ = write!(
                s,
                "m={} {} {} {}\r\n",
                m.kind,
                m.port,
                m.protocol,
                m.formats.join(" ")
            );
            if let Some(c) = &m.connection {
                let _ = write!(s, "c={c}\r\n");
            }
            write_attrs(&mut s, &m.attributes);
        }
        s
    }
}

fn write_attrs(s: &mut String, attrs: &[Attribute]) {
    for a in attrs {
        match &a.value {
            Some(v) => {
                let _ = write!(s, "a={}:{}\r\n", a.key, v);
            }
            None => {
                let _ = write!(s, "a={}\r\n", a.key);
            }
        }
    }
}
