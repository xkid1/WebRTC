//! Server configuration: [`ServerConfig`] (camelCase JSON, safe defaults) and
//! its validation, run by `RtcServer::start`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::utils::error::{Error, Result};

/// Upper bound for any millisecond timeout (one day).
pub const MAX_TIMEOUT_MS: u64 = 86_400_000;
/// Upper bound for the number of UDP workers.
pub const MAX_WORKERS: usize = 256;
/// Upper bound for `max_sessions`.
pub const MAX_SESSIONS_LIMIT: usize = 1_000_000;

/// Server configuration. All fields have safe defaults; JSON keys are camelCase.
/// [`ServerConfig::validate`] runs in `RtcServer::start`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServerConfig {
    /// Address to bind UDP sockets on.
    pub bind_ip: IpAddr,
    /// First port; worker `i` binds `port + i`. 0 = ephemeral ports.
    pub port: u16,
    /// Number of UDP workers. 0 = number of CPUs (at most [`MAX_WORKERS`]).
    pub workers: usize,
    /// Public IPs to advertise (required when binding 0.0.0.0 or behind 1:1 NAT).
    pub announced_ips: Vec<IpAddr>,
    /// Optional STUN server to discover a server-reflexive candidate.
    pub stun_server: Option<SocketAddr>,
    /// Time allowed for the startup STUN lookup of each worker (they run in
    /// parallel). A failure is logged and the worker keeps its host candidates.
    pub stun_gather_timeout_ms: u64,
    /// Maximum concurrent sessions.
    pub max_sessions: usize,
    /// Maximum sessions per room.
    pub max_participants_per_room: usize,
    /// Maximum tracks one session may publish.
    pub max_tracks_per_participant: usize,
    /// RFC 7675 consent freshness timeout, tracked per remote address.
    pub consent_timeout_ms: u64,
    /// Time allowed from session creation to DTLS connected.
    pub connect_timeout_ms: u64,
    /// Time allowed for the DTLS handshake itself.
    pub dtls_handshake_timeout_ms: u64,
    /// Interval of `stats` events (0 disables).
    pub stats_interval_ms: u64,
    /// RTCP receiver report interval.
    pub rtcp_interval_ms: u64,
    /// STUN responses per second allowed to one source IP (burst = 1 s).
    pub stun_rate_per_ip: u32,
    /// STUN responses per second allowed to one session (burst = 1 s).
    pub stun_rate_per_session: u32,
    /// Preferred audio codecs, most preferred first.
    pub audio_codecs: Vec<String>,
    /// Preferred video codecs, most preferred first.
    pub video_codecs: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
            workers: 0,
            announced_ips: Vec::new(),
            stun_server: None,
            stun_gather_timeout_ms: 5_000,
            max_sessions: 10_000,
            max_participants_per_room: 100,
            max_tracks_per_participant: 8,
            consent_timeout_ms: 30_000,
            connect_timeout_ms: 20_000,
            dtls_handshake_timeout_ms: 10_000,
            stats_interval_ms: 5_000,
            rtcp_interval_ms: 1_000,
            stun_rate_per_ip: 500,
            stun_rate_per_session: 50,
            audio_codecs: vec!["opus".into()],
            video_codecs: vec!["VP8".into(), "H264".into(), "VP9".into(), "AV1".into()],
        }
    }
}

impl ServerConfig {
    /// Number of UDP workers to start.
    pub fn worker_count(&self) -> usize {
        if self.workers > 0 {
            self.workers
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(MAX_WORKERS)
        }
    }

    /// Reject configurations that would misbehave at runtime: zero or absurd
    /// timeouts (each is capped at [`MAX_TIMEOUT_MS`], so derived deadlines
    /// such as `connect_timeout_ms * 3` cannot overflow), unbounded workers
    /// and port-range overflow. Returns [`Error::Malformed`].
    pub fn validate(&self) -> Result<()> {
        if self.workers > MAX_WORKERS {
            return Err(bad(format!("workers must be at most {MAX_WORKERS}")));
        }
        let workers = self.worker_count();
        if self.port != 0 && usize::from(self.port) + workers - 1 > usize::from(u16::MAX) {
            return Err(bad("port + workers exceeds 65535".into()));
        }
        for (name, value) in [
            ("stunGatherTimeoutMs", self.stun_gather_timeout_ms),
            ("consentTimeoutMs", self.consent_timeout_ms),
            ("connectTimeoutMs", self.connect_timeout_ms),
            ("dtlsHandshakeTimeoutMs", self.dtls_handshake_timeout_ms),
            ("rtcpIntervalMs", self.rtcp_interval_ms),
        ] {
            if value == 0 || value > MAX_TIMEOUT_MS {
                return Err(bad(format!("{name} must be 1..={MAX_TIMEOUT_MS}")));
            }
        }
        if self.stats_interval_ms > MAX_TIMEOUT_MS {
            return Err(bad(format!(
                "statsIntervalMs must be at most {MAX_TIMEOUT_MS}"
            )));
        }
        if self.max_sessions == 0 || self.max_sessions > MAX_SESSIONS_LIMIT {
            return Err(bad(format!("maxSessions must be 1..={MAX_SESSIONS_LIMIT}")));
        }
        if self.max_participants_per_room == 0 || self.max_tracks_per_participant == 0 {
            return Err(bad(
                "maxParticipantsPerRoom and maxTracksPerParticipant must be at least 1".into(),
            ));
        }
        if self.stun_rate_per_ip == 0 || self.stun_rate_per_session == 0 {
            return Err(bad("STUN rate limits must be at least 1 per second".into()));
        }
        Ok(())
    }

    /// Deadline after which a session that never connected is abandoned.
    pub(super) fn abandon_timeout_ms(&self) -> u64 {
        self.connect_timeout_ms.saturating_mul(3)
    }
}

fn bad(msg: String) -> Error {
    Error::Malformed(format!("invalid server config: {msg}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        ServerConfig::default().validate().unwrap();
    }

    #[test]
    fn rejects_zero_and_absurd_values() {
        let bad_configs = [
            ServerConfig {
                consent_timeout_ms: 0,
                ..Default::default()
            },
            ServerConfig {
                connect_timeout_ms: MAX_TIMEOUT_MS + 1,
                ..Default::default()
            },
            ServerConfig {
                workers: MAX_WORKERS + 1,
                ..Default::default()
            },
            ServerConfig {
                port: 65_535,
                workers: 2,
                ..Default::default()
            },
            ServerConfig {
                max_sessions: 0,
                ..Default::default()
            },
            ServerConfig {
                stun_rate_per_ip: 0,
                ..Default::default()
            },
        ];
        for c in bad_configs {
            assert!(c.validate().is_err(), "{c:?}");
        }
    }

    #[test]
    fn abandon_timeout_saturates() {
        let c = ServerConfig {
            connect_timeout_ms: u64::MAX,
            ..Default::default()
        };
        assert_eq!(c.abandon_timeout_ms(), u64::MAX);
    }
}
