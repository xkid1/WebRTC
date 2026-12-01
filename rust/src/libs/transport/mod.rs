//! Media server runtime: UDP workers, RFC 7983 demultiplexing, per-session
//! ICE-lite → DTLS → SRTP pipeline, forwarding, RTCP and lifecycle.
//!
//! Scaling model: `workers` UDP sockets (one per core by default), each with
//! its own receive task on a multi-threaded tokio runtime. Sessions are
//! pinned to one worker (its port is the session's only candidate). State is
//! sharded per session behind short-lived locks; the forwarding table is a
//! read-mostly `RwLock`.
//!
//! # Layout
//!
//! * `server`: [`RtcServer`] public API and startup/shutdown.
//! * `lifecycle`: session creation, close, events.
//! * `negotiate`: offer/answer handling.
//! * `ingress` / `egress` / `tick`: receive path, send path, timers.
//! * `path`, `limiter`, `resequence`, `outbound`, `rewrite`, `identifiers`,
//!   `queue`: sans-IO building blocks with their own unit tests.

mod config;
mod dtls_task;
mod egress;
mod events;
mod identifiers;
mod ingress;
mod lifecycle;
mod limiter;
mod locks;
mod negotiate;
mod outbound;
mod path;
mod queue;
mod resequence;
mod rewrite;
mod server;
mod session;
mod stats;
mod stun;
mod supervise;
mod tick;

#[cfg(test)]
mod tests;

pub use config::{ServerConfig, MAX_SESSIONS_LIMIT, MAX_TIMEOUT_MS, MAX_WORKERS};
pub use events::{NegotiateResult, ServerEvent, SessionSnapshot};
#[cfg(any(test, feature = "test-support"))]
pub use server::RegistrySizes;
pub use server::RtcServer;
pub use stats::TransportCounters;
