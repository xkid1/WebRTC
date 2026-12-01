//! # rtcstack-core
//!
//! A modular WebRTC engine covering the whole pipeline:
//!
//! | Stage                              | Module                                  |
//! |------------------------------------|-----------------------------------------|
//! | Signaling                          | [`libs::signaling`], [`libs::sdp`]      |
//! | Media acquisition (server ingress) | [`libs::rtp`], [`libs::sfu`]            |
//! | NAT traversal / ICE gathering      | [`libs::ice`], [`libs::stun`]           |
//! | Connectivity checks + security     | [`libs::ice`], [`libs::dtls`]           |
//! | Real-time media & data             | [`libs::srtp`], [`libs::sfu`], [`libs::e2ee`] |
//! | Monitoring & termination           | [`libs::monitor`], [`libs::transport`]  |
//!
//! Pure protocol code is sans-IO so it compiles for `wasm32-unknown-unknown`.
//! IO (UDP sockets, timers, DTLS) lives behind the `native` feature.

#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations, rust_2018_idioms)]

pub mod libs;
pub mod utils;

#[cfg(any(feature = "napi", feature = "wasm"))]
mod bindings;

pub use utils::error::{Error, Result};
