//! Language bindings. Each binding is a thin shim: parse arguments, call the
//! library, map errors to `"<CODE>: <message>"` strings that the TypeScript
//! layer turns into typed `RtcError`s.

#[cfg(feature = "napi")]
// `#[napi]` skips export registration in test builds, leaving the functions
// unreferenced there.
#[cfg_attr(test, allow(dead_code))]
mod napi;
#[cfg(feature = "wasm")]
mod wasm;
