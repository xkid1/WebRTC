# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- SFrame (TypeScript `SframeSender`/`SframeReceiver`, the wasm core and the Rust core): a
  sender can no longer be created with a `(kid, key)` pair that another sender already
  used. A second sender with the same pair would restart its counter at 0 and reuse
  AES-GCM nonces.
  - The wasm core and the TypeScript layer now refuse such a sender with `ERR_STATE`.
  - The TypeScript layer remembers the last 4096 pairs used in each JS realm. This is a
    best-effort check: every sender still needs a fresh kid and key.
  - `FrameCryptoState` keeps a single sender and rotates it when a new key arrives.
    Re-sending the current `(kid, key)` does nothing.
- SFrame base keys must be at least 16 bytes. Shorter keys throw `ERR_MALFORMED`.
- `SframeSender.rotate(kid, key)` (new) requires a kid greater than the current one, so a
  rotation can never bring back an earlier `(kid, key)`.
- The TypeScript `SframeReceiver` now protects against replays the same way the Rust core
  does:
  - Installing the same key again keeps its replay window. Before, it reset the window, so
    a replayed key message could make old frames decryptable again.
  - A key that is replaced, evicted or removed has its replay window kept for the last 256
    such keys. Installing that key again restores its window.
  - A replay check now also runs after decryption, so two concurrent decrypts of the same
    frame cannot both be accepted.
- `E2eeKeyManager.rotate()` no longer wraps the kid back to 0 after 2^32 - 1. It throws
  `ERR_LIMIT` instead.
- Browser wasm core (`loadWasmCore`): if the module's `rtc_alloc` returns null, the loader
  now throws `RtcError('ERR_LIMIT')` before writing anything to wasm memory. Before this
  fix it copied the input to linear address 0, which corrupted module state.
- Browser wasm core: input sizes are checked before any wasm memory is allocated, and
  strings are checked before they are encoded. Oversize input throws `ERR_LIMIT`. The caps
  are:
  - SDP for `parseSdp`: 256 KiB of UTF-8, the same limit as the Rust parser.
  - SDP model JSON for `serializeSdp`: 1 MiB.
  - ICE candidates for `parseCandidate`: 4 KiB.
  - SFrame frames: 4 MiB, plus 33 bytes of SFrame overhead for `decrypt`.
  - SFrame keys: 1 KiB.
- Browser wasm core: `createSframeSender` and `createSframeReceiver` now throw when the
  module returns handle 0. Before this fix they returned an object that failed on every
  call. The error code comes from the module's error line (`ERR_MALFORMED`, `ERR_STATE` or
  `ERR_LIMIT`). If that line is empty or not in the `ERR_<CODE>: <detail>` form, the
  loader throws `ERR_LIMIT` with a fixed message.
- Browser wasm core: a freed SFrame sender or receiver now throws `ERR_CLOSED` instead of
  using its handle id. Freed ids can be reused by other objects, so the old behaviour
  could act on an unrelated object.
- Browser wasm core: error text from the module is limited to printable ASCII. It is cut
  so the whole text, including the module's `ERR_<CODE>: ` prefix and a trailing `...`, is
  at most 256 characters before it goes into an `RtcError`. Some module errors include
  text that came from a peer.
- Browser wasm core: after the module traps (`WebAssembly.RuntimeError`), the instance is
  retired.
  - Every later call throws `ERR_STATE`.
  - The loader stops calling into the trapped module: no `rtc_free` for input buffers and
    no `rtc_handle_free` for handles.
  - `free()` never throws. If `rtc_handle_free` itself traps, the handle is marked freed
    and the instance is retired.
- Rust wasm bindings (`rust/src/bindings/wasm.rs`):
  - On every handle-0 return, `rtc_sframe_sender_new` and `rtc_sframe_receiver_new` wipe
    the previous result and write a fresh `ERR_<CODE>: <detail>` line. The loader relies
    on this.
  - `rtc_handle_free` clears the result buffer.
  - `rtc_sframe_sender_new` returns 0 for a key shorter than 16 bytes, for a `(kid, key)`
    it has already seen, and when its handle table or used-pair record is full.

### Added

- `SframeSender.rotate(kid, key)`, `SframeSender.usesKey(kid, key)` and the
  `SFRAME_MIN_KEY_BYTES` constant.
- `WasmSframeSender` and `WasmSframeReceiver` types, exported from the browser entry.

### Changed

- **Breaking:** SFrame APIs now enforce key rules they did not enforce before. This
  affects the TypeScript `SframeSender.create`, `SframeSender.rotate` (new),
  `SframeReceiver.setKey`, `FrameCryptoState`/`FrameCryptor` sender keys, and the wasm
  `createSframeSender` and `setKey`.
  - Keys shorter than 16 bytes throw `ERR_MALFORMED`.
  - Reusing a `(kid, key)` for a second sender throws `ERR_STATE`.
  - Sender keys passed to `FrameCryptoState` must use a kid greater than the previous one.
  - Kids outside `0 ..= 2^64 - 1` (TypeScript) or `0 ..= 2^32 - 1` (wasm) throw
    `ERR_MALFORMED`.
- **Breaking:** `SframeReceiver` no longer throws `ERR_LIMIT` when a 257th kid is
  installed. It evicts the least recently used key instead.
- **Breaking:** `SframeSender.kid` and `SframeSender.key` are now read-only getters. The
  value changes after `rotate()`.
- **Breaking:** the browser wasm core now rejects inputs it used to pass through:
  - Input above the caps listed under Security throws `ERR_LIMIT`.
  - An SFrame `kid` or `clearPrefix` that is not an integer from 0 to 2^32 - 1 throws
    `ERR_MALFORMED`. Before this change such values were silently truncated to 32 bits.
  - Byte input that is not a `Uint8Array` throws `ERR_MALFORMED`. For example, passing an
    `ArrayBuffer` such as an encoded frame's `data` used to become an empty frame without
    any error.
  - String input that is not a string throws `ERR_MALFORMED`.
  - `serializeSdp` throws `ERR_MALFORMED` if the model is not an object or cannot be
    converted to JSON (circular references, `BigInt`, or a `toJSON` that returns
    `undefined`).
- **Breaking:** `loadWasmCore` now always throws `RtcError`:
  - `ERR_UNSUPPORTED` for bytes that are not a valid wasm module, or a module missing
    `memory` or a required function;
  - `ERR_IO` when fetching fails.
- `free()` on wasm SFrame senders and receivers can now be called more than once safely.
  Handles are still not freed automatically; call `free()` when you are done with one.
  Callers own the key arrays they pass in and should zero them when they no longer need
  them.

[Unreleased]: https://github.com/xkid1/WebRTC/compare/vX.Y.Z...HEAD
