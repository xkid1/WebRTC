# @xkid1/WebRTC

A WebRTC stack with a **Rust core** and a **zero-dependency TypeScript** package that runs in
**Node.js** (media server via N-API) and **browsers** (client, optional WebAssembly core).
One npm package, `@xkid1/webrtc` (see [`package/package.json`](package/package.json)), serves both
environments.

```text
┌──────────── Browser ────────────┐        ┌─────────────────── Node.js ───────────────────┐
│ SfuClient / MeshRoom / Peer     │  WS    │ SignalingServer (RFC 6455, zero-dep)          │
│ media.ts  (getUserMedia…)       │◄──────►│   auth · rate limit · validation · rooms      │
│ FrameCryptor (SFrame E2EE)      │        │ RtcServer (TS facade)                         │
│ RTCPeerConnection (native)      │  UDP   │   └─ N-API ─► Rust core (tokio, N workers)    │
│ optional: rtcstack.wasm         │◄══════►│        ICE-lite · DTLS-SRTP · SFU router      │
└─────────────────────────────────┘ SRTP   └───────────────────────────────────────────────┘
```

## Contents

- [@xkid1/WebRTC](#xkid1webrtc)
  - [Contents](#contents)
  - [Repository layout](#repository-layout)
  - [The pipeline, stage by stage](#the-pipeline-stage-by-stage)
  - [Prerequisites](#prerequisites)
    - [1. OS build tools](#1-os-build-tools)
    - [2. Rust](#2-rust)
    - [3. Node.js and Yarn](#3-nodejs-and-yarn)
  - [Build](#build)
    - [Rust core](#rust-core)
    - [Node native addon](#node-native-addon)
    - [WebAssembly core](#webassembly-core)
    - [TypeScript package](#typescript-package)
  - [Run the demo](#run-the-demo)
  - [Test](#test)
    - [Rust](#rust)
    - [TypeScript](#typescript)
  - [Pre-PR checklist (mirrors CI)](#pre-pr-checklist-mirrors-ci)
  - [Debugging](#debugging)
    - [Rust logs (`tracing`)](#rust-logs-tracing)
    - [Backtraces and debug builds](#backtraces-and-debug-builds)
    - [Miri (unsafe wasm FFI)](#miri-unsafe-wasm-ffi)
    - [Server counters and `degraded`](#server-counters-and-degraded)
    - [VS Code](#vs-code)
  - [Troubleshooting](#troubleshooting)
  - [Security model](#security-model)
  - [Scaling](#scaling)
  - [Status and known limitations](#status-and-known-limitations)
  - [License](#license)

## Repository layout

```text
rust/                     Core engine, crate `rtcstack-core` (crate root: src/mod.rs)
  src/libs/
    stun/        RFC 8489 codec, MESSAGE-INTEGRITY, FINGERPRINT     (RFC 5769 vectors)
    sdp/         RFC 8866 parser/serializer + ICE-lite answer builder
    ice/         candidates, RFC 8445 priorities, check lists, ICE-lite agent, srflx gathering
    dtls/        DTLS-SRTP handshake, certificate fingerprint pinning, key export
    srtp/        RFC 3711 AES-CM-128/HMAC-SHA1-80, ROC, replay window (RFC 3711 vectors)
    rtp/         RTP/RTCP parsing + RR/PLI builders
    e2ee/        SFrame (RFC 9605) + X25519 key agreement, safety numbers
    sfu/         rooms, publish/subscribe, forwarding table (sans-IO)
    monitor/     RFC 3550 receiver stats, counters, E-model quality score
    signaling/   JSEP state machine
    transport/   UDP workers, RFC 7983 demux, session lifecycle, events, server counters
  src/utils/helpers/  bounds-checked bytes, CRC-32, CSPRNG, NTP time
  src/bindings/       napi.rs (Node) · wasm.rs (raw C ABI for browsers)
  tests/pipeline.rs   end-to-end: 2 clients ↔ server over real UDP
package/                  npm package (pure TypeScript, no runtime deps)
  src/apps/browser/       SfuClient, MeshRoom, BrowserPeer, media, E2EE transforms, wasm loader
  src/apps/node/          RtcServer, SignalingServer, WebSocket server, native loader
  src/libs/               signaling protocol+client, e2ee, ice, stats (platform-neutral)
  src/utils/helpers/      emitter, errors, logger, bytes, timing, random
  src/types/              public types
  test/                   Vitest suites
  scripts/                build helpers (clean, alias rewrite, wasm copy, dist check)
  native/ · wasm/         build output for the Node addon and the wasm core (git-ignored binaries)
examples/                 runnable demo (server.mjs + browser/index.html)
.github/workflows/        CI (Rust checks; package on 3 OS × Node 22/24) and release
                          (8 native targets + wasm → npm + GitHub Packages)
```

## The pipeline, stage by stage

| Stage | Where | What happens |
| --- | --- | --- |
| **1. Signaling** | `libs/signaling` (TS), `SignalingServer`, `rust/libs/sdp`, `rust/libs/signaling` | JSON over WebSocket, every inbound message structurally validated. Client is always offerer, the SFU answers (no glare). P2P mode relays SDP/candidates with perfect negotiation. |
| **2. Media acquisition** | `apps/browser/media.ts` | `acquireMedia` / `acquireScreen` with presets, AEC/NS/AGC on, device enumeration, typed permission errors. |
| **3. NAT traversal & gathering** | `rust/libs/ice` | Host candidates from bind/announced IPs, server-reflexive via STUN (RFC 8489 retransmits). Clients get TURN via `iceServers` (`turnRestCredentials` helper). |
| **4. Connectivity & security handshake** | `rust/libs/ice/lite.rs`, `rust/libs/dtls` | ICE-lite answers checks (USERNAME + HMAC + FINGERPRINT verified, role enforced). DTLS 1.2 with **certificate pinned to the SDP fingerprint**, client certs required, extended master secret, SRTP keys exported. |
| **5. Real-time media & data** | `rust/libs/srtp`, `rust/libs/sfu`, `rust/libs/transport`, `libs/e2ee` | SRTP decrypt → route → PT rewrite → re-encrypt per subscriber. RTCP: PLI/FIR/NACK go upstream, SRs downstream, server sends RRs. **SFrame E2EE** encrypts frames before SRTP, so the SFU only sees ciphertext. Data channels: P2P (browser SCTP); server relays via signaling. |
| **6. Monitoring & termination** | `rust/libs/monitor`, `libs/stats` | Per-stream loss/jitter (RFC 3550), counters (auth failures, replays…), MOS score, `stats` events. Consent freshness (RFC 7675), connect timeouts, DTLS close_notify, typed close reasons. |

## Prerequisites

| Tool | Version | Why |
| --- | --- | --- |
| Rust (rustup) | stable; MSRV **1.88** (`rust-version` in `rust/Cargo.toml`) | the core, with `clippy` and `rustfmt` |
| C toolchain | any current one | `ring` (pulled in by `webrtc-dtls`) compiles C/assembly in native builds |
| Node.js | [`package/.nvmrc`](package/.nvmrc) (26) for development; CI tests only Node 22 and 24 | the TS package and the N-API addon |
| Yarn | 4 (`packageManager` in `package/package.json`), via Corepack | package manager (`nodeLinker: node-modules`) |

Optional:

| Tool | Needed for |
| --- | --- |
| `wasm32-unknown-unknown` target | building the browser wasm core |
| Rust 1.88 toolchain | the MSRV check |
| nightly toolchain with `miri` and `rust-src` | running the unsafe wasm FFI tests under Miri |

No system libraries (OpenSSL, pkg-config…) are needed. All crypto is pure Rust apart from `ring`'s bundled
C/assembly. The napi CLI (`@napi-rs/cli`) comes from `devDependencies`, so you don't install it globally.

### 1. OS build tools

```bash
# Debian / Ubuntu / WSL
sudo apt update && sudo apt install -y build-essential curl git

# Arch
sudo pacman -S --needed base-devel curl git

# macOS
xcode-select --install
```

On **Windows**, install Visual Studio Build Tools with the "Desktop development with C++" workload (MSVC +
Windows SDK). `rustup-init.exe` offers to do this for you.

### 2. Rust

```bash
# Linux / macOS / WSL (Windows: run rustup-init.exe from https://rustup.rs, or `winget install Rustlang.Rustup`)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

rustup toolchain install stable --component clippy,rustfmt

# Optional
rustup toolchain install 1.88                              # MSRV check
rustup toolchain install nightly --component miri,rust-src # Miri
rustup target add wasm32-unknown-unknown                   # browser wasm core
```

The repo has no `rust-toolchain.toml`, so `cargo` uses your default toolchain (stable).

### 3. Node.js and Yarn

```bash
cd package
nvm install          # reads package/.nvmrc (Windows: nvm-windows/fnm, install the same major version)
nvm use

# Node 25+ no longer bundles Corepack; this is harmless on older versions.
npm install -g corepack
corepack enable      # `yarn` now resolves to the version pinned in package.json

yarn install         # CI-style, lockfile must not change: yarn install --immutable
```

## Build

### Rust core

Run these from `rust/`. Add `--release` for an optimized build.

| Feature set | Command | What you get |
| --- | --- | --- |
| `native` (default) | `cargo build` | server runtime: tokio, UDP workers, DTLS |
| `napi` (implies `native`) | `cargo build --features napi` | Node addon code. Use `yarn build:native` to get a loadable `.node` file |
| `wasm` (host check) | `cargo build --no-default-features --features wasm` | sans-IO core with the raw C ABI, no tokio/IO/RNG |
| `wasm` (browser) | `cargo build --target wasm32-unknown-unknown --profile release-wasm --no-default-features --features wasm` | `target/wasm32-unknown-unknown/release-wasm/rtcstack_core.wasm` |
| `test-support` | nothing to run | test-only accessors. The self dev-dependency in `Cargo.toml` enables them for tests automatically |

Profiles:

- `release`: LTO, `codegen-units = 1`, symbols stripped, `panic = "unwind"` and `overflow-checks = true`.
  A panic (or an arithmetic overflow) inside the Node addon becomes a thrown JS error or a rejected promise,
  not a crashed process.
- `release-wasm`: inherits `release`, `opt-level = "z"`, `panic = "abort"` (wasm32 can't unwind).

API docs: `cargo doc --no-deps --open`.

### Node native addon

From `package/`:

```bash
yarn build:native          # release → native/webrtc.<platform>.node (+ native/index.d.ts)
yarn build:native:debug    # unoptimized, with debug info; use this for debugging
```

The platform suffix follows napi-rs, e.g. `webrtc.linux-x64-gnu.node`, `webrtc.darwin-arm64.node`,
`webrtc.win32-x64-msvc.node`.

> **Known issue:** `napi.binaryName` is `webrtc`, but the loader (`src/apps/node/native.ts`) looks for
> `native/rtcstack.<platform>.node`. Until that's fixed, point the loader at the built file with an
> **absolute** path, or the native-backed tests are skipped and the demo fails with `ERR_NATIVE_UNAVAILABLE`:
>
> ```bash
> export RTCSTACK_NATIVE_PATH="$PWD/native/webrtc.linux-x64-gnu.node"   # adjust the suffix to your platform
> ```
>
> ```powershell
> $env:RTCSTACK_NATIVE_PATH = "$PWD\native\webrtc.win32-x64-msvc.node"
> ```

### WebAssembly core

```bash
rustup target add wasm32-unknown-unknown   # once
yarn build:wasm                            # cargo release-wasm build → package/wasm/rtcstack.wasm
```

### TypeScript package

```bash
yarn build       # clean → swc (JS) → tsc (types) → rewrite path aliases → dist/
yarn build:all   # build:native + build:wasm + build (needs the wasm32 target)
```

## Run the demo

[`examples/server.mjs`](examples/server.mjs) serves the page, the signaling WebSocket (`/rtc`) and the SFU from one
process. It imports from `package/dist`, so build first:

```bash
cd package
yarn build:native
yarn build
export RTCSTACK_NATIVE_PATH="$PWD/native/webrtc.linux-x64-gnu.node"   # see "Known issue" above
node ../examples/server.mjs
```

Open <http://localhost:8080> in **two tabs** and click **Join** in each. Tick **E2EE (SFrame)** in both tabs to
encrypt frames end to end. Stop the server with Ctrl+C.

| Env var | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8080` | HTTP page + WebSocket signaling (TCP) |
| `RTC_PORT` | `40000` | first UDP port; one worker per CPU binds `RTC_PORT … RTC_PORT + workers - 1` |
| `ANNOUNCED_IP` | `127.0.0.1` | IP put in ICE candidates; set it to your LAN/public IP for other devices |

Testing from other devices on your LAN:

```bash
ANNOUNCED_IP=192.168.x.y node ../examples/server.mjs
```

- Allow TCP `PORT` and the UDP range starting at `RTC_PORT` in your firewall.
- Browsers only allow camera/microphone in a secure context: `http://localhost` works, `http://192.168.x.y`
  doesn't. Put the demo behind HTTPS (e.g. a TLS reverse proxy) for remote devices.
- The demo accepts the hard-coded token `demo`. That isn't authentication; see [SECURITY.md](SECURITY.md).

## Test

### Rust

From `rust/`:

```bash
cargo test                                               # unit tests + tests/pipeline.rs (default features)
cargo test --lib                                         # unit tests only
cargo test --test pipeline                               # end-to-end UDP pipeline (needs `native`, the default)
cargo test --lib --no-default-features --features wasm   # wasm-feature build, incl. bindings::wasm tests
cargo test --lib --features napi napi                    # napi binding unit tests

cargo test --test pipeline full_pipeline -- --nocapture  # one test by name, with stdout
cargo test --lib libs::stun                              # every test under one module path
```

The pipeline tests bind UDP sockets on `127.0.0.1` with ephemeral ports. They need no network access.

### TypeScript

From `package/`:

```bash
yarn test                              # vitest run
yarn test test/server.test.ts          # one file
yarn test -t "session lifecycle"       # tests whose name matches
yarn test:watch                        # watch mode
yarn test:coverage                     # v8 coverage → coverage/ (thresholds in vitest.config.ts)
```

The suites that need the native addon (Rust↔TS interop, `RtcServer`, SFU signaling) use `skipIf`, so they
**skip** rather than fail when the addon can't be loaded. Build it and set `RTCSTACK_NATIVE_PATH` first (see
[Node native addon](#node-native-addon)), then check that nothing is reported as skipped.

## Pre-PR checklist (mirrors CI)

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs these. Run them locally before opening a PR.

**Rust job** (from `rust/`, exactly as CI):

```bash
cargo fmt --check
cargo clippy --all-targets --features napi -- -D warnings   # napi implies native, so this covers the default build
cargo clippy --no-default-features --features wasm -- -D warnings
cargo test
cargo build --target wasm32-unknown-unknown --profile release-wasm --no-default-features --features wasm
```

**Package job** (from `package/`). CI runs these scripts on Ubuntu, macOS and Windows with Node 22 and 24:

```bash
yarn install --immutable
yarn build:native:debug
export RTCSTACK_NATIVE_PATH="$PWD/native/webrtc.linux-x64-gnu.node"   # not in CI; see "Known issue" above
yarn typecheck
yarn lint
yarn format:check
yarn test
yarn build
```

> **CI's package job is currently broken.** `ci.yml` (and `release.yml`) call these scripts through `npm`
> (`npm ci`, `npm run …`), with an npm cache keyed on `package/package-lock.json`. The repo uses Yarn and has
> only `yarn.lock`, so that job can't install dependencies until it moves to Yarn. Even then it would skip the
> native-backed suites (no `RTCSTACK_NATIVE_PATH`). Locally, run the scripts with Yarn as shown above. The Rust
> job is unaffected.

**Also run** (not in CI yet):

```bash
cargo +1.88 check --all-targets --features napi             # MSRV
cargo +1.88 check --no-default-features --features wasm     # MSRV, wasm feature set
cargo test --lib --no-default-features --features wasm      # wasm-feature unit tests
```

If you touched `rust/src/bindings/wasm.rs`, also run Miri (see [Debugging](#debugging)).

Auto-fixers: `cargo fmt`, `cargo clippy --fix`, `yarn lint:fix`, `yarn format`.
Commits use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, …).

## Debugging

### Rust logs (`tracing`)

The core emits [`tracing`](https://docs.rs/tracing) events (native feature only). Most use the default module
target (e.g. `rtcstack_core::libs::transport::stun`). Security events (rate limits, refused address claims,
unauthorised feedback, SRTP exhaustion) use the target **`rtcstack::security`**. Events never contain key
material, ICE passwords or full SDP.

**Nothing in this repo installs a tracing subscriber.** Not the napi addon, not `examples/`, not the tests. So
these events are discarded and `RUST_LOG` has no effect today. From Node, use the TS logger
(`createLogger('debug')`, passed to `RtcServer` / `SignalingServer`), server events and the counters below.

When you embed the crate in a Rust program, install a subscriber yourself:

```toml
# Cargo.toml of your binary
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
```

```rust
// Once, at startup, before starting the RtcServer.
tracing_subscriber::fmt()
    .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
    .init();
```

```bash
RUST_LOG=rtcstack_core=debug,rtcstack::security=warn cargo run
```

`rtcstack::security` doesn't start with `rtcstack_core`, so it needs its own directive.

### Backtraces and debug builds

- `RUST_BACKTRACE=1` (or `full`) prints a backtrace with every panic message, also from inside the Node addon.
  The addon catches the panic and turns it into a JS error, but the panic hook still prints to stderr first.
- The `release` profile strips symbols, so its backtraces are mostly unnamed frames. Build the addon with
  `yarn build:native:debug` to get symbols and line numbers. Debug builds also have overflow checks, like
  release.
- One test with its output: `cargo test --test pipeline full_pipeline -- --nocapture`. `--nocapture` only shows
  `println!` output; `tracing` events are still discarded (no subscriber).

### Miri (unsafe wasm FFI)

`src/bindings/wasm.rs` exposes a raw C ABI with `unsafe` pointer handling. Miri runs its unit tests and reports
undefined behaviour it detects along the way. From `rust/`:

```bash
cargo +nightly miri test --lib --no-default-features --features wasm bindings::wasm
```

This is slow (minutes). The first run also builds Miri's sysroot.

### Server counters and `degraded`

| From | Call | Returns |
| --- | --- | --- |
| Rust | `RtcServer::transport_stats()` | `TransportCounters` (drops, rate limits, security events, panics, `degraded`) |
| Rust | `RtcServer::server_counters()` | session count + aggregated packet counters |
| Node | `rtc.stats()` (native `serverStats()`) | `{ sessions, counters, transport }` as JSON |

The `transport` object exists at runtime, but the TS `ServerStats` type doesn't declare it yet.

`degraded: true` means a core loop kept panicking and was given up on, or a core lock is poisoned. While
degraded, the server **refuses new sessions** (`create_session` fails with "server degraded"). After a cooldown
the loop is restarted. Once it runs stably, no other loop has failed and no core lock is poisoned, the server
leaves the degraded state by itself. `degradedEvents` counts the episodes.

Related counters (JSON names; the Rust fields are snake_case): `taskPanics`, `sessionPanics`, `preAuthPanics`,
`lockPoisoned` (non-zero means a panic may have left state half-applied) and `recvWorkersAlive`. Per-session
numbers come from `stats` events (`statsIntervalMs`) and `sessionStats(id)`.

### VS Code

The repo doesn't ship a `.vscode/` folder, so there is no checked-in launch or task configuration. Use the
commands above from the integrated terminal.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `ERR_NATIVE_UNAVAILABLE`, or native TS tests reported as skipped | Run `yarn build:native` first, then set `RTCSTACK_NATIVE_PATH` to the absolute path of `native/webrtc.<platform>.node` ([known issue](#node-native-addon)). |
| `can't find crate for 'core'` … `the wasm32-unknown-unknown target may not be installed` | `rustup target add wasm32-unknown-unknown` |
| `toolchain '1.88-…' is not installed` | `rustup toolchain install 1.88` |
| `no such command: miri`, or Miri missing on today's nightly | `rustup toolchain install nightly --component miri,rust-src` (rustup picks the newest nightly that has Miri) |
| Builds on stable but `cargo +1.88 check` fails | You used an API newer than the MSRV. Clippy reads `rust-version = "1.88"`: `clippy::incompatible_msrv` flags such std APIs, and lints whose fix needs a newer Rust stay quiet. Don't silence it; use a 1.88-compatible API. |
| `linker 'cc' not found` / `link.exe not found` | Install the OS build tools ([step 1](#1-os-build-tools)). |
| Yarn says the project needs `yarn@4…` but you have 1.x | `npm install -g corepack && corepack enable`, then open a new shell in `package/`. |
| Demo: tabs join but no media from another device | Set `ANNOUNCED_IP` to the server's reachable IP, open the UDP range from `RTC_PORT` in the firewall, and serve over HTTPS for non-localhost origins. |
| Demo in WSL2, browser on Windows: signaling works, media doesn't | WSL2's localhost forwarding may not carry UDP. Set `ANNOUNCED_IP` to the WSL VM's IP (`hostname -I`) or use WSL's mirrored networking mode. |

## Security model

- **Hop-by-hop:** DTLS-SRTP is mandatory. The peer certificate must match the SDP fingerprint (constant-time
  compare), and a session can't change its fingerprint after DTLS has started. SRTP authenticates before it
  decrypts and has a 64-packet replay window. STUN checks need valid short-term credentials (24-char random password).
- **End-to-end:** SFrame (AES-128-GCM) over encoded frames. Sender keys are wrapped per peer with X25519 +
  HKDF + AES-GCM, with the sender, recipient and kid bound in the AAD. Keys rotate when a member leaves and
  every 10 minutes. Safety numbers let users detect a malicious signaling server.
- **Input hardening:** every parser is bounds-checked (no panics on hostile input), with size caps on SDP
  (256 KiB), m-sections, SSRC states, SFrame keys and WebSocket messages. Signaling has schema validation,
  per-connection token-bucket rate limits, an origin allow-list, an auth hook and idle timeouts.
- **Secrets hygiene:** keys are zeroized on drop, `Debug` output redacts credentials, and the TS logger redacts
  `pwd/key/token/sdp`.
- **No hand-rolled primitives:** RustCrypto (aes, aes-gcm, hmac, sha1/sha2, hkdf, x25519-dalek), WebCrypto in
  TS, and the `webrtc-dtls` state machine for TLS.

See [SECURITY.md](SECURITY.md) for reporting and deployment hardening.

## Scaling

Each UDP worker (default: one per CPU) owns a socket and a receive task on a multi-threaded tokio runtime.
A session is pinned to one worker. Per-session state is sharded behind short locks, and the forwarding
table is a read-mostly `RwLock`, so each packet costs one lookup. To scale out, run one server per host
and shard rooms across hosts at the signaling layer.

## Status and known limitations

This is a solid, tested foundation, not a drop-in replacement for mediasoup/LiveKit yet. Before production, note:

- **Not yet tested against a real browser in CI.** The Rust pipeline test runs real ICE → DTLS → SRTP
  between simulated endpoints over UDP. The browser classes typecheck against the DOM types but need
  a Playwright run (add one to CI).
- **SSRC-based routing, no header extensions.** The answer drops RTP header extensions (MID, RID, TWCC, abs-send-time).
  So there's no **simulcast/SVC layer switching** and no transport-wide congestion control. Chrome falls back to
  loss-based bandwidth estimation from the server's receiver reports.
- **No server-side SCTP** (data channels to the SFU). Use P2P data channels or the signaling channel.
- **No RTX/FEC** negotiation. NACKs are forwarded to the publisher, which retransmits in-band.
- **SRTP profile:** `AES128_CM_HMAC_SHA1_80` only (AEAD-GCM profiles are a TODO).
- **E2EE codecs:** Opus, VP8, VP9. H.264/AV1 browser packetizers parse the payload, so they're rejected with E2EE on.
- **SFrame:** the header encoding and key schedule are checked against the RFC 9605 Appendix C.3 test vector,
  and Rust and TS are cross-tested byte for byte. The per-codec **clear prefix** (used for Opus and VP8) is an
  extension that puts the prefix first in the AAD, which RFC 9605 doesn't do. Frames with a non-zero prefix
  therefore won't verify in other SFrame stacks; only frames with no prefix (e.g. VP9) are plain RFC 9605 SFrame.
- **ICE:** server is ICE-lite (standard for SFUs). There's no ICE-TCP and no built-in TURN server (use coturn).
- **WASM core:** CI builds the wasm32 target. Its FFI is unit-tested on the host (`--features wasm`) and can be
  run under Miri, and the TS loader is tested against a fake module. No test loads the real `.wasm` in a
  browser yet.

## License

MIT
