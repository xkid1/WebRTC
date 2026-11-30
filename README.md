# rtcstack

A WebRTC stack with a **Rust core** and a **zero-dependency TypeScript** package that runs in
**Node.js** (media server via N-API) and **browsers** (client, optional WebAssembly core).
One npm package, `@rtcstack/rtc`, serves both environments.

```
┌──────────── Browser ────────────┐        ┌─────────────────── Node.js ───────────────────┐
│ SfuClient / MeshRoom / Peer     │  WS    │ SignalingServer (RFC 6455, zero-dep)          │
│ media.ts  (getUserMedia…)       │◄──────►│   auth · rate limit · validation · rooms      │
│ FrameCryptor (SFrame E2EE)      │        │ RtcServer (TS facade)                         │
│ RTCPeerConnection (native)      │  UDP   │   └─ N-API ─► Rust core (tokio, N workers)    │
│ optional: rtcstack.wasm         │◄══════►│        ICE-lite · DTLS-SRTP · SFU router      │
└─────────────────────────────────┘ SRTP   └───────────────────────────────────────────────┘
```

## Repository layout

```
rust/                     Core engine (crate root: src/mod.rs)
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
    transport/   UDP workers, RFC 7983 demux, session lifecycle, events
  src/utils/helpers/  bounds-checked bytes, CRC-32, CSPRNG, NTP time
  src/bindings/       napi.rs (Node) · wasm.rs (raw C ABI for browsers)
  tests/pipeline.rs   end-to-end: 2 clients ↔ server over real UDP
package/                  npm package (pure TypeScript, no runtime deps)
  src/apps/browser/       SfuClient, MeshRoom, BrowserPeer, media, E2EE transforms, wasm loader
  src/apps/node/          RtcServer, SignalingServer, WebSocket server, native loader
  src/libs/               signaling protocol+client, e2ee, ice, stats (platform-neutral)
  src/utils/helpers/      emitter, errors, logger, bytes, timing, random
  src/types/              public types
examples/                 runnable demo (server.mjs + browser/index.html)
.github/workflows/        CI (3 OS × 2 Node) and release (8 native targets + wasm → npm + GitHub Packages)
```

## The pipeline, stage by stage

| Stage | Where | What happens |
|---|---|---|
| **1. Signaling** | `libs/signaling` (TS), `SignalingServer`, `rust/libs/sdp`, `rust/libs/signaling` | JSON over WebSocket, every inbound message structurally validated. Client is always offerer, the SFU answers (no glare). P2P mode relays SDP/candidates with perfect negotiation. |
| **2. Media acquisition** | `apps/browser/media.ts` | `acquireMedia` / `acquireScreen` with presets, AEC/NS/AGC on, device enumeration, typed permission errors. |
| **3. NAT traversal & gathering** | `rust/libs/ice` | Host candidates from bind/announced IPs, server-reflexive via STUN (RFC 8489 retransmits). Clients get TURN via `iceServers` (`turnRestCredentials` helper). |
| **4. Connectivity & security handshake** | `rust/libs/ice/lite.rs`, `rust/libs/dtls` | ICE-lite answers checks (USERNAME + HMAC + FINGERPRINT verified, role enforced). DTLS 1.2 with **certificate pinned to the SDP fingerprint**, client certs required, extended master secret, SRTP keys exported. |
| **5. Real-time media & data** | `rust/libs/srtp`, `rust/libs/sfu`, `rust/libs/transport`, `libs/e2ee` | SRTP decrypt → route → PT rewrite → re-encrypt per subscriber. RTCP: PLI/FIR/NACK go upstream, SRs downstream, server sends RRs. **SFrame E2EE** encrypts frames before SRTP, so the SFU only sees ciphertext. Data channels: P2P (browser SCTP); server relays via signaling. |
| **6. Monitoring & termination** | `rust/libs/monitor`, `libs/stats` | Per-stream loss/jitter (RFC 3550), counters (auth failures, replays…), MOS score, `stats` events. Consent freshness (RFC 7675), connect timeouts, DTLS close_notify, typed close reasons. |

## Quick start

Requirements: Rust ≥ 1.82, Node.js ≥ 22.12 for development (the published package runs on Node ≥ 20).

```bash
cd rust && cargo test                   # 46 Rust tests incl. full UDP pipeline
cd ../package
npm install
npm run build:native                    # compiles the Rust core → native/rtcstack.<platform>.node
npm test                                # 49 TS tests incl. live Rust↔TS interop
npm run build                           # swc (JS) + tsc (types) → dist/
node ../examples/server.mjs             # open http://localhost:8080 in two tabs
```

For other devices on your LAN: `ANNOUNCED_IP=192.168.x.y node ../examples/server.mjs` and allow UDP 40000+
in your firewall. Browsers require HTTPS for camera access except on `localhost`.

Optional WebAssembly core: `rustup target add wasm32-unknown-unknown && npm run build:wasm`.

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
- **SFrame** follows RFC 9605's header/key schedule, and Rust and TS are byte-identical, but it hasn't been checked
  against the RFC's published test vectors yet. Add them before relying on interop with other SFrame stacks.
- **ICE:** server is ICE-lite (standard for SFUs). There's no ICE-TCP and no built-in TURN server (use coturn).
- The WASM build compiles in CI, but couldn't be built in the environment where this was authored.

## License

MIT
