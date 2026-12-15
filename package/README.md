# @rtcstack/rtc

WebRTC for **Node.js and browsers** in one package: a Rust media server (ICE-lite,
DTLS-SRTP, SFU) exposed via N-API, a browser client with SFrame end-to-end encryption, and
**zero runtime dependencies**.

```bash
npm install @rtcstack/rtc
```

The root import resolves per environment through conditional exports:

| Import                                | Resolves to                                                        |
| ------------------------------------- | ------------------------------------------------------------------ |
| `@rtcstack/rtc`                       | Node build in Node, browser build in bundlers/browsers             |
| `@rtcstack/rtc/node` · `/browser`     | force one platform                                                 |
| `@rtcstack/rtc/core`                  | platform-neutral helpers only (types, signaling, e2ee, stats, ice) |
| `@rtcstack/rtc/browser/e2ee-worker`   | worker for `RTCRtpScriptTransform`                                 |
| `@rtcstack/rtc/browser/rtcstack.wasm` | optional WebAssembly core                                          |

## Server (Node.js)

```ts
import { createServer } from 'node:http';
import { RtcServer, SignalingServer, createLogger } from '@rtcstack/rtc';

const rtc = await RtcServer.start({
  bindIp: '0.0.0.0',
  port: 40000, // worker i listens on 40000 + i (UDP)
  workers: 0, // 0 = one per CPU
  announcedIps: ['203.0.113.10'],
});

const http = createServer();
new SignalingServer({
  mode: 'sfu', // or 'p2p' to only relay between browsers
  rtc,
  path: '/rtc',
  allowedOrigins: ['https://app.example.com'],
  authenticate: async ({ token, room, peerId }) => verifyJwt(token, room, peerId),
  iceServers: async (peerId) => [
    { urls: 'turns:turn.example.com:443', ...(await turnCreds(peerId)) },
  ],
}).attach(http);
http.listen(8080);

rtc.on('session-state', (s) => console.log(s.peerId, s.state, s.reason));
rtc.on('stats', (s) => metrics.gauge('mos', s.quality, { peer: s.peerId }));
```

## Client (browser)

```ts
import { SfuClient, acquireMedia } from '@rtcstack/rtc';

const local = await acquireMedia({ audio: true, video: 'hd' });
const client = await SfuClient.join({
  url: 'wss://app.example.com/rtc',
  room: 'standup',
  peerId: user.id,
  token,
  e2ee: {
    enabled: true,
    worker: new Worker(new URL('@rtcstack/rtc/browser/e2ee-worker', import.meta.url), {
      type: 'module',
    }),
  },
});
for (const t of local.getTracks()) await client.publish(t, local);

client.on('track', ({ peerId, stream }) => attachVideo(peerId, stream));
client.on('peer-left', (peerId) => removeVideo(peerId));
client.on('quality', (q) => showBars(q.mos));
console.log(await client.safetyNumber('bob')); // compare out-of-band
```

Small groups without a media server: `MeshRoom.join({...})` against a `SignalingServer` in
`p2p` mode. For a single connection: `new BrowserPeer({ polite, signal, ... })`, which
uses perfect negotiation.

## Errors

Everything throws `RtcError` with a stable `code`: `ERR_MALFORMED`, `ERR_AUTH`,
`ERR_REPLAY`, `ERR_STATE`, `ERR_UNSUPPORTED`, `ERR_LIMIT`, `ERR_NOT_FOUND`, `ERR_IO`,
`ERR_PERMISSION`, `ERR_TIMEOUT`, `ERR_CLOSED`, `ERR_RATE_LIMITED`,
`ERR_NATIVE_UNAVAILABLE`.

## Native binaries

Prebuilt for linux x64/arm64 (glibc and musl), macOS x64/arm64 and Windows x64/arm64. They
ship inside this package under `native/`. To use a custom build, set
`RTCSTACK_NATIVE_PATH=/path/to/rtcstack.node`.

## Scripts

| Script                                       | Purpose                                     |
| -------------------------------------------- | ------------------------------------------- |
| `npm run build:native`                       | compile the Rust core for this machine      |
| `npm run build:wasm`                         | compile the WebAssembly core                |
| `npm run build`                              | swc → `dist/*.js`, tsc → `dist/*.d.ts`      |
| `npm test` / `lint` / `typecheck` / `format` | quality gates (all run in `prepublishOnly`) |

See the repository README for architecture, the security model and known limitations.
