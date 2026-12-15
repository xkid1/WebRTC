/**
 * Public type definitions shared by every platform. Shapes mirror the Rust
 * core's JSON (camelCase) so values cross the native boundary unchanged.
 */

// ---------------------------------------------------------------- errors

export type RtcErrorCode =
  | 'ERR_MALFORMED'
  | 'ERR_AUTH'
  | 'ERR_REPLAY'
  | 'ERR_STATE'
  | 'ERR_UNSUPPORTED'
  | 'ERR_LIMIT'
  | 'ERR_NOT_FOUND'
  | 'ERR_IO'
  | 'ERR_PERMISSION'
  | 'ERR_TIMEOUT'
  | 'ERR_CLOSED'
  | 'ERR_RATE_LIMITED'
  | 'ERR_NATIVE_UNAVAILABLE';

// ---------------------------------------------------------------- logging

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';

export interface Logger {
  debug(msg: string, fields?: Record<string, unknown>): void;
  info(msg: string, fields?: Record<string, unknown>): void;
  warn(msg: string, fields?: Record<string, unknown>): void;
  error(msg: string, fields?: Record<string, unknown>): void;
}

// ---------------------------------------------------------------- connection lifecycle

export type ConnectionState =
  'new' | 'checking' | 'connecting' | 'connected' | 'failed' | 'closed';

export type CloseReason =
  | 'normal'
  | 'consent-expired'
  | 'ice-timeout'
  | 'dtls-failed'
  | 'kicked'
  | 'server-shutdown';

export type MediaKind = 'audio' | 'video';

export interface TrackInfo {
  /** `<peerId>:<mid>` */
  trackId: string;
  room: string;
  peerId: string;
  kind: MediaKind | '';
  codec: string;
  clockRate: number;
  ssrc: number;
  streamId: string;
}

// ---------------------------------------------------------------- monitoring

export interface CounterSnapshot {
  packetsIn: number;
  packetsOut: number;
  bytesIn: number;
  bytesOut: number;
  srtpAuthFailures: number;
  replays: number;
  stunRequests: number;
  keyframeRequests: number;
  nacks: number;
}

export interface InboundStreamSnapshot {
  ssrc: number;
  packetsReceived: number;
  packetsLost: number;
  bytes: number;
  jitterMs: number;
}

export interface SessionSnapshot {
  sessionId: string;
  room: string;
  peerId: string;
  state: ConnectionState;
  remoteAddress: string | null;
  counters: CounterSnapshot;
  inbound: InboundStreamSnapshot[];
  /** Estimated MOS, 1 (bad) … 5 (excellent). */
  quality: number;
}

/**
 * Server-wide transport counters (mirrors `TransportCounters` in
 * rust/src/libs/transport/stats.rs). Counters are cumulative since start.
 */
export interface TransportCounters {
  /** Events discarded because the consumer is too slow (stats first). */
  eventsDropped: number;
  /** SRTP/SRTCP protect failures (reused index, rekey due...). */
  srtpSendErrors: number;
  /** Inbound RTP dropped because its SSRC was not negotiated. */
  unknownSsrcDrops: number;
  /** STUN requests/responses suppressed by the per-IP or per-session limit. */
  stunRateLimited: number;
  /** Selected remote address changes (each is logged as a security event). */
  addressChanges: number;
  /** Address switches postponed by the per-session rate limit. */
  addressSwitchesDeferred: number;
  /** STUN checks refused because the address belongs to a live session. */
  addressClaimsRefused: number;
  /** Feedback from a session that does not subscribe to the media SSRC. */
  feedbackUnauthorized: number;
  /** Keyframe requests merged into an earlier one. */
  feedbackCoalesced: number;
  /** Feedback items beyond the per-compound-packet cap. */
  feedbackCapped: number;
  /** Packets not sent because the selected address has no fresh consent. */
  noConsentDrops: number;
  /** UDP send failures. */
  sendErrors: number;
  /** UDP receive failures. */
  recvErrors: number;
  /** Panics caught in the receive/tick loops (each loop is restarted). */
  taskPanics: number;
  /** Panics while serving one session; the session was closed. */
  sessionPanics: number;
  /** Panics while handling a datagram that mapped to no session; the datagram was dropped. */
  preAuthPanics: number;
  /** Times the server entered the degraded state (it can recover). */
  degradedEvents: number;
  /** STUN requests dropped before the HMAC check (failed-check budget spent, unknown source). */
  stunUnauthDropped: number;
  /** Poisoned locks recovered (process-wide). Non-zero means a panic may have left state half-applied. */
  lockPoisoned: number;
  /** A core loop gave up or a core lock is poisoned: new sessions are refused until it recovers. */
  degraded: boolean;
  /** UDP receive workers still running. */
  recvWorkersAlive: number;
}

/** Usage of a registry of `(kid, key)` pairs used by SFrame senders (TypeScript realm or native process). */
export interface SframeRegistryUsage {
  /** Distinct pairs recorded so far. */
  used: number;
  /** Pairs that can still be recorded before sender creation fails with `ERR_LIMIT`. */
  remaining: number;
  /** Current cap. */
  limit: number;
}

export interface ServerStats {
  sessions: number;
  counters: CounterSnapshot;
  transport: TransportCounters;
}

/** Client-side quality summary derived from `RTCPeerConnection.getStats()`. */
export interface QualityReport {
  timestamp: number;
  rttMs: number | null;
  jitterMs: number | null;
  lossPct: number;
  inboundKbps: number;
  outboundKbps: number;
  availableOutgoingKbps: number | null;
  candidateType: string | null;
  mos: number;
}

// ---------------------------------------------------------------- server

export interface ServerConfig {
  bindIp?: string;
  /** First UDP port; worker `i` uses `port + i`. 0 = ephemeral. */
  port?: number;
  /** UDP workers; 0 = one per CPU. */
  workers?: number;
  /** Public IPs to advertise (required when binding 0.0.0.0). */
  announcedIps?: string[];
  /** `host:port` of a STUN server used to discover a reflexive candidate. */
  stunServer?: string;
  /** Time allowed for each worker's startup STUN lookup; on failure it keeps host candidates. */
  stunGatherTimeoutMs?: number;
  maxSessions?: number;
  maxParticipantsPerRoom?: number;
  maxTracksPerParticipant?: number;
  consentTimeoutMs?: number;
  connectTimeoutMs?: number;
  dtlsHandshakeTimeoutMs?: number;
  statsIntervalMs?: number;
  rtcpIntervalMs?: number;
  /** STUN responses per second allowed to one source IP (burst = 1 s). */
  stunRatePerIp?: number;
  /** STUN responses per second allowed to one session (burst = 1 s). */
  stunRatePerSession?: number;
  audioCodecs?: string[];
  videoCodecs?: string[];
}

export interface NegotiateResult {
  answer: string;
  published: TrackInfo[];
}

export type ServerEvent =
  | {
      type: 'session-state';
      sessionId: string;
      room: string;
      peerId: string;
      state: ConnectionState;
      reason: CloseReason | null;
    }
  | { type: 'track-published'; track: TrackInfo }
  | { type: 'track-removed'; track: TrackInfo }
  | { type: 'stats'; session: SessionSnapshot };

// ---------------------------------------------------------------- signaling protocol

export type SignalingMode = 'sfu' | 'p2p';

export interface PeerSummary {
  peerId: string;
  /** Base64 X25519 public key, when the peer uses E2EE. */
  e2eePublicKey?: string;
}

/** Payload relayed peer-to-peer in `p2p` mode. */
export type P2PSignal =
  | {
      kind: 'description';
      description: { type: 'offer' | 'answer' | 'pranswer' | 'rollback'; sdp?: string };
    }
  | {
      kind: 'candidate';
      candidate: {
        candidate: string;
        sdpMid?: string | null;
        sdpMLineIndex?: number | null;
      } | null;
    };

/** Messages a client sends. */
export type ClientMessage =
  | { type: 'join'; room: string; peerId: string; token?: string; e2eePublicKey?: string }
  | {
      type: 'offer';
      requestId: string;
      sdp: string;
      subscriptions: Record<string, string>;
    }
  | { type: 'signal'; to: string; data: P2PSignal }
  | { type: 'e2ee-key'; to: string; payload: string }
  | { type: 'leave' }
  | { type: 'ping'; ts: number };

/** Messages the server sends. */
export type ServerMessage =
  | {
      type: 'joined';
      peerId: string;
      mode: SignalingMode;
      peers: PeerSummary[];
      tracks: TrackInfo[];
      iceServers: IceServerConfig[];
    }
  | { type: 'answer'; requestId: string; sdp: string; published: TrackInfo[] }
  | { type: 'peer-joined'; peer: PeerSummary }
  | { type: 'peer-left'; peerId: string }
  | { type: 'track-published'; track: TrackInfo }
  | { type: 'track-removed'; trackId: string }
  | { type: 'signal'; from: string; data: P2PSignal }
  | { type: 'e2ee-key'; from: string; payload: string }
  | { type: 'connection-state'; state: ConnectionState; reason: CloseReason | null }
  | { type: 'error'; code: RtcErrorCode; message: string; requestId?: string }
  | { type: 'pong'; ts: number };

export type SignalMessage = ClientMessage | ServerMessage;

// ---------------------------------------------------------------- ICE

export interface IceServerConfig {
  urls: string | string[];
  username?: string;
  credential?: string;
}

// ---------------------------------------------------------------- E2EE

export interface E2eeOptions {
  enabled: boolean;
  /** Rotate the sender key every N ms (default 10 min). Rotation also happens on peer leave. */
  rotationIntervalMs?: number;
}

/** Minimal surface of a WebSocket used by the signaling client (browser `WebSocket` and Node ≥22 global). */
export interface WebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  onopen: ((ev: unknown) => void) | null;
  onclose: ((ev: { code: number; reason: string }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
}

export type WebSocketFactory = (url: string) => WebSocketLike;
