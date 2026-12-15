/**
 * Signaling wire protocol: JSON text frames, `type`-discriminated.
 *
 * Every inbound message is validated structurally before use, in BOTH
 * directions: client input is attacker-controlled on the server, and the
 * server is the adversary of end-to-end encryption, so its messages are never
 * trusted either. Parsers rebuild each message from validated fields, so
 * unknown properties never reach callers. Invalid input throws `RtcError`
 * (`ERR_MALFORMED`, or `ERR_LIMIT` for oversize frames).
 */
import type {
  ClientMessage,
  CloseReason,
  ConnectionState,
  IceServerConfig,
  MediaKind,
  P2PSignal,
  PeerSummary,
  ServerMessage,
  SignalingMode,
  TrackInfo,
} from '../../types/index.js';
import { utf8ByteLength } from '../../utils/helpers/bytes.js';
import { isRtcErrorCode, RtcError } from '../../utils/helpers/errors.js';
import {
  arrayOf,
  asObj,
  fail,
  id,
  int,
  MAX_ARRAY,
  MAX_SDP,
  num,
  type Obj,
  oneOf,
  optPublicKey,
  optStr,
  requestId,
  str,
  strMatching,
} from './validate.js';

export const PROTOCOL_VERSION = 1;
export const DEFAULT_MAX_MESSAGE_BYTES = 128 * 1024;

const MAX_SUBSCRIPTIONS = 256;
const MAX_PEERS = 1024;
const MAX_ICE_SERVERS = 16;
const MAX_ICE_URLS = 16;
const MAX_ERROR_MESSAGE = 1024;
const MAX_PAYLOAD = 4096;
/** SDP `a=mid` token. */
const MID_RE = /^[A-Za-z0-9._-]{1,32}$/;
/** `<peerId>:<mid>` track ids. */
const TRACK_ID_RE = /^[A-Za-z0-9._@:-]{1,200}$/;
const ICE_URL_RE = /^(?:stun|stuns|turn|turns):\S{1,500}$/i;

type DescriptionType = 'offer' | 'answer' | 'pranswer' | 'rollback';
const DESCRIPTION_TYPES: ReadonlySet<DescriptionType> = new Set([
  'offer',
  'answer',
  'pranswer',
  'rollback',
]);
const MODES: ReadonlySet<SignalingMode> = new Set(['sfu', 'p2p']);
const MEDIA_KINDS: ReadonlySet<MediaKind | ''> = new Set(['audio', 'video', '']);
const CONNECTION_STATES: ReadonlySet<ConnectionState> = new Set([
  'new',
  'checking',
  'connecting',
  'connected',
  'failed',
  'closed',
]);
const CLOSE_REASONS: ReadonlySet<CloseReason> = new Set([
  'normal',
  'consent-expired',
  'ice-timeout',
  'dtls-failed',
  'kicked',
  'server-shutdown',
]);

/**
 * ICE candidate as relayed on the wire. `usernameFragment` identifies the ICE
 * generation and is required to apply candidates correctly after an ICE restart.
 */
export type SignalCandidate = NonNullable<
  Extract<P2PSignal, { kind: 'candidate' }>['candidate']
> & { usernameFragment?: string };

type MessageParser<T> = (o: Obj) => T;

// ------------------------------------------------------------ shared shapes

function parseDescription(o: Obj): P2PSignal {
  const d = asObj(o.description, '"description"');
  const sdp = optStr(d, 'sdp', MAX_SDP);
  return {
    kind: 'description',
    description: {
      type: oneOf(d, 'type', DESCRIPTION_TYPES),
      ...(sdp === undefined ? {} : { sdp }),
    },
  };
}

function parseCandidate(o: Obj): P2PSignal {
  if (o.candidate === null) return { kind: 'candidate', candidate: null };
  const c = asObj(o.candidate, '"candidate"');
  const hasIndex = c.sdpMLineIndex !== undefined && c.sdpMLineIndex !== null;
  const usernameFragment = optStr(c, 'usernameFragment', 256);
  const candidate: SignalCandidate = {
    candidate: str(c, 'candidate', 1024),
    sdpMid: optStr(c, 'sdpMid', 64) ?? null,
    sdpMLineIndex: hasIndex ? int(c, 'sdpMLineIndex', 0, 1024) : null,
    ...(usernameFragment === undefined ? {} : { usernameFragment }),
  };
  return { kind: 'candidate', candidate };
}

const SIGNAL_PARSERS = new Map<string, MessageParser<P2PSignal>>([
  ['description', parseDescription],
  ['candidate', parseCandidate],
]);

function parseSignal(v: unknown): P2PSignal {
  const o = asObj(v, '"data"');
  const parser = typeof o.kind === 'string' ? SIGNAL_PARSERS.get(o.kind) : undefined;
  return parser ? parser(o) : fail('unknown signal kind');
}

function parsePeer(v: unknown): PeerSummary {
  const o = asObj(v, 'peer');
  const e2eePublicKey = optPublicKey(o, 'e2eePublicKey');
  return { peerId: id(o, 'peerId'), ...(e2eePublicKey ? { e2eePublicKey } : {}) };
}

function parseTrack(v: unknown): TrackInfo {
  const o = asObj(v, 'track');
  return {
    trackId: strMatching(o, 'trackId', TRACK_ID_RE, 'a track id'),
    room: id(o, 'room'),
    peerId: id(o, 'peerId'),
    kind: oneOf(o, 'kind', MEDIA_KINDS),
    codec: str(o, 'codec', 64),
    clockRate: int(o, 'clockRate', 0, 1_000_000),
    ssrc: int(o, 'ssrc', 0, 0xffff_ffff),
    streamId: str(o, 'streamId', 256),
  };
}

function parseIceUrl(v: unknown): string {
  if (typeof v !== 'string' || !ICE_URL_RE.test(v))
    fail('ICE server url must be a stun:/stuns:/turn:/turns: URI');
  return v;
}

function parseIceServer(v: unknown): IceServerConfig {
  const o = asObj(v, 'iceServer');
  const urls = Array.isArray(o.urls)
    ? arrayOf(o, 'urls', MAX_ICE_URLS, parseIceUrl)
    : parseIceUrl(o.urls);
  const username = optStr(o, 'username', 512);
  const credential = optStr(o, 'credential', 512);
  return {
    urls,
    ...(username === undefined ? {} : { username }),
    ...(credential === undefined ? {} : { credential }),
  };
}

function parseSubscriptions(v: unknown): Record<string, string> {
  const subs = asObj(v ?? {}, '"subscriptions"');
  const entries = Object.entries(subs);
  if (entries.length > MAX_SUBSCRIPTIONS)
    fail(`"subscriptions" allows at most ${MAX_SUBSCRIPTIONS} entries`);
  // Null prototype: a mid such as "__proto__" must stay a plain data key.
  const out = Object.create(null) as Record<string, string>;
  for (const [mid, track] of entries) {
    if (!MID_RE.test(mid)) fail('bad subscription mid');
    if (typeof track !== 'string' || !TRACK_ID_RE.test(track))
      fail('bad subscription track id');
    out[mid] = track;
  }
  return out;
}

// ------------------------------------------------------------ client -> server

function parseJoin(o: Obj): ClientMessage {
  const token = optStr(o, 'token', MAX_PAYLOAD);
  const e2eePublicKey = optPublicKey(o, 'e2eePublicKey');
  return {
    type: 'join',
    room: id(o, 'room'),
    peerId: id(o, 'peerId'),
    ...(token ? { token } : {}),
    ...(e2eePublicKey ? { e2eePublicKey } : {}),
  };
}

const CLIENT_PARSERS = new Map<string, MessageParser<ClientMessage>>([
  ['join', parseJoin],
  [
    'offer',
    (o) => ({
      type: 'offer',
      requestId: requestId(o),
      sdp: str(o, 'sdp', MAX_SDP),
      subscriptions: parseSubscriptions(o.subscriptions),
    }),
  ],
  ['signal', (o) => ({ type: 'signal', to: id(o, 'to'), data: parseSignal(o.data) })],
  [
    'e2ee-key',
    (o) => ({
      type: 'e2ee-key',
      to: id(o, 'to'),
      payload: str(o, 'payload', MAX_PAYLOAD),
    }),
  ],
  ['leave', () => ({ type: 'leave' })],
  ['ping', (o) => ({ type: 'ping', ts: num(o, 'ts') })],
]);

// ------------------------------------------------------------ server -> client

function parseError(o: Obj): ServerMessage {
  const rid =
    o.requestId === undefined || o.requestId === null ? undefined : requestId(o);
  // Truncate rather than reject: a long error text must not hide the error itself.
  const message = str(o, 'message', Number.MAX_SAFE_INTEGER).slice(0, MAX_ERROR_MESSAGE);
  if (typeof o.code !== 'string') fail('"code" must be a string');
  // Unknown codes (newer server) degrade to ERR_IO instead of dropping the reply.
  const code = isRtcErrorCode(o.code) ? o.code : 'ERR_IO';
  return {
    type: 'error',
    code,
    message,
    ...(rid === undefined ? {} : { requestId: rid }),
  };
}

function parseConnectionState(o: Obj): ServerMessage {
  const hasReason = o.reason !== undefined && o.reason !== null;
  return {
    type: 'connection-state',
    state: oneOf(o, 'state', CONNECTION_STATES),
    reason: hasReason ? oneOf(o, 'reason', CLOSE_REASONS) : null,
  };
}

const SERVER_PARSERS = new Map<string, MessageParser<ServerMessage>>([
  [
    'joined',
    (o) => ({
      type: 'joined',
      peerId: id(o, 'peerId'),
      mode: oneOf(o, 'mode', MODES),
      peers: arrayOf(o, 'peers', MAX_PEERS, parsePeer),
      tracks: arrayOf(o, 'tracks', MAX_ARRAY, parseTrack),
      iceServers: arrayOf(o, 'iceServers', MAX_ICE_SERVERS, parseIceServer),
    }),
  ],
  [
    'answer',
    (o) => ({
      type: 'answer',
      requestId: requestId(o),
      sdp: str(o, 'sdp', MAX_SDP),
      published: arrayOf(o, 'published', MAX_ARRAY, parseTrack),
    }),
  ],
  ['peer-joined', (o) => ({ type: 'peer-joined', peer: parsePeer(o.peer) })],
  ['peer-left', (o) => ({ type: 'peer-left', peerId: id(o, 'peerId') })],
  ['track-published', (o) => ({ type: 'track-published', track: parseTrack(o.track) })],
  [
    'track-removed',
    (o) => ({
      type: 'track-removed',
      trackId: strMatching(o, 'trackId', TRACK_ID_RE, 'a track id'),
    }),
  ],
  ['signal', (o) => ({ type: 'signal', from: id(o, 'from'), data: parseSignal(o.data) })],
  [
    'e2ee-key',
    (o) => ({
      type: 'e2ee-key',
      from: id(o, 'from'),
      payload: str(o, 'payload', MAX_PAYLOAD),
    }),
  ],
  ['connection-state', parseConnectionState],
  ['error', parseError],
  ['pong', (o) => ({ type: 'pong', ts: num(o, 'ts') })],
]);

// ------------------------------------------------------------ entry points

function decode(raw: unknown, maxBytes: number): Obj {
  if (typeof raw !== 'string') fail('signaling frames must be text');
  // A UTF-16 unit is 1-3 UTF-8 bytes: its count is a lower bound, 3x an upper
  // bound; only the ambiguous range needs the exact byte length.
  if (
    raw.length > maxBytes ||
    (raw.length * 3 > maxBytes && utf8ByteLength(raw) > maxBytes)
  )
    throw new RtcError('ERR_LIMIT', `message exceeds ${maxBytes} bytes`);
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    fail('invalid JSON');
  }
  if (typeof v !== 'object' || v === null || Array.isArray(v))
    fail('message must be an object with a "type"');
  const o = v as Obj;
  if (typeof o.type !== 'string') fail('message must be an object with a "type"');
  return o;
}

function dispatch<T>(o: Obj, parsers: ReadonlyMap<string, MessageParser<T>>): T {
  const parser = parsers.get(o.type as string);
  return parser ? parser(o) : fail(`unknown message type "${String(o.type)}"`);
}

/** Validate a message received by the server. */
export function parseClientMessage(
  raw: unknown,
  maxBytes = DEFAULT_MAX_MESSAGE_BYTES,
): ClientMessage {
  return dispatch(decode(raw, maxBytes), CLIENT_PARSERS);
}

/** Validate a message received by a client. Unknown types and malformed fields are rejected. */
export function parseServerMessage(
  raw: unknown,
  maxBytes = 4 * DEFAULT_MAX_MESSAGE_BYTES,
): ServerMessage {
  return dispatch(decode(raw, maxBytes), SERVER_PARSERS);
}

export function encodeMessage(m: ClientMessage | ServerMessage): string {
  return JSON.stringify(m);
}
