/**
 * Signaling server. Two modes:
 * - `sfu`: clients negotiate with the Rust media server (offer → answer);
 * - `p2p`: the server only relays SDP/candidates between peers (mesh).
 * In both modes it relays opaque E2EE key envelopes it cannot read.
 *
 * Robustness rules (a remote client must never crash or wedge the process):
 * - every connection is tracked from the upgrade on and reaped when it never joins or goes
 *   quiet, so idle sockets cannot hold connection slots forever;
 * - the messages of one connection run strictly in order, and a join admits the peer in
 *   one synchronous block after all awaits, so concurrent joins cannot bypass room checks;
 * - failures caused by remote input are logged here, never left to an `'error'` event that
 *   an application may not listen to; clients only ever see generic messages for
 *   unexpected errors.
 */
import type { IncomingMessage, Server } from 'node:http';

import {
  DEFAULT_MAX_MESSAGE_BYTES,
  parseClientMessage,
} from '../../libs/signaling/protocol.js';
import type {
  ClientMessage,
  IceServerConfig,
  Logger,
  PeerSummary,
  RtcErrorCode,
  ServerMessage,
  SignalingMode,
  TrackInfo,
} from '../../types/index.js';
import { TypedEmitter } from '../../utils/helpers/emitter.js';
import { RtcError } from '../../utils/helpers/errors.js';
import { silentLogger } from '../../utils/helpers/logger.js';
import { randomId } from '../../utils/helpers/random.js';
import { AsyncQueue, TokenBucket } from '../../utils/helpers/timing.js';
import type { RtcServer } from './server.js';
import {
  CloseCode,
  prepareText,
  type WsConnection,
  WsServer,
} from './websocket.js';

/** Application close codes (4000-4099 are not retried by the client). */
export const SignalingCloseCode = {
  Unauthorized: 4001,
  RoomFull: 4002,
  DuplicatePeer: 4003,
  IdleTimeout: 4100,
} as const;

/** A connection that has not joined a room this long after the upgrade is closed. */
const DEFAULT_JOIN_TIMEOUT_MS = 10_000;
/** Simultaneous connections from one socket address (see `maxConnectionsPerIp`). */
const DEFAULT_MAX_CONNECTIONS_PER_IP = 32;
/** Rate-limit violations (inside one burst of misbehaviour) before the socket is closed. */
const MAX_RATE_LIMIT_STRIKES = 20;
/** A client quiet for this long has its rate-limit strikes forgiven. */
const STRIKE_FORGIVENESS_MS = 10_000;
/** Accepted-but-unprocessed messages per connection (behind a slow `authenticate`). */
const MAX_PENDING_MESSAGES = 256;
const MAX_SWEEP_INTERVAL_MS = 5_000;
const MIN_SWEEP_INTERVAL_MS = 50;
/** Short opaque reference that ties a client-visible error to a server log line. */
const CORRELATION_ID_BYTES = 6;
/**
 * Codes whose message may carry internal detail (native I/O errors, load failures): clients
 * get a generic text with a correlation id, the detail goes to the log.
 */
const INTERNAL_ERROR_CODES: ReadonlySet<RtcErrorCode> = new Set([
  'ERR_IO',
  'ERR_NATIVE_UNAVAILABLE',
]);

export interface AuthContext {
  room: string;
  peerId: string;
  token: string | undefined;
  request: IncomingMessage;
}

export interface SignalingServerOptions {
  mode: SignalingMode;
  /** Required in `sfu` mode. */
  rtc?: RtcServer;
  path?: string;
  /**
   * Exact origins, or a predicate. A predicate that throws rejects the upgrade (403) and is
   * logged; it cannot crash the server. Omitting it allows any origin (a warning is logged).
   */
  allowedOrigins?: readonly string[] | ((origin: string | undefined) => boolean);
  /**
   * Return `true` to admit. Strongly recommended in production (e.g. verify a JWT). A
   * callback that returns false or throws rejects the join with `ERR_AUTH` and closes the
   * socket with {@link SignalingCloseCode.Unauthorized}; the thrown message is only logged.
   * Omitting it lets anyone join any room (a warning is logged).
   */
  authenticate?: (ctx: AuthContext) => boolean | Promise<boolean>;
  /** ICE servers handed to clients (static or per peer, e.g. TURN REST credentials). */
  iceServers?:
    | IceServerConfig[]
    | ((peerId: string) => IceServerConfig[] | Promise<IceServerConfig[]>);
  maxMessageBytes?: number;
  /** Simultaneous WebSocket connections across all clients (default 10 000). */
  maxConnections?: number;
  /**
   * Simultaneous connections from one remote socket address (default 32; more get HTTP 429).
   * Pass `Number.POSITIVE_INFINITY` to disable. The address is the TCP peer, so behind a
   * reverse proxy or load balancer this limits the proxy as a whole: raise it accordingly
   * and enforce per-client limits at the proxy instead.
   */
  maxConnectionsPerIp?: number;
  maxRoomSize?: number;
  rateLimit?: { burst: number; perSecond: number };
  /** Close a connection that sent nothing (not even a `ping`) for this long. Default 45 s. */
  heartbeatTimeoutMs?: number;
  /**
   * Close a connection that has not completed `join` this long after connecting (default
   * 10 s). Covers a slow or hanging `authenticate` / `iceServers` callback too.
   */
  joinTimeoutMs?: number;
  logger?: Logger;
}

export interface SignalingServerEvents {
  [k: string]: unknown[];
  'peer-joined': [room: string, peerId: string];
  'peer-left': [room: string, peerId: string];
  /**
   * A server-side failure that is not tied to one client request (upgrade failure, SFU
   * session cleanup failure). Already logged; listening is optional.
   */
  'error': [RtcError];
}

type JoinMessage = Extract<ClientMessage, { type: 'join' }>;
type OfferMessage = Extract<ClientMessage, { type: 'offer' }>;
/** Messages that are only valid once the client has joined a room. */
type RoomMessage = Exclude<ClientMessage, { type: 'join' | 'ping' }>;

interface ResolvedOptions {
  readonly mode: SignalingMode;
  readonly rtc: RtcServer | undefined;
  readonly authenticate: SignalingServerOptions['authenticate'];
  readonly iceServers: SignalingServerOptions['iceServers'];
  readonly maxMessageBytes: number;
  readonly maxRoomSize: number;
  readonly rateLimit: { burst: number; perSecond: number };
  readonly heartbeatTimeoutMs: number;
  readonly joinTimeoutMs: number;
  readonly logger: Logger;
}

/** What the server knows about an admitted peer. Immutable once created. */
interface Membership {
  readonly room: string;
  readonly peerId: string;
  /** SFU session id, in `sfu` mode only. */
  readonly sessionId: string | undefined;
  readonly e2eePublicKey: string | undefined;
}

interface RoomPeer {
  readonly session: ClientSession;
  readonly member: Membership;
}

type Room = Map<string, RoomPeer>;

interface Admission {
  readonly member: Membership;
  readonly peers: PeerSummary[];
  readonly tracks: TrackInfo[];
}

/** Why a join was refused after authentication; the socket is closed with `closeCode`. */
interface JoinRefusal {
  readonly code: RtcErrorCode;
  readonly message: string;
  readonly closeCode: number;
}

/** Per-connection state. All mutation goes through methods so no caller reassigns fields. */
class ClientSession {
  readonly bucket: TokenBucket;
  readonly connectedAtMs: number;
  readonly #queue = new AsyncQueue();
  #lastSeenMs: number;
  #strikes = 0;
  #lastStrikeMs = Number.NEGATIVE_INFINITY;
  #pending = 0;
  #joining = false;
  #membership: Membership | undefined;

  constructor(
    readonly conn: WsConnection,
    readonly request: IncomingMessage,
    rateLimit: { burst: number; perSecond: number },
    nowMs: number,
  ) {
    this.bucket = new TokenBucket(rateLimit.burst, rateLimit.perSecond);
    this.connectedAtMs = nowMs;
    this.#lastSeenMs = nowMs;
  }

  get membership(): Membership | undefined {
    return this.#membership;
  }

  get remote(): string {
    return this.conn.remoteAddress;
  }

  touch(nowMs: number): void {
    this.#lastSeenMs = nowMs;
  }

  /** Mark a join as in flight. @throws {RtcError} `ERR_STATE` if already joined or joining. */
  beginJoin(): void {
    if (this.#membership || this.#joining) throw new RtcError('ERR_STATE', 'already joined');
    this.#joining = true;
  }

  endJoin(): void {
    this.#joining = false;
  }

  admit(member: Membership): void {
    this.#membership = member;
  }

  /** Forget the membership and return it (once); `undefined` if there was none. */
  release(): Membership | undefined {
    const member = this.#membership;
    this.#membership = undefined;
    return member;
  }

  /** Record a rate-limit violation and return the current strike count. */
  addStrike(nowMs: number): number {
    if (nowMs - this.#lastStrikeMs > STRIKE_FORGIVENESS_MS) this.#strikes = 0;
    this.#lastStrikeMs = nowMs;
    this.#strikes += 1;
    return this.#strikes;
  }

  /**
   * Queue `task` behind this connection's earlier messages. Returns `false` (task dropped)
   * when too many are already waiting. `task` must not reject.
   */
  enqueue(task: () => Promise<void>): boolean {
    if (this.#pending >= MAX_PENDING_MESSAGES) return false;
    this.#pending += 1;
    const settled = (): void => {
      this.#pending -= 1;
    };
    this.#queue.run(task).then(settled, settled);
    return true;
  }

  /** Reason to close this connection for inactivity, or `undefined` when it is healthy. */
  idleReason(nowMs: number, joinTimeoutMs: number, heartbeatTimeoutMs: number): string | undefined {
    if (!this.#membership && nowMs - this.connectedAtMs > joinTimeoutMs) return 'join timeout';
    return nowMs - this.#lastSeenMs > heartbeatTimeoutMs ? 'idle timeout' : undefined;
  }
}

export class SignalingServer extends TypedEmitter<SignalingServerEvents> {
  readonly #ws: WsServer;
  readonly #rooms = new Map<string, Room>();
  readonly #bySession = new Map<string, ClientSession>();
  /** Every open connection, joined or not: the sweep must reach clients that never join. */
  readonly #sessions = new Set<ClientSession>();
  readonly #opts: ResolvedOptions;
  readonly #unsubscribe: (() => void)[] = [];
  readonly #sweeper: ReturnType<typeof setInterval>;
  #closed = false;

  constructor(options: SignalingServerOptions) {
    super();
    if (options.mode === 'sfu' && !options.rtc)
      throw new RtcError('ERR_STATE', 'sfu mode requires an RtcServer (options.rtc)');
    this.#opts = resolveOptions(options);
    const { logger } = this.#opts;
    // Remote peers can trigger these events, so an application listener that throws, or an
    // unobserved 'error', must never become an uncaught exception.
    this.setListenerErrorHandler((err, event) => {
      logger.error('event listener threw', { event: String(event), err: describeError(err) });
    });
    // #reportError logs before emitting, so an unobserved 'error' needs no second log line.
    this.setUnhandledErrorHandler(() => undefined);
    warnAboutOpenDefaults(options, logger);

    this.#ws = new WsServer({
      path: options.path ?? '/rtc',
      maxMessageBytes: this.#opts.maxMessageBytes,
      maxConnections: options.maxConnections ?? 10_000,
      maxConnectionsPerIp: options.maxConnectionsPerIp ?? DEFAULT_MAX_CONNECTIONS_PER_IP,
      ...(options.allowedOrigins ? { allowedOrigins: options.allowedOrigins } : {}),
    });
    this.#ws.on('connection', (conn, req) => {
      this.#guarded('connection setup failed', conn, () => {
        this.#onConnection(conn, req);
      });
    });
    this.#ws.on('error', (err) => {
      this.#reportError('websocket upgrade failed', err);
    });
    if (this.#opts.rtc && this.#opts.mode === 'sfu') this.#bindRtc(this.#opts.rtc);
    this.#sweeper = setInterval(() => {
      this.#sweep();
    }, sweepIntervalMs(this.#opts));
    this.#sweeper.unref();
  }

  attach(server: Server): this {
    if (this.#closed) throw new RtcError('ERR_CLOSED', 'signaling server is closed');
    this.#ws.attach(server);
    return this;
  }

  /** Room → peer ids (read-only view for dashboards / admin APIs). */
  rooms(): Map<string, string[]> {
    return new Map([...this.#rooms].map(([room, peers]) => [room, [...peers.keys()]]));
  }

  get connectionCount(): number {
    return this.#ws.size;
  }

  /** Stop accepting upgrades, close every connection and release all state. Idempotent. */
  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    clearInterval(this.#sweeper);
    for (const off of this.#unsubscribe) off();
    this.#unsubscribe.length = 0;
    this.#ws.close();
    // Closing triggers #onClose for each connection; clear whatever a failing path left.
    this.#sessions.clear();
    this.#rooms.clear();
    this.#bySession.clear();
  }

  // ------------------------------------------------------------ wiring

  #bindRtc(rtc: RtcServer): void {
    this.#unsubscribe.push(
      rtc.on('track-published', (track) => {
        this.#broadcast(track.room, { type: 'track-published', track }, track.peerId);
      }),
      rtc.on('track-removed', (track) => {
        this.#broadcast(
          track.room,
          { type: 'track-removed', trackId: track.trackId },
          track.peerId,
        );
      }),
      rtc.on('session-state', ({ sessionId, state, reason }) => {
        const session = this.#bySession.get(sessionId);
        if (!session) return;
        this.#send(session, { type: 'connection-state', state, reason });
        if (state === 'closed') this.#bySession.delete(sessionId);
      }),
    );
  }

  #onConnection(conn: WsConnection, request: IncomingMessage): void {
    const session = new ClientSession(conn, request, this.#opts.rateLimit, performance.now());
    this.#sessions.add(session);
    conn.on('message', (raw) => {
      this.#guarded('message handling failed', conn, () => {
        this.#onRaw(session, raw);
      });
    });
    conn.on('close', () => {
      this.#guarded('connection cleanup failed', conn, () => {
        this.#onClose(session);
      });
    });
  }

  /** Run a connection callback so that nothing it throws can escape into the event loop. */
  #guarded(what: string, conn: WsConnection, fn: () => void): void {
    try {
      fn();
    } catch (err) {
      this.#reportError(what, err);
      conn.close(CloseCode.Internal, 'internal error');
    }
  }

  /** Log a server-side failure, then let listeners of `'error'` see it (optional). */
  #reportError(what: string, err: unknown): void {
    this.#opts.logger.warn(what, { err: describeError(err) });
    this.emit('error', RtcError.from(err));
  }

  // ------------------------------------------------------------ inbound messages

  /** Synchronous front half: rate limit and validate, then queue behind earlier messages. */
  #onRaw(session: ClientSession, raw: string): void {
    const nowMs = performance.now();
    session.touch(nowMs);
    if (!session.bucket.tryTake()) {
      this.#onRateLimited(session, nowMs);
      return;
    }
    let msg: ClientMessage;
    try {
      msg = parseClientMessage(raw, this.#opts.maxMessageBytes);
    } catch (e) {
      const err = RtcError.from(e, 'ERR_MALFORMED');
      this.#send(session, { type: 'error', code: err.code, message: err.message });
      return;
    }
    if (!session.enqueue(() => this.#process(session, msg))) {
      session.conn.close(CloseCode.Policy, 'too many pending messages');
    }
  }

  #onRateLimited(session: ClientSession, nowMs: number): void {
    if (session.addStrike(nowMs) > MAX_RATE_LIMIT_STRIKES) {
      this.#opts.logger.warn('closing rate-limited connection', { remote: session.remote });
      session.conn.close(CloseCode.Policy, 'rate limit');
      return;
    }
    this.#send(session, { type: 'error', code: 'ERR_RATE_LIMITED', message: 'slow down' });
  }

  /** Never rejects: it is queued with `enqueue`, which requires that. */
  async #process(session: ClientSession, msg: ClientMessage): Promise<void> {
    try {
      await this.#handle(session, msg);
    } catch (e) {
      this.#replyError(session, msg, e);
    }
  }

  #replyError(session: ClientSession, msg: ClientMessage, e: unknown): void {
    const requestId = 'requestId' in msg ? { requestId: msg.requestId } : {};
    const peer = session.membership?.peerId;
    if (e instanceof RtcError && !INTERNAL_ERROR_CODES.has(e.code)) {
      this.#opts.logger.warn('request failed', { type: msg.type, code: e.code, peer });
      this.#send(session, { type: 'error', code: e.code, message: e.message, ...requestId });
      return;
    }
    const ref = randomId(CORRELATION_ID_BYTES);
    this.#opts.logger.error('internal error while handling request', {
      ref,
      type: msg.type,
      peer,
      err: describeError(e),
    });
    this.#send(session, {
      type: 'error',
      code: 'ERR_IO',
      message: `internal error (ref ${ref})`,
      ...requestId,
    });
  }

  async #handle(session: ClientSession, msg: ClientMessage): Promise<void> {
    switch (msg.type) {
      case 'ping':
        this.#send(session, { type: 'pong', ts: msg.ts });
        return;
      case 'join':
        await this.#join(session, msg);
        return;
      case 'offer':
      case 'signal':
      case 'e2ee-key':
      case 'leave':
        this.#handleInRoom(session, msg);
        return;
      default:
        assertNever(msg);
    }
  }

  #handleInRoom(session: ClientSession, msg: RoomMessage): void {
    const member = session.membership;
    if (!member) throw new RtcError('ERR_STATE', 'join first');
    switch (msg.type) {
      case 'offer':
        this.#negotiate(session, member, msg);
        return;
      case 'signal':
        if (this.#opts.mode !== 'p2p')
          throw new RtcError('ERR_STATE', 'peer signals are only relayed in p2p mode');
        this.#send(this.#peer(member, msg.to), {
          type: 'signal',
          from: member.peerId,
          data: msg.data,
        });
        return;
      case 'e2ee-key':
        this.#send(this.#peer(member, msg.to), {
          type: 'e2ee-key',
          from: member.peerId,
          payload: msg.payload,
        });
        return;
      case 'leave':
        session.conn.close(CloseCode.Normal, 'left');
        return;
      default:
        assertNever(msg);
    }
  }

  #negotiate(session: ClientSession, member: Membership, msg: OfferMessage): void {
    const { rtc, mode } = this.#opts;
    if (mode !== 'sfu' || !rtc || member.sessionId === undefined)
      throw new RtcError('ERR_STATE', 'offers are only accepted in sfu mode');
    const res = rtc.negotiate(member.sessionId, msg.sdp, msg.subscriptions);
    this.#send(session, {
      type: 'answer',
      requestId: msg.requestId,
      sdp: res.answer,
      published: res.published,
    });
  }

  #peer(member: Membership, peerId: string): ClientSession {
    const target = this.#rooms.get(member.room)?.get(peerId);
    if (!target) throw new RtcError('ERR_NOT_FOUND', `peer ${peerId} is not in this room`);
    return target.session;
  }

  // ------------------------------------------------------------ join

  /**
   * Join = authorize → resolve ICE servers (both may await) → admit + announce in one
   * synchronous step. Everything the admission depends on (socket still open, room size,
   * duplicate peer id) is read after the last await, so concurrent joins see each other.
   */
  async #join(session: ClientSession, msg: JoinMessage): Promise<void> {
    session.beginJoin();
    try {
      if (!(await this.#authorize(session, msg))) return;
      const iceServers = await this.#resolveIceServers(msg.peerId);
      this.#admit(session, msg, iceServers);
    } finally {
      session.endJoin();
    }
  }

  /** `false` when the join was refused (error sent, socket closed). */
  async #authorize(session: ClientSession, msg: JoinMessage): Promise<boolean> {
    const { authenticate, logger } = this.#opts;
    if (!authenticate) return true;
    let admitted = false;
    let failure = 'rejected';
    try {
      admitted = await authenticate({
        room: msg.room,
        peerId: msg.peerId,
        token: msg.token,
        request: session.request,
      });
    } catch (e) {
      failure = 'callback-error';
      logger.error('authenticate callback threw', { err: describeError(e) });
    }
    if (admitted) return true;
    // Security event. Never log the token.
    logger.warn('authentication failed', {
      event: 'auth-failed',
      reason: failure,
      room: msg.room,
      peerId: msg.peerId,
      remote: session.remote,
    });
    this.#send(session, { type: 'error', code: 'ERR_AUTH', message: 'unauthorized' });
    session.conn.close(SignalingCloseCode.Unauthorized, 'unauthorized');
    return false;
  }

  async #resolveIceServers(peerId: string): Promise<IceServerConfig[]> {
    const ice = this.#opts.iceServers;
    return typeof ice === 'function' ? await ice(peerId) : (ice ?? []);
  }

  /** Synchronous on purpose: see {@link SignalingServer.#join}. */
  #admit(session: ClientSession, msg: JoinMessage, iceServers: IceServerConfig[]): void {
    if (!session.conn.isOpen) return; // went away while we awaited: nothing to undo
    const refusal = this.#refusal(msg);
    if (refusal) {
      this.#send(session, { type: 'error', code: refusal.code, message: refusal.message });
      session.conn.close(refusal.closeCode, refusal.message);
      return;
    }
    const admission = this.#register(session, msg);
    this.#announce(session, admission, iceServers);
  }

  #refusal(msg: JoinMessage): JoinRefusal | undefined {
    const room = this.#rooms.get(msg.room);
    if (room?.has(msg.peerId)) {
      return {
        code: 'ERR_STATE',
        message: 'peer id already in room',
        closeCode: SignalingCloseCode.DuplicatePeer,
      };
    }
    if ((room?.size ?? 0) >= this.#opts.maxRoomSize) {
      return {
        code: 'ERR_LIMIT',
        message: 'room full',
        closeCode: SignalingCloseCode.RoomFull,
      };
    }
    return undefined;
  }

  /**
   * Create the SFU session (if any) and record the peer. Everything that can throw runs
   * before the first mutation, and the SFU session is closed if it does.
   */
  #register(session: ClientSession, msg: JoinMessage): Admission {
    const room: Room = this.#rooms.get(msg.room) ?? new Map<string, RoomPeer>();
    const sessionId = this.#createSfuSession(msg);
    let tracks: TrackInfo[];
    let peers: PeerSummary[];
    try {
      tracks = sessionId === undefined ? [] : (this.#opts.rtc?.roomTracks(msg.room) ?? []);
      peers = [...room.values()].map((p) => summarize(p.member));
    } catch (e) {
      if (sessionId !== undefined) void this.#closeSfuSession(sessionId);
      throw e;
    }
    const member: Membership = {
      room: msg.room,
      peerId: msg.peerId,
      sessionId,
      e2eePublicKey: msg.e2eePublicKey,
    };
    session.admit(member);
    room.set(msg.peerId, { session, member });
    this.#rooms.set(msg.room, room);
    if (sessionId !== undefined) this.#bySession.set(sessionId, session);
    return { member, peers, tracks };
  }

  #createSfuSession(msg: JoinMessage): string | undefined {
    const { rtc, mode } = this.#opts;
    return mode === 'sfu' && rtc ? rtc.createSession(msg.room, msg.peerId) : undefined;
  }

  #announce(session: ClientSession, admission: Admission, iceServers: IceServerConfig[]): void {
    const { member, peers, tracks } = admission;
    this.#send(session, {
      type: 'joined',
      peerId: member.peerId,
      mode: this.#opts.mode,
      peers,
      tracks,
      iceServers,
    });
    this.#broadcast(
      member.room,
      { type: 'peer-joined', peer: summarize(member) },
      member.peerId,
    );
    this.emit('peer-joined', member.room, member.peerId);
  }

  // ------------------------------------------------------------ leave / lifecycle

  #onClose(session: ClientSession): void {
    this.#sessions.delete(session);
    this.#leave(session);
  }

  #leave(session: ClientSession): void {
    const member = session.release();
    if (!member) return;
    this.#releaseSfuSession(member.sessionId, session);
    const room = this.#rooms.get(member.room);
    if (room?.get(member.peerId)?.session !== session) return;
    room.delete(member.peerId);
    if (room.size === 0) this.#rooms.delete(member.room);
    this.#broadcast(member.room, { type: 'peer-left', peerId: member.peerId });
    this.emit('peer-left', member.room, member.peerId);
  }

  /**
   * Drop the session mapping and close the native session unless the core already closed it
   * (its `'closed'` state removes the mapping first).
   */
  #releaseSfuSession(sessionId: string | undefined, session: ClientSession): void {
    if (sessionId === undefined || this.#bySession.get(sessionId) !== session) return;
    this.#bySession.delete(sessionId);
    void this.#closeSfuSession(sessionId);
  }

  /** Never rejects. */
  async #closeSfuSession(sessionId: string): Promise<void> {
    try {
      await this.#opts.rtc?.closeSession(sessionId);
    } catch (e) {
      this.#reportError('closing sfu session failed', e);
    }
  }

  #sweep(): void {
    const { joinTimeoutMs, heartbeatTimeoutMs } = this.#opts;
    const nowMs = performance.now();
    for (const session of this.#sessions) {
      const reason = session.idleReason(nowMs, joinTimeoutMs, heartbeatTimeoutMs);
      if (reason) {
        this.#opts.logger.debug('closing idle connection', { reason, remote: session.remote });
        session.conn.close(SignalingCloseCode.IdleTimeout, reason);
      }
    }
  }

  // ------------------------------------------------------------ outbound

  /** Encode once and frame once for the whole room (not once per recipient). */
  #broadcast(room: string, msg: ServerMessage, exceptPeer?: string): void {
    const peers = this.#rooms.get(room);
    if (!peers || peers.size === 0) return;
    const frame = prepareText(JSON.stringify(msg));
    for (const [id, peer] of peers) {
      if (id !== exceptPeer) peer.session.conn.sendPrepared(frame);
    }
  }

  #send(session: ClientSession, msg: ServerMessage): void {
    session.conn.send(JSON.stringify(msg));
  }
}

// ------------------------------------------------------------ helpers

function resolveOptions(options: SignalingServerOptions): ResolvedOptions {
  const joinTimeoutMs = options.joinTimeoutMs ?? DEFAULT_JOIN_TIMEOUT_MS;
  if (!(joinTimeoutMs > 0)) throw new RangeError('joinTimeoutMs must be greater than 0');
  return {
    mode: options.mode,
    rtc: options.rtc,
    authenticate: options.authenticate,
    iceServers: options.iceServers,
    maxMessageBytes: options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES,
    maxRoomSize: options.maxRoomSize ?? 50,
    rateLimit: options.rateLimit ?? { burst: 50, perSecond: 20 },
    heartbeatTimeoutMs: options.heartbeatTimeoutMs ?? 45_000,
    joinTimeoutMs,
    logger: options.logger ?? silentLogger,
  };
}

/** Sweep often enough to honour the shortest deadline within ~50 %. */
function sweepIntervalMs(opts: ResolvedOptions): number {
  const shortest = Math.min(opts.joinTimeoutMs, opts.heartbeatTimeoutMs);
  return Math.min(MAX_SWEEP_INTERVAL_MS, Math.max(MIN_SWEEP_INTERVAL_MS, shortest / 2));
}

/**
 * One warning at construction when the server is open to anyone. Kept in one place so that
 * refusing to start without `authenticate` / `allowedOrigins` is a one-line change later.
 */
function warnAboutOpenDefaults(options: SignalingServerOptions, logger: Logger): void {
  const missing: string[] = [];
  if (!options.authenticate) missing.push('authenticate');
  if (!options.allowedOrigins) missing.push('allowedOrigins');
  if (missing.length === 0) return;
  logger.warn(
    `signaling server has no ${missing.join(' and no ')}: any client may join any room. ` +
      'Set them before exposing it to the internet.',
    { missing },
  );
}

function summarize(member: Membership): PeerSummary {
  return {
    peerId: member.peerId,
    ...(member.e2eePublicKey ? { e2eePublicKey: member.e2eePublicKey } : {}),
  };
}

function describeError(err: unknown): string {
  return err instanceof Error ? `${err.name}: ${err.message}` : String(err);
}

function assertNever(value: never): never {
  throw new RtcError('ERR_UNSUPPORTED', `unsupported message ${JSON.stringify(value)}`);
}
