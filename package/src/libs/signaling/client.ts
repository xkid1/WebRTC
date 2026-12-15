import type {
  ClientMessage,
  Logger,
  ServerMessage,
  WebSocketFactory,
  WebSocketLike,
} from '../../types/index.js';
import { TypedEmitter } from '../../utils/helpers/emitter.js';
import { RtcError } from '../../utils/helpers/errors.js';
import { silentLogger } from '../../utils/helpers/logger.js';
import { randomId } from '../../utils/helpers/random.js';
import { backoffDelay, unrefTimer } from '../../utils/helpers/timing.js';
import { encodeMessage, parseServerMessage } from './protocol.js';
import { assertSignalingUrl, isFatalCloseCode } from './url.js';

export type SignalingState = 'idle' | 'connecting' | 'open' | 'reconnecting' | 'closed';

export interface SignalingClientOptions {
  /**
   * `wss:` URL (or `ws:` to localhost / 127.0.0.1 / ::1). Anything else is
   * refused at construction unless `allowInsecure` is set.
   */
  url: string;
  /** Defaults to the global `WebSocket` (browsers, Node ≥ 22). */
  webSocketFactory?: WebSocketFactory;
  /**
   * Permit cleartext `ws:` to a non-loopback host. The join token and all
   * signaling then travel unencrypted: only for trusted networks and tests.
   */
  allowInsecure?: boolean;
  /** Reconnect after an established connection drops (default true). */
  reconnect?: boolean;
  maxReconnectAttempts?: number;
  /**
   * Ping interval; the connection is considered dead after two intervals
   * without any inbound frame. `0` disables the heartbeat.
   */
  heartbeatIntervalMs?: number;
  /** Max messages queued while not connected. */
  maxQueue?: number;
  /**
   * After a reconnect the server has no memory of this client, so messages
   * queued during the outage are DROPPED by default; re-join on `reconnected`.
   * Set `true` to flush them instead (only safe if they stay valid in a new session).
   */
  replayQueueOnReconnect?: boolean;
  requestTimeoutMs?: number;
  logger?: Logger;
}

/**
 * - `state`: every lifecycle transition (`idle`, `connecting`, `open`,
 *   `reconnecting`, `closed`). `closed` is terminal.
 * - `reconnecting`: a reconnect attempt was scheduled (`attempt` starts at 1).
 * - `reconnected`: the socket is open again after an outage; the session is
 *   gone, so callers must re-join (and may re-request state).
 * - `message`: a validated server message that is not a reply to `request()`.
 * - `error`: protocol violations and terminal closure. If nobody listens it is
 *   logged, not re-thrown: terminal closure is also reported through `state`.
 */
export interface SignalingClientEvents {
  [k: string]: unknown[];
  state: [SignalingState];
  message: [ServerMessage];
  reconnecting: [attempt: number, delayMs: number];
  reconnected: [];
  error: [RtcError];
}

interface Waiter {
  resolve: () => void;
  reject: (e: RtcError) => void;
}

interface PendingRequest {
  resolve: (m: ServerMessage) => void;
  reject: (e: RtcError) => void;
  timer: ReturnType<typeof setTimeout>;
}

type ResolvedOptions = Required<
  Omit<SignalingClientOptions, 'webSocketFactory' | 'logger'>
> & { factory: WebSocketFactory; logger: Logger };

const OPEN = 1;
/** Inbound-silence intervals tolerated before the socket is declared half-open. */
const MAX_MISSED_HEARTBEATS = 2;

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

function defaultWebSocketFactory(url: string): WebSocketLike {
  const WS = (globalThis as { WebSocket?: new (u: string) => WebSocketLike }).WebSocket;
  if (!WS)
    throw new RtcError('ERR_UNSUPPORTED', 'no global WebSocket; pass webSocketFactory');
  return new WS(url);
}

/**
 * Transport-agnostic signaling client: JSON over WebSocket with validated
 * input, heartbeat with dead-peer detection, bounded send queue,
 * request/response correlation and jittered exponential-backoff reconnects.
 *
 * Lifecycle: `idle -> connecting -> open`. If the FIRST connect fails the
 * client goes straight to `closed` (no background retries) and `connect()`
 * rejects. After the first successful open, drops move to `reconnecting` until
 * the socket is back or retries are exhausted (`closed`).
 */
export class SignalingClient extends TypedEmitter<SignalingClientEvents> {
  #ws: WebSocketLike | null = null;
  #state: SignalingState = 'idle';
  #hasOpened = false;
  #attempt = 0;
  #queue: string[] = [];
  readonly #waiters: Waiter[] = [];
  #heartbeat: ReturnType<typeof setInterval> | undefined;
  #reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  #missedHeartbeats = 0;
  readonly #pending = new Map<string, PendingRequest>();
  readonly #opts: ResolvedOptions;
  readonly #host: string;

  /** @throws RtcError if the URL is malformed or insecure (see {@link SignalingClientOptions.url}). */
  constructor(options: SignalingClientOptions) {
    super();
    const allowInsecure = options.allowInsecure ?? false;
    this.#host = assertSignalingUrl(options.url, allowInsecure);
    this.#opts = {
      url: options.url,
      allowInsecure,
      reconnect: options.reconnect ?? true,
      maxReconnectAttempts: options.maxReconnectAttempts ?? 10,
      heartbeatIntervalMs: options.heartbeatIntervalMs ?? 15_000,
      maxQueue: options.maxQueue ?? 256,
      replayQueueOnReconnect: options.replayQueueOnReconnect ?? false,
      requestTimeoutMs: options.requestTimeoutMs ?? 15_000,
      factory: options.webSocketFactory ?? defaultWebSocketFactory,
      logger: options.logger ?? silentLogger,
    };
    this.setListenerErrorHandler((err, ev) => {
      this.#opts.logger.error('listener threw', { event: String(ev), err: String(err) });
    });
    this.setUnhandledErrorHandler((err) => {
      this.#opts.logger.error('unhandled signaling error', { err: String(err) });
    });
  }

  get state(): SignalingState {
    return this.#state;
  }

  /**
   * Open the connection; resolves once the socket is open. Concurrent calls
   * share one socket. Rejects if the first connect fails or the client is closed.
   */
  connect(): Promise<void> {
    if (this.#state === 'closed')
      return Promise.reject(new RtcError('ERR_CLOSED', 'client closed'));
    if (this.#state === 'open') return Promise.resolve();
    const opened = new Promise<void>((resolve, reject) => {
      this.#waiters.push({ resolve, reject });
    });
    if (this.#ws === null) {
      this.#cancelReconnectTimer(); // connect() during a backoff wait retries now
      this.#openSocket();
    }
    return opened;
  }

  /**
   * Send a message. While not open it is queued (bounded by `maxQueue`) and
   * flushed on the first open; after a reconnect the queue is dropped unless
   * `replayQueueOnReconnect` is set.
   * @throws RtcError `ERR_CLOSED` when closed, `ERR_LIMIT` when the queue is full.
   */
  send(message: ClientMessage): void {
    if (this.#state === 'closed') throw new RtcError('ERR_CLOSED', 'client closed');
    const data = encodeMessage(message);
    if (this.#state === 'open' && this.#ws?.readyState === OPEN) {
      this.#ws.send(data);
      return;
    }
    if (this.#queue.length >= this.#opts.maxQueue)
      throw new RtcError('ERR_LIMIT', 'signaling send queue full');
    this.#queue.push(data);
  }

  /**
   * Send a message with a `requestId` and await the reply carrying it.
   * Rejects with `ERR_TIMEOUT`, with `ERR_IO` as soon as the connection drops,
   * with `ERR_CLOSED` on `close()`, or with the server's error for that request.
   */
  request(
    message: DistributiveOmit<Extract<ClientMessage, { requestId: string }>, 'requestId'>,
  ): Promise<ServerMessage> {
    if (this.#state === 'reconnecting' && !this.#opts.replayQueueOnReconnect)
      return Promise.reject(new RtcError('ERR_STATE', 'signaling is reconnecting'));
    const requestId = randomId(8);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(requestId);
        reject(new RtcError('ERR_TIMEOUT', `no reply to ${message.type}`));
      }, this.#opts.requestTimeoutMs);
      this.#pending.set(requestId, { resolve, reject, timer });
      try {
        this.send({ ...message, requestId });
      } catch (e) {
        clearTimeout(timer);
        this.#pending.delete(requestId);
        reject(RtcError.from(e));
      }
    });
  }

  /** Close for good: rejects pending work, sends `leave` if open, never reconnects. */
  close(): void {
    if (this.#state === 'closed') return;
    const ws = this.#ws;
    this.#setState('closed');
    this.#stopHeartbeat();
    this.#cancelReconnectTimer();
    const closed = new RtcError('ERR_CLOSED', 'client closed');
    this.#rejectPending(closed);
    this.#rejectWaiters(closed);
    this.#queue = [];
    this.#ws = null;
    if (ws) this.#shutdownSocket(ws, true);
  }

  // ------------------------------------------------------------ socket lifecycle

  #openSocket(): void {
    this.#setState(this.#hasOpened ? 'reconnecting' : 'connecting');
    let ws: WebSocketLike;
    try {
      ws = this.#opts.factory(this.#opts.url);
    } catch (e) {
      this.#onSocketLost(RtcError.from(e), 1006);
      return;
    }
    this.#ws = ws;
    // Every handler checks socket identity: a late event from a socket we
    // already abandoned must never touch the current one.
    ws.onopen = () => {
      if (this.#ws === ws) this.#onOpen(ws);
    };
    ws.onmessage = (ev) => {
      if (this.#ws === ws) this.#onMessage(ev.data);
    };
    ws.onerror = () => {
      if (this.#ws === ws) this.#opts.logger.debug('signaling socket error');
    };
    ws.onclose = (ev) => {
      if (this.#ws !== ws) return;
      this.#ws = null;
      this.#onSocketLost(new RtcError('ERR_IO', `connection lost (${ev.code})`), ev.code);
    };
  }

  #onOpen(ws: WebSocketLike): void {
    const wasReconnect = this.#hasOpened;
    this.#hasOpened = true;
    this.#attempt = 0;
    this.#setState('open');
    this.#startHeartbeat();
    this.#flushQueue(ws, wasReconnect);
    if (wasReconnect) this.emit('reconnected');
    for (const w of this.#waiters.splice(0)) w.resolve();
  }

  /** Common exit for a failed attempt or a dropped connection. */
  #onSocketLost(cause: RtcError, code: number): void {
    this.#stopHeartbeat();
    this.#rejectPending(new RtcError('ERR_IO', `connection lost (${code})`, { cause }));
    if (this.#state === 'closed') return;
    if (!this.#hasOpened) {
      // First connect failed: report through connect() and stay down, otherwise
      // a join() that already failed would keep reconnecting in the background.
      const error = new RtcError(
        'ERR_IO',
        `could not connect to ${this.#host} (${code})`,
        {
          cause,
        },
      );
      this.#setState('closed');
      this.#rejectWaiters(error);
      return;
    }
    this.#scheduleReconnect(code);
  }

  #scheduleReconnect(code: number): void {
    if (
      !this.#opts.reconnect ||
      isFatalCloseCode(code) ||
      this.#attempt >= this.#opts.maxReconnectAttempts
    ) {
      const error = new RtcError('ERR_CLOSED', `signaling closed (code ${code})`);
      this.#setState('closed');
      this.#rejectWaiters(error);
      this.emit('error', error);
      return;
    }
    const delay = backoffDelay(this.#attempt++);
    this.#setState('reconnecting');
    this.#opts.logger.info('reconnecting', { delay, attempt: this.#attempt });
    this.emit('reconnecting', this.#attempt, delay);
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = undefined;
      if (this.#state === 'reconnecting' && this.#ws === null) this.#openSocket();
    }, delay);
    unrefTimer(this.#reconnectTimer);
  }

  #cancelReconnectTimer(): void {
    if (this.#reconnectTimer !== undefined) clearTimeout(this.#reconnectTimer);
    this.#reconnectTimer = undefined;
  }

  /** Abandon `ws` without letting its events re-enter the client. */
  #shutdownSocket(ws: WebSocketLike, sayGoodbye: boolean): void {
    Object.assign(ws, { onopen: null, onmessage: null, onerror: null, onclose: null });
    try {
      if (sayGoodbye && ws.readyState === OPEN) ws.send(encodeMessage({ type: 'leave' }));
      ws.close(1000, sayGoodbye ? 'bye' : 'heartbeat timeout');
    } catch {
      /* already closing */
    }
  }

  // ------------------------------------------------------------ queue & requests

  #flushQueue(ws: WebSocketLike, wasReconnect: boolean): void {
    const queued = this.#queue.splice(0);
    if (wasReconnect && !this.#opts.replayQueueOnReconnect) {
      if (queued.length > 0)
        this.#opts.logger.warn('dropped queued messages after reconnect', {
          count: queued.length,
        });
      return;
    }
    try {
      for (const m of queued) ws.send(m);
    } catch (e) {
      // Must not throw: connect() still has to resolve for a socket that did open.
      this.#opts.logger.warn('failed to flush queued messages', { err: String(e) });
    }
  }

  #rejectPending(error: RtcError): void {
    for (const p of this.#pending.values()) {
      clearTimeout(p.timer);
      p.reject(error);
    }
    this.#pending.clear();
  }

  #rejectWaiters(error: RtcError): void {
    for (const w of this.#waiters.splice(0)) w.reject(error);
  }

  #onMessage(raw: unknown): void {
    this.#missedHeartbeats = 0; // any inbound frame proves the peer is alive
    let msg: ServerMessage;
    try {
      msg = parseServerMessage(raw);
    } catch (e) {
      this.emit('error', RtcError.from(e, 'ERR_MALFORMED'));
      return;
    }
    if (msg.type === 'pong') return;
    if (this.#settleRequest(msg)) return;
    this.emit('message', msg);
  }

  /** Resolve/reject the pending request `msg` answers; false if it is not a reply. */
  #settleRequest(msg: ServerMessage): boolean {
    const requestId = 'requestId' in msg ? msg.requestId : undefined;
    const pending = requestId === undefined ? undefined : this.#pending.get(requestId);
    if (requestId === undefined || pending === undefined) return false;
    this.#pending.delete(requestId);
    clearTimeout(pending.timer);
    if (msg.type === 'error') pending.reject(new RtcError(msg.code, msg.message));
    else pending.resolve(msg);
    return true;
  }

  // ------------------------------------------------------------ heartbeat

  #startHeartbeat(): void {
    this.#stopHeartbeat();
    const interval = this.#opts.heartbeatIntervalMs;
    if (interval <= 0) return;
    this.#missedHeartbeats = 0;
    this.#heartbeat = setInterval(() => {
      this.#heartbeatTick();
    }, interval);
    unrefTimer(this.#heartbeat);
  }

  #heartbeatTick(): void {
    const ws = this.#ws;
    if (ws?.readyState !== OPEN) return;
    if (this.#missedHeartbeats >= MAX_MISSED_HEARTBEATS) {
      this.#opts.logger.warn('signaling heartbeat timed out; dropping socket');
      this.#ws = null;
      this.#shutdownSocket(ws, false);
      this.#onSocketLost(new RtcError('ERR_TIMEOUT', 'heartbeat timed out'), 1006);
      return;
    }
    this.#missedHeartbeats++;
    try {
      ws.send(encodeMessage({ type: 'ping', ts: Date.now() }));
    } catch {
      /* the close event will follow */
    }
  }

  #stopHeartbeat(): void {
    if (this.#heartbeat !== undefined) clearInterval(this.#heartbeat);
    this.#heartbeat = undefined;
  }

  #setState(s: SignalingState): void {
    if (this.#state === s) return;
    this.#state = s;
    this.emit('state', s);
  }
}
