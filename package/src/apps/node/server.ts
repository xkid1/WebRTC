import type {
  CloseReason,
  ConnectionState,
  Logger,
  NegotiateResult,
  ServerConfig,
  ServerEvent,
  ServerStats,
  SessionSnapshot,
  TrackInfo,
} from '../../types/index.js';
import { TypedEmitter } from '../../utils/helpers/emitter.js';
import { RtcError } from '../../utils/helpers/errors.js';
import { silentLogger } from '../../utils/helpers/logger.js';
import { backoffDelay, sleep } from '../../utils/helpers/timing.js';
import { loadNative, type NativeRtcServer } from './native.js';

export interface RtcServerEvents {
  [k: string]: unknown[];
  'session-state': [
    {
      sessionId: string;
      room: string;
      peerId: string;
      state: ConnectionState;
      reason: CloseReason | null;
    },
  ];
  'track-published': [TrackInfo];
  'track-removed': [TrackInfo];
  'stats': [SessionSnapshot];
  'error': [RtcError];
}

/** Consecutive `nextEvent()` failures tolerated before the event stream is given up on. */
const MAX_PUMP_FAILURES = 8;
const PUMP_BACKOFF = { initialMs: 50, maxMs: 2_000 } as const;

function call<T>(fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    throw RtcError.from(e);
  }
}

/**
 * The media server (SFU) backed by the Rust core.
 *
 * Owns UDP sockets on N worker threads, runs ICE-lite, DTLS-SRTP and
 * forwarding natively; this class is a typed, event-driven facade.
 *
 * Error policy: a throwing listener, or an `'error'` event nobody listens to, is logged
 * and never crashes the process. If the native event stream fails repeatedly the server
 * is marked {@link RtcServer.eventsDegraded | degraded}: media keeps flowing in Rust but
 * no further events are delivered.
 */
export class RtcServer extends TypedEmitter<RtcServerEvents> {
  #closing: Promise<void> | undefined;
  #eventsDegraded = false;
  readonly #abort = new AbortController();
  readonly #pump: Promise<void>;

  private constructor(
    private readonly native: NativeRtcServer,
    private readonly logger: Logger,
  ) {
    super();
    this.setListenerErrorHandler((err, ev) => {
      logger.error('event listener threw', { event: String(ev), err: String(err) });
    });
    this.setUnhandledErrorHandler((err) => {
      logger.error('unhandled rtc server error', { err: String(err) });
    });
    this.#pump = this.#pumpEvents();
  }

  static async start(
    config: ServerConfig = {},
    options: { logger?: Logger } = {},
  ): Promise<RtcServer> {
    const native = loadNative();
    try {
      return new RtcServer(
        await native.startServer(JSON.stringify(config)),
        options.logger ?? silentLogger,
      );
    } catch (e) {
      throw RtcError.from(e);
    }
  }

  /** `sha-256 AA:BB:…` of the server's DTLS certificate. */
  get fingerprint(): string {
    return this.native.fingerprint();
  }

  get localAddresses(): string[] {
    return this.native.localAddresses();
  }

  /**
   * `true` once the native event stream failed {@link MAX_PUMP_FAILURES} times in a row and
   * was abandoned: `session-state`, track and stats events are no longer emitted. Restart
   * the server to recover. `stats().transport.degraded` reports the separate native state.
   */
  get eventsDegraded(): boolean {
    return this.#eventsDegraded;
  }

  /**
   * Admit a participant and return its opaque session id.
   *
   * @throws {RtcError} `ERR_STATE` if the peer already has a session or the server is degraded
   *   (`"server degraded"`: a core loop failed; see `stats().transport.degraded`);
   *   `ERR_LIMIT` when session or room limits are reached.
   */
  createSession(room: string, peerId: string): string {
    return call(() => this.native.createSession(room, peerId));
  }

  /** Process a client offer. `subscriptions` maps the client's recvonly mids to track ids. */
  negotiate(
    sessionId: string,
    offerSdp: string,
    subscriptions: Record<string, string> = {},
  ): NegotiateResult {
    return call(
      () =>
        JSON.parse(
          this.native.negotiate(sessionId, offerSdp, JSON.stringify(subscriptions)),
        ) as NegotiateResult,
    );
  }

  roomTracks(room: string): TrackInfo[] {
    return call(() => JSON.parse(this.native.roomTracks(room)) as TrackInfo[]);
  }

  sessionStats(sessionId: string): SessionSnapshot {
    return call(() => JSON.parse(this.native.sessionStats(sessionId)) as SessionSnapshot);
  }

  stats(): ServerStats {
    return call(() => JSON.parse(this.native.serverStats()) as ServerStats);
  }

  async closeSession(sessionId: string): Promise<void> {
    try {
      await this.native.closeSession(sessionId);
    } catch (e) {
      throw RtcError.from(e);
    }
  }

  /**
   * Close every session (peers get DTLS close_notify) and release sockets. Calling it again,
   * or concurrently, returns the same promise.
   *
   * @throws {RtcError} `ERR_IO` (or the native code) if the native shutdown fails.
   */
  close(): Promise<void> {
    this.#closing ??= this.#shutdown();
    return this.#closing;
  }

  async #shutdown(): Promise<void> {
    this.#abort.abort();
    try {
      await this.native.shutdown();
    } catch (e) {
      throw RtcError.from(e);
    }
    await this.#pump;
  }

  #isClosing(): boolean {
    return this.#abort.signal.aborted;
  }

  async #pumpEvents(): Promise<void> {
    let failures = 0;
    while (!this.#isClosing()) {
      let raw: string | null;
      try {
        raw = await this.native.nextEvent();
        failures = 0;
      } catch (e) {
        failures += 1;
        if (this.#isClosing() || !(await this.#recoverFromPumpFailure(e, failures)))
          return;
        continue;
      }
      if (raw === null) return;
      this.#dispatch(raw);
    }
  }

  /** Wait out a backoff and return `true` to retry; `false` once the stream is abandoned. */
  async #recoverFromPumpFailure(cause: unknown, failures: number): Promise<boolean> {
    const err = RtcError.from(cause);
    if (failures >= MAX_PUMP_FAILURES) {
      this.#eventsDegraded = true;
      this.logger.error('event stream abandoned', { failures, err: err.message });
      this.emit('error', err);
      return false;
    }
    this.logger.warn('event stream failed, retrying', { failures, err: err.message });
    try {
      await sleep(backoffDelay(failures - 1, PUMP_BACKOFF), this.#abort.signal);
    } catch {
      return false; // aborted by close()
    }
    return true;
  }

  #dispatch(raw: string): void {
    const ev = parseServerEvent(raw);
    if (ev === undefined) {
      // Length only: events can carry peer ids and stats we do not want in logs.
      this.logger.warn('dropped malformed native event', { bytes: raw.length });
      return;
    }
    this.logger.debug('event', { type: ev.type });
    switch (ev.type) {
      case 'session-state': {
        const { sessionId, room, peerId, state, reason } = ev;
        this.emit('session-state', { sessionId, room, peerId, state, reason });
        break;
      }
      case 'track-published':
        this.emit('track-published', ev.track);
        break;
      case 'track-removed':
        this.emit('track-removed', ev.track);
        break;
      case 'stats':
        this.emit('stats', ev.session);
        break;
      default:
        this.#dropUnknownEvent(ev satisfies never);
    }
  }

  #dropUnknownEvent(ev: unknown): void {
    const type = (ev as { type?: unknown } | null)?.type;
    this.logger.warn('dropped native event of unknown type', { type: String(type) });
  }
}

/** Parse one native event line; `undefined` when it is not a JSON object with a string `type`. */
function parseServerEvent(raw: string): ServerEvent | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return undefined;
  }
  if (typeof parsed !== 'object' || parsed === null) return undefined;
  return typeof (parsed as { type?: unknown }).type === 'string'
    ? (parsed as ServerEvent)
    : undefined;
}
