/**
 * Attaches SFrame encryption to RTP senders/receivers.
 * Prefers the standard `RTCRtpScriptTransform` (requires a worker built from
 * `@xkid1/webrtc/browser/e2ee-worker`); falls back to Chromium's
 * `createEncodedStreams()` on the main thread.
 */
import { RtcError } from '../../utils/helpers/errors.js';
import {
  type CryptoRole,
  FrameCryptoState,
  type FrameCryptoEvent,
  type KeyAck,
  type KeyMessage,
  type KeyRequest,
} from './frame-crypto.js';

/** How long to wait for the e2ee worker to confirm a key update. */
const KEY_ACK_TIMEOUT_MS = 5_000;

interface PendingAck {
  resolve: () => void;
  reject: (err: RtcError) => void;
  timer: ReturnType<typeof setTimeout>;
}

function isKeyAck(value: unknown): value is KeyAck {
  if (typeof value !== 'object' || value === null) return false;
  const ack = value as Record<string, unknown>;
  return (
    ack.type === 'key-ack' &&
    typeof ack.requestId === 'number' &&
    typeof ack.ok === 'boolean'
  );
}

function isFrameCryptoEvent(value: unknown): value is FrameCryptoEvent {
  if (typeof value !== 'object' || value === null) return false;
  const event = value as Record<string, unknown>;
  return event.type === 'frame-error' || event.type === 'pipeline-error';
}

export interface FrameCryptorOptions {
  /** Encoded-streams-thread or worker failures (see {@link FrameCryptoEvent}); must not throw. */
  onFrameError?: (event: FrameCryptoEvent) => void;
  worker?: Worker;
}

interface EncodedStreams {
  readable: ReadableStream<RTCEncodedAudioFrame | RTCEncodedVideoFrame>;
  writable: WritableStream<RTCEncodedAudioFrame | RTCEncodedVideoFrame>;
}
type LegacySenderOrReceiver = (RTCRtpSender | RTCRtpReceiver) & {
  createEncodedStreams?: () => EncodedStreams;
};

export function supportsScriptTransform(): boolean {
  return (
    typeof (globalThis as { RTCRtpScriptTransform?: unknown }).RTCRtpScriptTransform ===
    'function'
  );
}

export function supportsEncodedStreams(): boolean {
  const proto = (globalThis as { RTCRtpSender?: { prototype: object } }).RTCRtpSender
    ?.prototype;
  return !!proto && 'createEncodedStreams' in proto;
}

/** Extra RTCPeerConnection config required by the legacy Chromium API. */
export function e2eePeerConnectionConfig(useWorker: boolean): Record<string, unknown> {
  return !useWorker && supportsEncodedStreams() ? { encodedInsertableStreams: true } : {};
}

export class FrameCryptor {
  readonly #local: FrameCryptoState;
  readonly #worker: Worker | undefined;
  readonly #onFrameError: ((event: FrameCryptoEvent) => void) | undefined;
  readonly #pending = new Map<number, PendingAck>();
  #nextRequestId = 1;

  constructor(options: FrameCryptorOptions = {}) {
    this.#onFrameError = options.onFrameError;
    this.#local = new FrameCryptoState(
      this.#onFrameError ? { onEvent: this.#onFrameError } : {},
    );
    if (options.worker && supportsScriptTransform()) {
      this.#worker = options.worker;
      this.#worker.addEventListener('message', (e: MessageEvent<unknown>) => {
        this.#onWorkerMessage(e.data);
      });
    } else if (!supportsEncodedStreams()) {
      throw new RtcError(
        'ERR_UNSUPPORTED',
        'frame encryption needs RTCRtpScriptTransform (pass a worker) or createEncodedStreams',
      );
    }
  }

  get usesWorker(): boolean {
    return this.#worker !== undefined;
  }

  /** Counters of this thread; in worker mode the worker's counters arrive via `onFrameError`. */
  get counters(): FrameCryptoState['counters'] {
    return this.#local.counters;
  }

  /** Applies the key update locally, or sends it to the worker and waits for its acknowledgement. */
  #post(msg: KeyMessage): Promise<void> {
    const worker = this.#worker;
    if (!worker) return this.#local.apply(msg);
    const requestId = this.#nextRequestId++;
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(requestId);
        reject(
          new RtcError('ERR_TIMEOUT', 'e2ee worker did not acknowledge the key update'),
        );
      }, KEY_ACK_TIMEOUT_MS);
      this.#pending.set(requestId, { resolve, reject, timer });
      const request: KeyRequest = { ...msg, requestId };
      worker.postMessage(request);
    });
  }

  #onWorkerMessage(data: unknown): void {
    if (isFrameCryptoEvent(data)) {
      this.#onFrameError?.(data);
      return;
    }
    if (!isKeyAck(data)) return;
    const pending = this.#pending.get(data.requestId);
    if (!pending) return;
    this.#pending.delete(data.requestId);
    clearTimeout(pending.timer);
    if (data.ok) pending.resolve();
    else pending.reject(RtcError.from(new Error(`${data.code}: ${data.message}`)));
  }

  /**
   * Install our sender key. Resolves only once it is in use (in worker mode: once the worker
   * acknowledged it), so distribute the key to peers after this resolves.
   *
   * @throws {RtcError} as `FrameCryptoState.apply`, or `ERR_TIMEOUT` if the worker does not answer.
   */
  setSenderKey(kid: number, key: Uint8Array): Promise<void> {
    return this.#post({ type: 'sender-key', kid, key });
  }

  setReceiverKey(peerId: string, kid: number, key: Uint8Array): Promise<void> {
    return this.#post({ type: 'receiver-key', peerId, kid, key });
  }

  removePeer(peerId: string): Promise<void> {
    return this.#post({ type: 'remove-peer', peerId });
  }

  attachSender(sender: RTCRtpSender, codec = ''): void {
    this.#attach(sender, { role: 'encrypt', codec });
  }

  attachReceiver(receiver: RTCRtpReceiver, peerId: string, codec = ''): void {
    this.#attach(receiver, { role: 'decrypt', peerId, codec });
  }

  #attach(
    target: RTCRtpSender | RTCRtpReceiver,
    opts: { role: CryptoRole; peerId?: string; codec: string },
  ): void {
    if (this.#worker) {
      // eslint-disable-next-line no-param-reassign -- `transform` is how the Encoded Transform API attaches
      target.transform = new RTCRtpScriptTransform(this.#worker, opts);
      return;
    }
    const legacy = target as LegacySenderOrReceiver;
    if (!legacy.createEncodedStreams)
      throw new RtcError('ERR_UNSUPPORTED', 'createEncodedStreams unavailable');
    const { readable, writable } = legacy.createEncodedStreams();
    void readable
      .pipeThrough(this.#local.transformer(opts.role, opts.peerId, opts.codec))
      .pipeTo(writable)
      .catch((err: unknown) => {
        this.#local.reportPipelineError(opts.role, err);
      });
  }
}
