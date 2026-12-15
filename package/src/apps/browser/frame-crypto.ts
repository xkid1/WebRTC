/**
 * Encoded-frame transform logic shared by the main thread (Chromium
 * `createEncodedStreams`) and the worker (`RTCRtpScriptTransform`).
 */
import { clearPrefixBytes } from '../../libs/e2ee/codecs.js';
import { SframeReceiver, SframeSender } from '../../libs/e2ee/sframe.js';
import type { RtcErrorCode } from '../../types/index.js';
import { RtcError } from '../../utils/helpers/errors.js';

export type CryptoRole = 'encrypt' | 'decrypt';

export type KeyMessage =
  | { type: 'sender-key'; kid: number; key: Uint8Array }
  | { type: 'receiver-key'; peerId: string; kid: number; key: Uint8Array }
  | { type: 'remove-peer'; peerId: string };

/** A key message for the e2ee worker. With a `requestId` the worker answers with a {@link KeyAck}. */
export type KeyRequest = KeyMessage & { requestId?: number };

/** The e2ee worker's answer to a {@link KeyRequest} that carried a `requestId`. */
export type KeyAck =
  | { type: 'key-ack'; requestId: number; ok: true }
  | {
      type: 'key-ack';
      requestId: number;
      ok: false;
      code: RtcErrorCode;
      message: string;
    };

/** Builds the {@link KeyAck} for a finished request (`error` undefined on success). */
export function keyAck(requestId: number, error?: unknown): KeyAck {
  if (error === undefined) return { type: 'key-ack', requestId, ok: true };
  const err = RtcError.from(error);
  return { type: 'key-ack', requestId, ok: false, code: err.code, message: err.message };
}

const KEY_MESSAGE_TYPES = new Set(['sender-key', 'receiver-key', 'remove-peer']);
const MAX_PEER_ID_CHARS = 256;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null;
}

function isPeerId(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= MAX_PEER_ID_CHARS;
}

/** The `requestId` of a message, when it carries a usable one (to address an error ack). */
export function requestIdOf(data: unknown): number | undefined {
  const id = isRecord(data) ? data.requestId : undefined;
  return typeof id === 'number' && Number.isSafeInteger(id) ? id : undefined;
}

/**
 * Validates a message received by the e2ee worker (`postMessage` data is untrusted shape).
 *
 * @throws {RtcError} `ERR_MALFORMED` unless it is a well-formed {@link KeyRequest}.
 */
export function parseKeyRequest(data: unknown): KeyRequest {
  if (
    !isRecord(data) ||
    typeof data.type !== 'string' ||
    !KEY_MESSAGE_TYPES.has(data.type)
  )
    throw new RtcError('ERR_MALFORMED', 'unknown key message');
  if (data.requestId !== undefined && requestIdOf(data) === undefined)
    throw new RtcError('ERR_MALFORMED', 'requestId must be a safe integer');
  if (data.type !== 'sender-key' && !isPeerId(data.peerId))
    throw new RtcError('ERR_MALFORMED', 'peerId must be a non-empty string');
  if (data.type !== 'remove-peer') assertKeyFields(data);
  return data as KeyRequest;
}

function assertKeyFields(data: Record<string, unknown>): void {
  if (typeof data.kid !== 'number' || !Number.isSafeInteger(data.kid) || data.kid < 0)
    throw new RtcError('ERR_MALFORMED', 'kid must be a non-negative safe integer');
  if (!(data.key instanceof Uint8Array))
    throw new RtcError('ERR_MALFORMED', 'key must be a Uint8Array');
}

/** Options of a `RTCRtpScriptTransform` (`role`, plus `peerId` and `codec` for receivers). */
export interface TransformOptions {
  role: CryptoRole;
  peerId?: string;
  codec?: string;
}

/**
 * @throws {RtcError} `ERR_MALFORMED` unless `options` names a role, a peer id for `decrypt`
 *   and a string codec hint.
 */
export function parseTransformOptions(options: unknown): TransformOptions {
  if (!isRecord(options) || (options.role !== 'encrypt' && options.role !== 'decrypt'))
    throw new RtcError('ERR_MALFORMED', 'transform options need role encrypt|decrypt');
  if (options.role === 'decrypt' && !isPeerId(options.peerId))
    throw new RtcError('ERR_MALFORMED', 'a decrypt transform needs a peerId');
  if (options.codec !== undefined && typeof options.codec !== 'string')
    throw new RtcError('ERR_MALFORMED', 'codec must be a string');
  return options as unknown as TransformOptions;
}

/**
 * Applies one worker message and returns the ack to post (none without a `requestId`). The key
 * of a valid message is wiped afterwards: the worker owns its structured-clone copy. Never
 * throws, so one bad message cannot stall the queue or hide the original error.
 */
export async function processKeyRequest(
  state: FrameCryptoState,
  data: unknown,
): Promise<KeyAck | undefined> {
  const requestId = requestIdOf(data);
  let error: unknown;
  let msg: KeyRequest | undefined;
  try {
    msg = parseKeyRequest(data);
    await state.apply(msg);
  } catch (err) {
    error = err ?? new Error('key update failed');
  } finally {
    if (msg && msg.type !== 'remove-peer') msg.key.fill(0);
  }
  return requestId === undefined ? undefined : keyAck(requestId, error);
}

/** Kids kept installed per peer. Older ones are removed, and refused from then on. */
const MAX_KIDS_PER_PEER = 8;

interface PeerKeys {
  receiver: SframeReceiver;
  /** Installed kids, ascending. */
  kids: number[];
  /** Kids at or below this were dropped and are refused; -1 when none was dropped. */
  droppedBelow: number;
}

type EncodedFrame = RTCEncodedAudioFrame | RTCEncodedVideoFrame;

export interface FrameCryptoCounters {
  encrypted: number;
  decrypted: number;
  /** Frames not sent or delivered: no key yet, unsupported codec, or any failure below. */
  dropped: number;
  /** Encryption threw (counter exhausted, bad prefix, WebCrypto error); the frame was dropped. */
  encryptFailures: number;
  /** Authentication tag mismatch (`ERR_AUTH`): tampered or wrongly keyed frames only. */
  authFailures: number;
  /** Frames for a kid we have no key for (`ERR_NOT_FOUND`), for example before its key arrived. */
  unknownKeyFrames: number;
  /** Replayed or too old frames (`ERR_REPLAY`). */
  replayedFrames: number;
  /** Any other decrypt failure (truncated or malformed frames). */
  malformedFrames: number;
}

/** Reported when frames fail, so an app can show a degraded-media state. */
export type FrameCryptoEvent =
  | {
      type: 'frame-error';
      role: CryptoRole;
      code: RtcErrorCode;
      message: string;
      /** Failures of this role and code so far. */
      count: number;
      counters: FrameCryptoCounters;
    }
  | { type: 'pipeline-error'; role: CryptoRole; message: string };

export interface FrameCryptoOptions {
  /** Called for the first failure of each role/code and then every 100th; must not throw. */
  onEvent?: (event: FrameCryptoEvent) => void;
}

/** After the first failure of a kind, report only every this many (counters stay exact). */
const EVENT_EVERY = 100;

function newCounters(): FrameCryptoCounters {
  return {
    encrypted: 0,
    decrypted: 0,
    dropped: 0,
    encryptFailures: 0,
    authFailures: 0,
    unknownKeyFrames: 0,
    replayedFrames: 0,
    malformedFrames: 0,
  };
}

/** `data` as an `ArrayBuffer` of exactly its bytes, without a copy when it already is one. */
function exactArrayBuffer(data: Uint8Array): ArrayBuffer {
  const { buffer, byteOffset, byteLength } = data;
  if (
    buffer instanceof ArrayBuffer &&
    byteOffset === 0 &&
    byteLength === buffer.byteLength
  )
    return buffer;
  return data.slice().buffer;
}

/** Replacing the payload is how the WebRTC Encoded Transform API passes the result on. */
function setFrameData(frame: EncodedFrame, data: Uint8Array): void {
  // eslint-disable-next-line no-param-reassign -- RTCEncoded*Frame.data is the API's output slot
  frame.data = exactArrayBuffer(data);
}

/** Holds keys; transforms frames. One instance per thread. */
export class FrameCryptoState {
  #sender: SframeSender | null = null;
  /** Serialises sender-key updates so they apply in the order they arrive. */
  #senderUpdate: Promise<void> = Promise.resolve();
  readonly #peers = new Map<string, PeerKeys>();
  readonly #onEvent: ((event: FrameCryptoEvent) => void) | undefined;
  readonly #failures = new Map<string, number>();
  readonly counters: FrameCryptoCounters = newCounters();

  constructor(options: FrameCryptoOptions = {}) {
    this.#onEvent = options.onEvent;
  }

  /**
   * Applies a key message. A `sender-key` needs a fresh kid, greater than the previous one, and a
   * fresh key of at least 16 bytes: the one sender is rotated rather than re-created, so no
   * `(kid, key)` ever gets a second counter starting at 0. Re-sending the current pair is a no-op.
   *
   * A `receiver-key` for a kid at or below a peer's dropped-kid watermark is refused, so a replayed
   * old key envelope cannot reinstall a key with an empty replay window. Each peer keeps its
   * newest 8 kids; `remove-peer` forgets the peer and resets its watermark.
   *
   * @throws {RtcError} `ERR_STATE` for a sender kid that does not increase or a reused pair;
   *   `ERR_MALFORMED` for a short key; `ERR_REPLAY` for a dropped receiver kid. The previous
   *   keys stay in use.
   */
  async apply(msg: KeyMessage): Promise<void> {
    switch (msg.type) {
      case 'sender-key':
        return this.#queueSenderKey(msg.kid, msg.key);
      case 'receiver-key':
        return this.#applyReceiverKey(msg.peerId, msg.kid, msg.key);
      case 'remove-peer':
        this.#peers.delete(msg.peerId);
        return;
    }
  }

  async #applyReceiverKey(peerId: string, kid: number, key: Uint8Array): Promise<void> {
    let peer = this.#peers.get(peerId);
    if (!peer) {
      peer = { receiver: new SframeReceiver(), kids: [], droppedBelow: -1 };
      this.#peers.set(peerId, peer);
    }
    assertNotDropped(peer, peerId, kid);
    await peer.receiver.setKey(kid, key);
    // Re-check: other installs may have raised the watermark while the key was derived.
    if (kid <= peer.droppedBelow) {
      peer.receiver.removeKey(kid);
      assertNotDropped(peer, peerId, kid);
    }
    if (!peer.kids.includes(kid)) {
      peer.kids.push(kid);
      peer.kids.sort((a, b) => a - b);
    }
    while (peer.kids.length > MAX_KIDS_PER_PEER) {
      const oldest = peer.kids.shift() ?? -1;
      peer.receiver.removeKey(oldest);
      peer.droppedBelow = Math.max(peer.droppedBelow, oldest);
    }
  }

  #queueSenderKey(kid: number, key: Uint8Array): Promise<void> {
    const update = this.#senderUpdate.then(() => this.#applySenderKey(kid, key));
    this.#senderUpdate = update.catch(() => undefined);
    return update;
  }

  async #applySenderKey(kid: number, key: Uint8Array): Promise<void> {
    const current = this.#sender;
    if (!current) {
      this.#sender = await SframeSender.create(kid, key);
      return;
    }
    if (await current.usesKey(kid, key)) return;
    await current.rotate(kid, key);
  }

  /**
   * `TransformStream` that encrypts or decrypts encoded frames. A frame that cannot be
   * processed is dropped (never passed on in the clear), counted and reported; the stream
   * itself keeps running.
   */
  transformer(
    role: CryptoRole,
    peerId: string | undefined,
    codecHint: string,
  ): TransformStream<EncodedFrame, EncodedFrame> {
    return new TransformStream<EncodedFrame, EncodedFrame>({
      transform: async (frame, controller) => {
        try {
          const out =
            role === 'encrypt'
              ? await this.#encryptFrame(frame, codecHint)
              : await this.#decryptFrame(frame, peerId, codecHint);
          if (out) controller.enqueue(out);
        } catch (err) {
          this.counters.dropped++;
          this.#recordFailure(role, err);
        }
      },
    });
  }

  /** Reports a stream-level failure (the pipe broke), which the per-frame guard cannot see. */
  reportPipelineError(role: CryptoRole, err: unknown): void {
    this.#emit({ type: 'pipeline-error', role, message: RtcError.from(err).message });
  }

  /** Clear-prefix length for the frame's codec, or `undefined` for a codec we never touch. */
  #prefixFor(frame: EncodedFrame, codecHint: string): number | undefined {
    const mime = (frame.getMetadata() as { mimeType?: string }).mimeType ?? codecHint;
    try {
      return clearPrefixBytes(mime, 'type' in frame && frame.type === 'key');
    } catch {
      return undefined; // never send or decode plaintext of an unsupported codec
    }
  }

  async #encryptFrame(
    frame: EncodedFrame,
    codecHint: string,
  ): Promise<EncodedFrame | null> {
    const prefix = this.#prefixFor(frame, codecHint);
    if (prefix === undefined || !this.#sender) {
      this.counters.dropped++; // no key yet or unsupported codec: drop rather than leak plaintext
      return null;
    }
    setFrameData(frame, await this.#sender.encrypt(new Uint8Array(frame.data), prefix));
    this.counters.encrypted++;
    return frame;
  }

  async #decryptFrame(
    frame: EncodedFrame,
    peerId: string | undefined,
    codecHint: string,
  ): Promise<EncodedFrame | null> {
    const prefix = this.#prefixFor(frame, codecHint);
    const receiver = peerId ? this.#peers.get(peerId)?.receiver : undefined;
    const data = new Uint8Array(frame.data);
    if (prefix === undefined || !receiver || data.length === 0) {
      this.counters.dropped++;
      return null;
    }
    setFrameData(frame, (await receiver.decrypt(data, prefix)).frame);
    this.counters.decrypted++;
    return frame;
  }

  /** Counts a failed frame under its own counter and reports the first of each kind. */
  #recordFailure(role: CryptoRole, err: unknown): void {
    const error = RtcError.from(err);
    if (role === 'encrypt') this.counters.encryptFailures++;
    else if (error.code === 'ERR_AUTH') this.counters.authFailures++;
    else if (error.code === 'ERR_NOT_FOUND') this.counters.unknownKeyFrames++;
    else if (error.code === 'ERR_REPLAY') this.counters.replayedFrames++;
    else this.counters.malformedFrames++;
    const kind = `${role}:${error.code}`;
    const count = (this.#failures.get(kind) ?? 0) + 1;
    this.#failures.set(kind, count);
    if (count === 1 || count % EVENT_EVERY === 0)
      this.#emit({
        type: 'frame-error',
        role,
        code: error.code,
        message: error.message,
        count,
        counters: { ...this.counters },
      });
  }

  #emit(event: FrameCryptoEvent): void {
    try {
      this.#onEvent?.(event);
    } catch {
      // A faulty observer must not break the media pipeline.
    }
  }
}

function assertNotDropped(peer: PeerKeys, peerId: string, kid: number): void {
  if (kid <= peer.droppedBelow) {
    throw new RtcError(
      'ERR_REPLAY',
      `SFrame key ${kid} for ${peerId} was already dropped; refusing to reinstall it`,
    );
  }
}
