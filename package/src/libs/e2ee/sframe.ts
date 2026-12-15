/**
 * SFrame (RFC 9605) with AES_128_GCM_SHA256_128 on WebCrypto (AES_256_GCM_SHA512_128 opt-in).
 * Byte-for-byte compatible with the Rust core (`rust/src/libs/e2ee/sframe.rs`) for the default
 * suite; a shared test vector keeps them in lock-step.
 *
 * Protected frame: `clearPrefix || header || AES-GCM(body) || tag`,
 * AAD = `clearPrefix || header`.
 *
 * Key rules:
 * - base keys are fresh CSPRNG output of at least {@link SFRAME_MIN_KEY_BYTES} bytes (32 for
 *   {@link CIPHER_SUITE_AES256});
 * - each `(kid, baseKey)` pair is used by exactly one sender, ever. The nonce
 *   depends only on that pair and the frame counter, and a new sender's counter
 *   starts at 0, so a second sender with the same pair reuses AES-GCM nonces and
 *   breaks confidentiality and integrity.
 */
import type { SframeRegistryUsage } from '../../types/index.js';
import { constantTimeEqual, toHex } from '../../utils/helpers/bytes.js';
import { RtcError } from '../../utils/helpers/errors.js';
import {
  asArrayBufferView,
  CIPHER_SUITE,
  CIPHER_SUITE_AES256,
  deriveKeyMaterial,
  type KeyMaterial,
  NN,
  type SframeCipherSuite,
  subtle,
  suiteParams,
} from './sframe-keys.js';

export { CIPHER_SUITE, CIPHER_SUITE_AES256, type SframeCipherSuite };

/** Shortest accepted SFrame base key for the default suite, in bytes. */
export const SFRAME_MIN_KEY_BYTES = 16;
const TAG = 16;
const REPLAY_WINDOW = 128n;
const REPLAY_MASK = (1n << REPLAY_WINDOW) - 1n;
/** Keys held per receiver; beyond this the least recently used one is evicted. */
const MAX_KEYS = 256;
/** Replay windows of evicted, replaced or removed keys kept per receiver (same as the Rust core). */
const MAX_RETIRED = 256;
/** Default cap of the per-realm sender registry (pairs are never evicted). */
const DEFAULT_SENDER_REGISTRY_LIMIT = 65_536;
/** Highest cap {@link configureSframeRegistry} accepts (about 100 MiB of fingerprints). */
const MAX_SENDER_REGISTRY_LIMIT = 1_048_576;
const U64_MAX = (1n << 64n) - 1n;
/**
 * A sender counts frames as a JS number (no BigInt on the hot path), so it stops at 2^53 - 1:
 * unreachable in practice (centuries at 1000 frames/s), and a rotation restarts it anyway.
 */
const MAX_SENDER_COUNTER = Number.MAX_SAFE_INTEGER;
/** RFC 9605 §4.3: a kid or counter below this fits in the config byte. */
const INLINE_LIMIT = 8;
const TWO_POW_32 = 2 ** 32;
const EMPTY = new Uint8Array(0);

/** Options of {@link SframeSender.create} and the {@link SframeReceiver} constructor. */
export interface SframeOptions {
  /** Defaults to {@link CIPHER_SUITE}. Sender and receiver must agree out of band. */
  cipherSuite?: SframeCipherSuite;
}

/** Minimal big-endian encoding of `value` (at least one byte). */
function minBigEndian(value: bigint): Uint8Array {
  let length = 1;
  for (let rest = value >> 8n; rest > 0n; rest >>= 8n) length++;
  const out = new Uint8Array(length);
  let rest = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

function readBigEndian(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

/** The kid half of the config byte (already shifted) and the bytes that follow it. */
interface KidField {
  nibble: number;
  ext: Uint8Array;
}

function kidField(kid: bigint): KidField {
  if (kid < INLINE_LIMIT) return { nibble: Number(kid) << 4, ext: EMPTY };
  const ext = minBigEndian(kid);
  return { nibble: 0x80 | ((ext.length - 1) << 4), ext };
}

/** RFC 9605 §4.3 header. */
export function encodeHeader(kid: bigint, ctr: bigint): Uint8Array {
  if (kid < 0n || kid > U64_MAX || ctr < 0n || ctr > U64_MAX)
    throw new RtcError('ERR_MALFORMED', 'kid/ctr out of range');
  const k = kidField(kid);
  const c = ctr < INLINE_LIMIT ? EMPTY : minBigEndian(ctr);
  const ctrNibble = ctr < INLINE_LIMIT ? Number(ctr) : 0x08 | (c.length - 1);
  const out = new Uint8Array(1 + k.ext.length + c.length);
  out[0] = k.nibble | ctrNibble;
  out.set(k.ext, 1);
  out.set(c, 1 + k.ext.length);
  return out;
}

export function decodeHeader(buf: Uint8Array): {
  kid: bigint;
  ctr: bigint;
  length: number;
} {
  const config = buf[0];
  if (config === undefined) throw new RtcError('ERR_MALFORMED', 'SFrame: empty');
  const kidBytes = config & 0x80 ? ((config >> 4) & 7) + 1 : 0;
  const ctrBytes = config & 0x08 ? (config & 7) + 1 : 0;
  const length = 1 + kidBytes + ctrBytes;
  if (length > buf.length)
    throw new RtcError('ERR_MALFORMED', 'SFrame: truncated header');
  const kid = kidBytes
    ? readBigEndian(buf.subarray(1, 1 + kidBytes))
    : BigInt((config >> 4) & 7);
  const ctr = ctrBytes
    ? readBigEndian(buf.subarray(1 + kidBytes, length))
    : BigInt(config & 7);
  return { kid, ctr, length };
}

/** Bytes needed for a counter of at least {@link INLINE_LIMIT} (`< 2^53`). */
function counterByteLength(ctr: number): number {
  let length = 1;
  for (let limit = 256; ctr >= limit; limit *= 256) length++;
  return length;
}

/** Header size for a sender counter, without building it. */
function headerLength(kid: KidField, ctr: number): number {
  return 1 + kid.ext.length + (ctr < INLINE_LIMIT ? 0 : counterByteLength(ctr));
}

/**
 * Writes the header for sender counter `ctr` into `out` at `pos` (same bytes as
 * {@link encodeHeader}). Bytes go in with `fill(value, i, i + 1)`: no allocation, and no
 * indexed write to the `out` parameter.
 */
function writeHeader(out: Uint8Array, pos: number, kid: KidField, ctr: number): void {
  out.set(kid.ext, pos + 1);
  if (ctr < INLINE_LIMIT) {
    out.fill(kid.nibble | ctr, pos, pos + 1);
    return;
  }
  const start = pos + 1 + kid.ext.length;
  const length = counterByteLength(ctr);
  out.fill(kid.nibble | 0x08 | (length - 1), pos, pos + 1);
  let rest = ctr;
  for (let i = start + length - 1; i >= start; i--) {
    out.fill(rest % 256, i, i + 1);
    rest = Math.floor(rest / 256);
  }
}

/** Validates a caller-supplied kid (`0 ..= 2^64 - 1`). */
function toKid(kid: bigint | number): bigint {
  if (typeof kid === 'number' && !Number.isSafeInteger(kid)) {
    throw new RtcError('ERR_MALFORMED', 'SFrame kid must be a safe integer');
  }
  const k = BigInt(kid);
  if (k < 0n || k > U64_MAX)
    throw new RtcError('ERR_MALFORMED', 'SFrame kid out of range');
  return k;
}

function assertBaseKey(baseKey: Uint8Array, suite: SframeCipherSuite): void {
  if (!(baseKey instanceof Uint8Array))
    throw new RtcError('ERR_MALFORMED', 'SFrame base key must be a Uint8Array');
  const min = suiteParams(suite).minBaseKeyBytes;
  if (baseKey.length < min) {
    throw new RtcError('ERR_MALFORMED', `SFrame base key must be at least ${min} bytes`);
  }
}

/** A clear prefix is a byte count inside the frame (`0 ..= limit`). */
function assertClearPrefix(clearPrefix: number, limit: number): void {
  if (!Number.isInteger(clearPrefix) || clearPrefix < 0 || clearPrefix > limit) {
    throw new RtcError(
      'ERR_MALFORMED',
      `SFrame clear prefix ${clearPrefix} must be an integer from 0 to ${limit}`,
    );
  }
}

/** RFC 9605 §4.4.2 key schedule → AES-GCM key + 12-byte salt. */
export async function deriveKeySalt(
  baseKey: Uint8Array,
  kid: bigint,
): Promise<{ key: CryptoKey; salt: Uint8Array }> {
  const { key, salt } = await deriveKeyMaterial(baseKey, kid);
  return { key, salt };
}

/** `salt XOR counter` (RFC 9605 §4.4.3): the counter is the low 8 bytes, as two 32-bit words. */
function nonce(salt: Uint8Array, high: number, low: number): Uint8Array<ArrayBuffer> {
  const n = new Uint8Array(NN);
  n.set(salt);
  const view = new DataView(n.buffer);
  view.setUint32(NN - 8, view.getUint32(NN - 8) ^ high);
  view.setUint32(NN - 4, view.getUint32(NN - 4) ^ low);
  return n;
}

function senderNonce(salt: Uint8Array, ctr: number): Uint8Array<ArrayBuffer> {
  return nonce(salt, Math.floor(ctr / TWO_POW_32), ctr % TWO_POW_32);
}

function receiverNonce(salt: Uint8Array, ctr: bigint): Uint8Array<ArrayBuffer> {
  return nonce(salt, Number(ctr >> 32n), Number(ctr & 0xffff_ffffn));
}

/**
 * Fingerprints of every `(kid, key)` a sender in this realm has used. Never evicted: when it is
 * full, new senders are refused (`ERR_LIMIT`) rather than forgetting a pair that could then be
 * reused. Mirrors the Rust core's process-wide registry.
 */
const usedSenderKeys = new Set<string>();
let senderRegistryLimit = DEFAULT_SENDER_REGISTRY_LIMIT;

function claimSenderKey(fingerprint: Uint8Array): void {
  const id = toHex(fingerprint);
  if (usedSenderKeys.has(id)) {
    throw new RtcError(
      'ERR_STATE',
      'this SFrame (kid, key) was already used by a sender; use a fresh kid and key',
    );
  }
  if (usedSenderKeys.size >= senderRegistryLimit) {
    throw new RtcError(
      'ERR_LIMIT',
      `SFrame sender registry is full (${senderRegistryLimit} pairs)`,
    );
  }
  usedSenderKeys.add(id);
}

/** Usage of this realm's registry of `(kid, key)` pairs used by {@link SframeSender}s. */
export function sframeRegistryUsage(): SframeRegistryUsage {
  const used = usedSenderKeys.size;
  return {
    used,
    remaining: Math.max(0, senderRegistryLimit - used),
    limit: senderRegistryLimit,
  };
}

/**
 * Set the registry cap (default 65,536, at most 1,048,576, and not below the pairs already
 * recorded). Entries are never evicted.
 *
 * @throws {RtcError} `ERR_MALFORMED` for a cap outside that range.
 */
export function configureSframeRegistry(maxSenders: number): void {
  if (
    !Number.isInteger(maxSenders) ||
    maxSenders < usedSenderKeys.size ||
    maxSenders > MAX_SENDER_REGISTRY_LIMIT
  ) {
    throw new RtcError(
      'ERR_MALFORMED',
      `SFrame registry cap must be an integer from ${usedSenderKeys.size} to ${MAX_SENDER_REGISTRY_LIMIT}`,
    );
  }
  senderRegistryLimit = maxSenders;
}

/** Everything one `encrypt` call needs from the current key, swapped in whole by `rotate`. */
interface SenderState {
  kid: bigint;
  kidField: KidField;
  material: KeyMaterial;
}

/**
 * Encrypts outgoing frames with one sender key. Safe for concurrent use: `encrypt` reserves its
 * counter and snapshots the key synchronously, so overlapping calls (and a racing `rotate`) never
 * share a nonce.
 *
 * Every sender needs a fresh `kid` and a fresh random base key of at least
 * {@link SFRAME_MIN_KEY_BYTES} bytes. Two senders with the same `(kid, key)` reuse AES-GCM
 * nonces, so a second one in this realm is refused (`ERR_STATE`). The key itself is never exposed,
 * so frames can only be encrypted through {@link encrypt} and its counter.
 */
export class SframeSender {
  #state: SenderState;
  #ctr = 0;
  readonly #suite: SframeCipherSuite;

  private constructor(state: SenderState, suite: SframeCipherSuite) {
    this.#state = state;
    this.#suite = suite;
  }

  /**
   * @param kid key id, `0 ..= 2^64 - 1`, never used before with `baseKey`.
   * @param baseKey fresh CSPRNG output, at least {@link SFRAME_MIN_KEY_BYTES} bytes (32 for
   *   {@link CIPHER_SUITE_AES256}).
   * @param options `cipherSuite`, default {@link CIPHER_SUITE}.
   * @throws {RtcError} `ERR_MALFORMED` for a short key or an invalid kid; `ERR_UNSUPPORTED` for an
   *   unknown suite; `ERR_STATE` if a sender already used this `(kid, baseKey)`; `ERR_LIMIT` when
   *   the registry is full (see {@link configureSframeRegistry}).
   */
  static async create(
    kid: bigint | number,
    baseKey: Uint8Array,
    options: SframeOptions = {},
  ): Promise<SframeSender> {
    const suite = options.cipherSuite ?? CIPHER_SUITE;
    const k = toKid(kid);
    assertBaseKey(baseKey, suite);
    const material = await deriveKeyMaterial(baseKey, k, suite);
    claimSenderKey(material.fingerprint);
    return new SframeSender({ kid: k, kidField: kidField(k), material }, suite);
  }

  get kid(): bigint {
    return this.#state.kid;
  }

  /** Frames encrypted under the current key (the next frame's counter). */
  get counter(): bigint {
    return BigInt(this.#ctr);
  }

  /** Whether this sender currently encrypts with `(kid, baseKey)`. */
  async usesKey(kid: bigint | number, baseKey: Uint8Array): Promise<boolean> {
    const k = toKid(kid);
    assertBaseKey(baseKey, this.#suite);
    if (k !== this.#state.kid) return false;
    const { fingerprint } = await deriveKeyMaterial(baseKey, k, this.#suite);
    return constantTimeEqual(fingerprint, this.#state.material.fingerprint);
  }

  /**
   * Switch to a new key and restart the counter at 0. `kid` must be strictly greater than the
   * current {@link kid}, so a rotation never brings back an earlier `(kid, key)`. Pass a fresh
   * random base key of at least {@link SFRAME_MIN_KEY_BYTES} bytes.
   *
   * @throws {RtcError} `ERR_STATE` if `kid` is not greater than the current kid or the pair was
   *   already used; `ERR_MALFORMED` for a short key or an invalid kid; `ERR_LIMIT` when the
   *   registry is full. On error the sender is unchanged.
   */
  async rotate(kid: bigint | number, baseKey: Uint8Array): Promise<void> {
    const k = toKid(kid);
    assertBaseKey(baseKey, this.#suite);
    this.#assertKidIncreases(k);
    const material = await deriveKeyMaterial(baseKey, k, this.#suite);
    // Re-check: another rotate() may have finished while the key was derived.
    this.#assertKidIncreases(k);
    claimSenderKey(material.fingerprint);
    this.#state = { kid: k, kidField: kidField(k), material };
    this.#ctr = 0;
  }

  #assertKidIncreases(kid: bigint): void {
    if (kid <= this.#state.kid) {
      throw new RtcError(
        'ERR_STATE',
        `SFrame rotate needs a kid greater than ${this.#state.kid} (got ${kid})`,
      );
    }
  }

  /**
   * Protect one frame: `clearPrefix` leading bytes stay readable (and authenticated), the rest
   * is encrypted. The output is a fresh buffer the caller owns.
   *
   * @throws {RtcError} `ERR_MALFORMED` unless `0 <= clearPrefix <= frame.length`; `ERR_LIMIT`
   *   when the counter is exhausted (rotate the key).
   */
  async encrypt(frame: Uint8Array, clearPrefix = 0): Promise<Uint8Array> {
    assertClearPrefix(clearPrefix, frame.length);
    if (this.#ctr >= MAX_SENDER_COUNTER)
      throw new RtcError('ERR_LIMIT', 'SFrame counter exhausted; rotate key');
    // Snapshot the key state synchronously so a concurrent rotate() cannot mix keys.
    const { kidField: kid, material } = this.#state;
    const ctr = this.#ctr++;
    const aadLength = clearPrefix + headerLength(kid, ctr);
    // The output is built in place: clear prefix, header, then the sealed body and tag.
    const out = new Uint8Array(aadLength + (frame.length - clearPrefix) + TAG);
    out.set(frame.subarray(0, clearPrefix));
    writeHeader(out, clearPrefix, kid, ctr);
    const sealed = await subtle().encrypt(
      {
        name: 'AES-GCM',
        iv: senderNonce(material.salt, ctr),
        additionalData: out.subarray(0, aadLength),
        tagLength: TAG * 8,
      },
      material.key,
      asArrayBufferView(frame.subarray(clearPrefix)),
    );
    out.set(new Uint8Array(sealed), aadLength);
    return out;
  }
}

/** Sliding replay window over the SFrame counters of one key. */
class ReplayWindow {
  #maxCtr = 0n;
  #window = 0n;
  #seen = false;

  /** @throws {RtcError} `ERR_REPLAY` for a counter already accepted or older than the window. */
  assertFresh(ctr: bigint): void {
    if (!this.#seen || ctr > this.#maxCtr) return;
    const distance = this.#maxCtr - ctr;
    if (distance >= REPLAY_WINDOW || ((this.#window >> distance) & 1n) === 1n)
      throw new RtcError('ERR_REPLAY', 'SFrame replay');
  }

  /** Records `ctr` after its frame authenticated. */
  accept(ctr: bigint): void {
    if (!this.#seen) {
      this.#seen = true;
      this.#maxCtr = ctr;
      this.#window = 1n;
    } else if (ctr > this.#maxCtr) {
      const shift = ctr - this.#maxCtr;
      this.#window =
        shift >= REPLAY_WINDOW ? 1n : ((this.#window << shift) | 1n) & REPLAY_MASK;
      this.#maxCtr = ctr;
    } else {
      this.#window |= 1n << (this.#maxCtr - ctr);
    }
  }
}

interface ReceiverKey {
  material: KeyMaterial;
  replay: ReplayWindow;
  /** Logical time of the last install or successful decrypt (LRU eviction). */
  lastUsed: number;
}

/** Replay state of a key that was evicted, replaced or removed. */
interface RetiredKey {
  fingerprint: Uint8Array;
  replay: ReplayWindow;
}

/**
 * Decrypts frames from any number of key ids; 128-frame replay window per kid. Holds up to 256
 * keys and evicts the least recently used one beyond that.
 */
export class SframeReceiver {
  readonly #keys = new Map<bigint, ReceiverKey>();
  /** Oldest first, at most {@link MAX_RETIRED} entries. */
  readonly #retired: RetiredKey[] = [];
  readonly #suite: SframeCipherSuite;
  #clock = 0;

  constructor(options: SframeOptions = {}) {
    this.#suite = options.cipherSuite ?? CIPHER_SUITE;
    suiteParams(this.#suite);
  }

  /**
   * Install (or re-install) the key for `kid`. Replay protection survives key changes, as in
   * the Rust core:
   * - re-installing the identical key keeps its replay window;
   * - a replaced, evicted or removed key is retired (fingerprint and window only) for the last
   *   256 retirements, and re-installing it restores its window;
   * - any other key starts a fresh window.
   *
   * @param baseKey at least {@link SFRAME_MIN_KEY_BYTES} bytes (32 for {@link CIPHER_SUITE_AES256}).
   * @throws {RtcError} `ERR_MALFORMED` for a short key or an invalid kid.
   */
  async setKey(kid: bigint | number, baseKey: Uint8Array): Promise<void> {
    const k = toKid(kid);
    assertBaseKey(baseKey, this.#suite);
    const material = await deriveKeyMaterial(baseKey, k, this.#suite);
    // Synchronous from here on, so concurrent setKey() calls cannot interleave.
    const now = this.#tick();
    const existing = this.#keys.get(k);
    if (
      existing &&
      constantTimeEqual(existing.material.fingerprint, material.fingerprint)
    ) {
      existing.lastUsed = now;
      return;
    }
    if (existing) this.#retire(k, existing);
    else if (this.#keys.size >= MAX_KEYS) this.#evictLeastRecentlyUsed();
    const replay = this.#takeRetired(material.fingerprint) ?? new ReplayWindow();
    this.#keys.set(k, { material, replay, lastUsed: now });
  }

  /**
   * Remove the key for `kid`; its replay window is retired as in {@link setKey}.
   *
   * @throws {RtcError} `ERR_MALFORMED` for an invalid kid.
   */
  removeKey(kid: bigint | number): void {
    const k = toKid(kid);
    const existing = this.#keys.get(k);
    if (existing) this.#retire(k, existing);
  }

  /** @throws {RtcError} `ERR_MALFORMED` for an invalid kid. */
  hasKey(kid: bigint | number): boolean {
    return this.#keys.has(toKid(kid));
  }

  /**
   * @param data a protected frame (`clearPrefix` readable bytes, header, ciphertext, tag).
   * @throws {RtcError} `ERR_MALFORMED` for a bad prefix or header; `ERR_NOT_FOUND` for an unknown
   *   kid; `ERR_REPLAY` for a repeated or too old counter; `ERR_AUTH` when the tag is wrong.
   */
  async decrypt(
    data: Uint8Array,
    clearPrefix = 0,
  ): Promise<{ kid: bigint; frame: Uint8Array }> {
    assertClearPrefix(clearPrefix, data.length);
    if (data.length < clearPrefix + 1 + TAG)
      throw new RtcError('ERR_MALFORMED', 'SFrame: too short');
    const { kid, ctr, length } = decodeHeader(data.subarray(clearPrefix));
    const rk = this.#keys.get(kid);
    if (!rk) throw new RtcError('ERR_NOT_FOUND', `SFrame key ${kid}`);
    rk.replay.assertFresh(ctr);
    const aadLength = clearPrefix + length;
    let body: ArrayBuffer;
    try {
      body = await subtle().decrypt(
        {
          name: 'AES-GCM',
          iv: receiverNonce(rk.material.salt, ctr),
          additionalData: asArrayBufferView(data.subarray(0, aadLength)),
          tagLength: TAG * 8,
        },
        rk.material.key,
        asArrayBufferView(data.subarray(aadLength)),
      );
    } catch {
      throw new RtcError('ERR_AUTH', 'SFrame authentication failed');
    }
    // Re-check: a concurrent decrypt of the same frame may have been accepted meanwhile.
    rk.replay.assertFresh(ctr);
    rk.replay.accept(ctr);
    rk.lastUsed = this.#tick();
    const frame = new Uint8Array(clearPrefix + body.byteLength);
    frame.set(data.subarray(0, clearPrefix));
    frame.set(new Uint8Array(body), clearPrefix);
    return { kid, frame };
  }

  #tick(): number {
    this.#clock += 1;
    return this.#clock;
  }

  #retire(kid: bigint, old: ReceiverKey): void {
    this.#keys.delete(kid);
    if (this.#retired.length >= MAX_RETIRED) this.#retired.shift();
    this.#retired.push({ fingerprint: old.material.fingerprint, replay: old.replay });
  }

  #evictLeastRecentlyUsed(): void {
    let lru: [bigint, ReceiverKey] | undefined;
    for (const entry of this.#keys)
      if (!lru || entry[1].lastUsed < lru[1].lastUsed) lru = entry;
    if (lru) this.#retire(lru[0], lru[1]);
  }

  /** Removes and returns the replay window of a retired key. */
  #takeRetired(fingerprint: Uint8Array): ReplayWindow | undefined {
    const index = this.#retired.findIndex((r) =>
      constantTimeEqual(r.fingerprint, fingerprint),
    );
    if (index < 0) return undefined;
    return this.#retired.splice(index, 1)[0]?.replay;
  }
}
