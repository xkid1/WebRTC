/**
 * Loader for the Rust core compiled to `wasm32-unknown-unknown`.
 * The module exposes a small C ABI (see `rust/src/bindings/wasm.rs`); this
 * file is the entire glue — no wasm-bindgen, no generated code.
 *
 *   const core = await loadWasmCore(new URL('@xkid1/webrtc/browser/rtcstack.wasm', import.meta.url));
 *   const sdp = core.parseSdp(offer.sdp);
 */
import { SFRAME_MIN_KEY_BYTES } from '../../libs/e2ee/sframe.js';
import { utf8 } from '../../utils/helpers/bytes.js';
import { RtcError } from '../../utils/helpers/errors.js';

// Input caps, checked before anything is copied into wasm memory so a hostile
// or buggy caller cannot make the module grow its heap without bound.

/** Same cap as the Rust SDP parser (`MAX_SDP_BYTES` in rust/src/libs/sdp/model.rs). */
const MAX_SDP_BYTES = 256 * 1024;
/** `serializeSdp` input: the JSON model is more verbose than the SDP it produces. */
const MAX_SDP_MODEL_JSON_BYTES = 1024 * 1024;
/** One `a=candidate` value; real ones are a few hundred bytes. */
const MAX_CANDIDATE_BYTES = 4 * 1024;
/** Largest plaintext encoded frame accepted for SFrame encryption. */
const MAX_SFRAME_FRAME_BYTES = 4 * 1024 * 1024;
/** SFrame header (1 + 8-byte kid + 8-byte counter) plus the 16-byte AES-GCM tag. */
const MAX_SFRAME_OVERHEAD_BYTES = 1 + 8 + 8 + 16;
/** Largest SFrame base key accepted; real keys are 16 or 32 bytes. */
const MAX_SFRAME_KEY_BYTES = 1024;
const PUBLIC_KEY_BYTES = 32;
/**
 * Longest module error text, in characters, that reaches an `RtcError` (including the `...`
 * marking a cut). Sanitising turns each input byte into at most one character.
 */
const MAX_ERROR_TEXT_LENGTH = 256;
const TRUNCATION_MARK = '...';
const U32_MAX = 0xffff_ffff;
/** A module error line: `ERR_<CODE>: <detail>`. */
const MODULE_ERROR_LINE = /^ERR_[A-Z_]+: /;

interface InputLimit {
  what: string;
  maxBytes: number;
}

const SDP_INPUT: InputLimit = { what: 'SDP', maxBytes: MAX_SDP_BYTES };
const SDP_MODEL_INPUT: InputLimit = {
  what: 'SDP model',
  maxBytes: MAX_SDP_MODEL_JSON_BYTES,
};
const CANDIDATE_INPUT: InputLimit = {
  what: 'ICE candidate',
  maxBytes: MAX_CANDIDATE_BYTES,
};
const SFRAME_KEY_INPUT: InputLimit = {
  what: 'SFrame key',
  maxBytes: MAX_SFRAME_KEY_BYTES,
};
const SFRAME_FRAME_INPUT: InputLimit = {
  what: 'SFrame frame',
  maxBytes: MAX_SFRAME_FRAME_BYTES,
};
const SFRAME_PROTECTED_INPUT: InputLimit = {
  what: 'SFrame protected frame',
  maxBytes: MAX_SFRAME_FRAME_BYTES + MAX_SFRAME_OVERHEAD_BYTES,
};

/**
 * Raw C ABI of the module. Pointers are wasm32 addresses and reach JS as
 * signed i32, so they are normalised with `>>> 0` before use.
 *
 * @internal Exported for tests only; not part of the package API.
 */
export interface WasmExports {
  memory: WebAssembly.Memory;
  /** Returns 0 (null) only when the allocation fails. */
  rtc_alloc(len: number): number;
  /** `len` must be exactly the length passed to `rtc_alloc`; otherwise nothing is freed. */
  rtc_free(ptr: number, len: number): void;
  rtc_result_ptr(): number;
  rtc_result_len(): number;
  rtc_sdp_parse(ptr: number, len: number): number;
  rtc_sdp_serialize(ptr: number, len: number): number;
  rtc_candidate_parse(ptr: number, len: number): number;
  rtc_quality_score(loss: number, jitter: number, rtt: number): number;
  rtc_safety_number(a: number, b: number): number;
  /**
   * Returns handle 0 for a short key, a `(kid, key)` already used, or a full table. On every
   * 0 return the module replaces the result with a fresh `ERR_<CODE>: <detail>` line.
   */
  rtc_sframe_sender_new(kid: number, key: number, keyLen: number): number;
  rtc_sframe_encrypt(handle: number, ptr: number, len: number, prefix: number): number;
  /** Returns handle 0 when the table is full, with a fresh `ERR_LIMIT: <detail>` result line. */
  rtc_sframe_receiver_new(): number;
  rtc_sframe_receiver_set_key(
    handle: number,
    kid: number,
    key: number,
    keyLen: number,
  ): number;
  rtc_sframe_decrypt(handle: number, ptr: number, len: number, prefix: number): number;
  /** Frees the handle and clears the result buffer. */
  rtc_handle_free(handle: number): void;
}

/** Every function export the loader calls. A `Record`, so adding one to {@link WasmExports} forces it here. */
const FUNCTION_EXPORTS: Record<Exclude<keyof WasmExports, 'memory'>, true> = {
  rtc_alloc: true,
  rtc_free: true,
  rtc_result_ptr: true,
  rtc_result_len: true,
  rtc_sdp_parse: true,
  rtc_sdp_serialize: true,
  rtc_candidate_parse: true,
  rtc_quality_score: true,
  rtc_safety_number: true,
  rtc_sframe_sender_new: true,
  rtc_sframe_encrypt: true,
  rtc_sframe_receiver_new: true,
  rtc_sframe_receiver_set_key: true,
  rtc_sframe_decrypt: true,
  rtc_handle_free: true,
};

/** Not freed automatically: call {@link free} when done. */
export interface WasmSframeSender {
  /** Throws `ERR_LIMIT` for frames over 4 MiB and `ERR_CLOSED` after {@link free}. */
  encrypt(frame: Uint8Array, clearPrefix: number): Uint8Array;
  /**
   * Releases the module handle. Idempotent. Never throws: if the instance has trapped, the
   * handle is only marked dead (the module is unusable anyway).
   */
  free(): void;
}

/** Not freed automatically: call {@link free} when done. */
export interface WasmSframeReceiver {
  /**
   * `kid` must be a u32 and `key` at least 16 bytes (at most 1 KiB). The caller keeps owning
   * `key`; zero it (`key.fill(0)`) once it is no longer needed.
   */
  setKey(kid: number, key: Uint8Array): void;
  /** Throws `ERR_LIMIT` for input over the 4 MiB frame cap plus SFrame overhead. */
  decrypt(data: Uint8Array, clearPrefix: number): Uint8Array;
  /** Releases the module handle. Idempotent; never throws (see {@link WasmSframeSender.free}). */
  free(): void;
}

/**
 * Synchronous API over one wasm instance. Byte inputs must be `Uint8Array`s (`ERR_MALFORMED`
 * otherwise). If the module traps, the instance is unusable: every later call throws
 * `ERR_STATE`, so load a new one.
 */
export interface WasmCore {
  /** Throws `ERR_LIMIT` for SDP over 256 KiB (UTF-8 bytes), matching the Rust parser. */
  parseSdp(sdp: string): unknown;
  /** Throws `ERR_MALFORMED` if `model` is not a JSON-serialisable object, `ERR_LIMIT` over 1 MiB of JSON. */
  serializeSdp(model: unknown): string;
  /** Throws `ERR_LIMIT` for candidates over 4 KiB. */
  parseCandidate(candidate: string): unknown;
  qualityScore(lossPct: number, jitterMs: number, rttMs: number): number;
  safetyNumber(a: Uint8Array, b: Uint8Array): string;
  /**
   * Synchronous SFrame sender (useful inside encoded-transform workers).
   *
   * Every sender needs a fresh `kid` (a u32) and a fresh random `key` of at least 16 bytes.
   * Two senders with the same `(kid, key)` reuse AES-GCM nonces, so the module refuses a pair
   * it has already seen. To re-key, create a new sender with a new kid and a new key, then
   * `free()` the old one.
   *
   * The caller keeps owning `key`: the loader copies it into module memory for this call only
   * (the module wipes that copy when it frees it). Zero your own array (`key.fill(0)`) once it
   * is no longer needed. The sender is not freed automatically; call `free()`.
   *
   * @throws {RtcError} `ERR_MALFORMED` if `kid` is not a u32 or `key` is shorter than 16 bytes;
   *   `ERR_LIMIT` for keys over 1 KiB; otherwise the module's code (`ERR_MALFORMED`,
   *   `ERR_STATE` for a reused pair, `ERR_LIMIT` when its tables are full).
   */
  createSframeSender(kid: number, key: Uint8Array): WasmSframeSender;
  /**
   * Not freed automatically; call `free()`.
   *
   * @throws {RtcError} `ERR_LIMIT` when the module's handle table is full.
   */
  createSframeReceiver(): WasmSframeReceiver;
}

/**
 * Fetches (if needed), instantiates and binds the wasm core.
 *
 * @throws {RtcError} `ERR_IO` if fetching fails or returns a non-2xx status; `ERR_UNSUPPORTED`
 *   if the bytes are not a valid wasm module or lack an export the loader needs.
 */
export async function loadWasmCore(
  source: URL | string | ArrayBuffer | Response | Promise<Response>,
): Promise<WasmCore> {
  const instance =
    source instanceof ArrayBuffer
      ? await instantiate(source)
      : await instantiateResponse(await fetchWasm(source));
  return bindWasmCore(instance.exports);
}

async function fetchWasm(
  source: URL | string | Response | Promise<Response>,
): Promise<Response> {
  let res: Response;
  try {
    res =
      source instanceof Response || source instanceof Promise
        ? await source
        : await fetch(source);
  } catch (err) {
    throw new RtcError('ERR_IO', 'failed to fetch wasm', { cause: err });
  }
  if (!res.ok) throw new RtcError('ERR_IO', `failed to fetch wasm (${res.status})`);
  return res;
}

async function instantiateResponse(res: Response): Promise<WebAssembly.Instance> {
  const isStreamable =
    typeof WebAssembly.instantiateStreaming === 'function' &&
    res.headers.get('content-type') === 'application/wasm';
  if (!isStreamable) return instantiate(await res.arrayBuffer());
  try {
    return (await WebAssembly.instantiateStreaming(res, {})).instance;
  } catch (err) {
    throw new RtcError('ERR_UNSUPPORTED', 'failed to instantiate the wasm core', {
      cause: err,
    });
  }
}

async function instantiate(bytes: ArrayBuffer): Promise<WebAssembly.Instance> {
  try {
    return (await WebAssembly.instantiate(bytes, {})).instance;
  } catch (err) {
    throw new RtcError('ERR_UNSUPPORTED', 'failed to instantiate the wasm core', {
      cause: err,
    });
  }
}

/**
 * Wraps the raw exports in the {@link WasmCore} API after checking that they match the ABI.
 *
 * @internal Exported for tests only; use {@link loadWasmCore}.
 * @throws {RtcError} `ERR_UNSUPPORTED` if an export is missing or has the wrong kind.
 */
export function bindWasmCore(exports: WebAssembly.Exports): WasmCore {
  assertWasmExports(exports);
  const ctx: ModuleContext = { wasm: exports, guard: createTrapGuard() };
  const { guard } = ctx;
  return {
    parseSdp: (sdp) =>
      guard.run(
        () =>
          JSON.parse(
            callWithText(ctx, sdp, SDP_INPUT, (ptr, len) =>
              exports.rtc_sdp_parse(ptr, len),
            ),
          ) as unknown,
      ),
    serializeSdp: (model) =>
      guard.run(() =>
        callWithText(ctx, stringifyModel(model), SDP_MODEL_INPUT, (ptr, len) =>
          exports.rtc_sdp_serialize(ptr, len),
        ),
      ),
    parseCandidate: (candidate) =>
      guard.run(
        () =>
          JSON.parse(
            callWithText(ctx, candidate, CANDIDATE_INPUT, (ptr, len) =>
              exports.rtc_candidate_parse(ptr, len),
            ),
          ) as unknown,
      ),
    qualityScore: (lossPct, jitterMs, rttMs) =>
      guard.run(() => exports.rtc_quality_score(lossPct, jitterMs, rttMs)),
    safetyNumber: (a, b) => guard.run(() => safetyNumberOf(ctx, a, b)),
    createSframeSender: (kid, key) => guard.run(() => createSender(ctx, kid, key)),
    createSframeReceiver: () => guard.run(() => createReceiver(ctx)),
  };
}

// ------------------------------------------------------------------ validation

function assertWasmExports(
  exports: WebAssembly.Exports,
): asserts exports is WebAssembly.Exports & WasmExports {
  if (!(exports.memory instanceof WebAssembly.Memory)) {
    throw new RtcError('ERR_UNSUPPORTED', 'wasm module does not export its memory');
  }
  for (const name of Object.keys(FUNCTION_EXPORTS)) {
    if (typeof exports[name] !== 'function') {
      throw new RtcError(
        'ERR_UNSUPPORTED',
        `wasm module is missing the ${name} function export`,
      );
    }
  }
}

function assertU32(value: number, what: string): void {
  if (!Number.isInteger(value) || value < 0 || value > U32_MAX) {
    throw new RtcError('ERR_MALFORMED', `${what} must be an integer in 0..=${U32_MAX}`);
  }
}

/** Typed callers cannot pass anything else, but JS callers can (e.g. an `ArrayBuffer` from `frame.data`). */
function assertBytes(value: unknown): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array))
    throw new RtcError('ERR_MALFORMED', 'input must be a Uint8Array');
}

function assertSframeKey(key: Uint8Array): void {
  if (key.length < SFRAME_MIN_KEY_BYTES) {
    throw new RtcError(
      'ERR_MALFORMED',
      `SFrame key must be at least ${SFRAME_MIN_KEY_BYTES} bytes`,
    );
  }
}

/**
 * Rejects oversize strings before encoding them. Every UTF-16 code unit becomes at least one
 * UTF-8 byte, so more code units than the byte limit is always too large.
 */
function assertTextWithin(text: unknown, limit: InputLimit): asserts text is string {
  if (typeof text !== 'string')
    throw new RtcError('ERR_MALFORMED', `${limit.what} must be a string`);
  if (text.length > limit.maxBytes) {
    throw new RtcError(
      'ERR_LIMIT',
      `${limit.what} too large (${text.length} UTF-16 code units, limit ${limit.maxBytes} UTF-8 bytes)`,
    );
  }
}

function stringifyModel(model: unknown): string {
  if (typeof model !== 'object' || model === null) {
    throw new RtcError('ERR_MALFORMED', 'SDP model must be an object');
  }
  let json: string | undefined;
  try {
    // JSON.stringify returns undefined for some inputs (e.g. an object with a toJSON returning undefined).
    json = JSON.stringify(model) as string | undefined;
  } catch (err) {
    throw new RtcError('ERR_MALFORMED', 'SDP model is not JSON-serialisable', {
      cause: err,
    });
  }
  if (json === undefined)
    throw new RtcError('ERR_MALFORMED', 'SDP model is not JSON-serialisable');
  return json;
}

// ------------------------------------------------------------------ module plumbing

/** Runs calls into the module; after a trap the instance may hold borrowed state, so it is retired. */
interface TrapGuard {
  readonly run: <T>(call: () => T) => T;
  readonly isPoisoned: () => boolean;
  readonly poison: () => void;
}

function createTrapGuard(): TrapGuard {
  let poisoned = false;
  return {
    run: <T>(call: () => T): T => {
      if (poisoned)
        throw new RtcError('ERR_STATE', 'wasm core trapped earlier; load a new instance');
      try {
        return call();
      } catch (err) {
        if (!(err instanceof WebAssembly.RuntimeError)) throw err;
        poisoned = true;
        throw new RtcError('ERR_STATE', 'wasm core trapped; load a new instance', {
          cause: err,
        });
      }
    },
    isPoisoned: () => poisoned,
    poison: () => {
      poisoned = true;
    },
  };
}

interface ModuleContext {
  readonly wasm: WasmExports;
  readonly guard: TrapGuard;
}

type InputCall<T> = (ptr: number, len: number) => T;

/**
 * Copies already-validated `bytes` (see {@link assertInput}) into module memory for the duration of `use`. Never writes
 * through a null pointer, and never calls back into a module that trapped.
 */
function copyIn<T>(ctx: ModuleContext, bytes: Uint8Array, use: InputCall<T>): T {
  const { wasm, guard } = ctx;
  const len = bytes.length;
  const ptr = wasm.rtc_alloc(len) >>> 0;
  if (ptr === 0)
    throw new RtcError('ERR_LIMIT', `wasm allocation of ${len} bytes failed`);
  try {
    // Take memory.buffer only now: rtc_alloc may have grown memory and detached the old buffer.
    new Uint8Array(wasm.memory.buffer, ptr, len).set(bytes);
    return use(ptr, len);
  } catch (err) {
    if (err instanceof WebAssembly.RuntimeError) guard.poison();
    throw err;
  } finally {
    if (!guard.isPoisoned()) wasm.rtc_free(ptr, len);
  }
}

/** Checks the type and size of byte input before anything is allocated for it. */
function assertInput(bytes: unknown, limit: InputLimit): asserts bytes is Uint8Array {
  assertBytes(bytes);
  assertWithin(bytes.length, limit);
}

function assertWithin(byteLength: number, limit: InputLimit): void {
  if (byteLength > limit.maxBytes) {
    throw new RtcError(
      'ERR_LIMIT',
      `${limit.what} too large (${byteLength} > ${limit.maxBytes} bytes)`,
    );
  }
}

function readResult(wasm: WasmExports): Uint8Array {
  // Read pointer and length first: those calls may grow memory and detach an earlier buffer.
  const ptr = wasm.rtc_result_ptr() >>> 0;
  const len = wasm.rtc_result_len() >>> 0;
  return new Uint8Array(wasm.memory.buffer, ptr, len).slice();
}

const lenientUtf8 = new TextDecoder('utf-8');

/** Module errors can echo peer input (e.g. candidate tokens): keep bounded, printable ASCII only. */
function sanitiseErrorText(bytes: Uint8Array): string {
  const isCut = bytes.length > MAX_ERROR_TEXT_LENGTH;
  const kept = isCut
    ? bytes.subarray(0, MAX_ERROR_TEXT_LENGTH - TRUNCATION_MARK.length)
    : bytes;
  const printable = lenientUtf8.decode(kept).replace(/[^\x20-\x7e]/g, '?');
  return isCut ? `${printable}${TRUNCATION_MARK}` : printable;
}

/** Returns the call's result bytes, or throws the module's (sanitised) error when `code` is non-zero. */
function checkResult(wasm: WasmExports, code: number): Uint8Array {
  const out = readResult(wasm);
  if (code !== 0) throw RtcError.from(new Error(sanitiseErrorText(out)));
  return out;
}

function callWithText(
  ctx: ModuleContext,
  text: string,
  limit: InputLimit,
  call: InputCall<number>,
): string {
  assertTextWithin(text, limit);
  const bytes = utf8.encode(text);
  assertWithin(bytes.length, limit);
  return utf8.decode(checkResult(ctx.wasm, copyIn(ctx, bytes, call)));
}

/**
 * Error for a constructor that returned handle 0. The module writes a fresh `ERR_<CODE>: <detail>`
 * line on every 0 return; use it, or `fallback` if the line is empty or not in that shape.
 */
function handleZeroError(wasm: WasmExports, fallback: string): RtcError {
  const line = sanitiseErrorText(readResult(wasm));
  return MODULE_ERROR_LINE.test(line)
    ? RtcError.from(new Error(line), 'ERR_LIMIT')
    : new RtcError('ERR_LIMIT', fallback);
}

/** A module handle that refuses use after `free()`: a freed id may be reused by another object. */
interface OwnedHandle {
  readonly get: () => number;
  readonly free: () => void;
}

function createOwnedHandle(
  ctx: ModuleContext,
  handleId: number,
  what: string,
): OwnedHandle {
  let isLive = true;
  return {
    get: () => {
      if (!isLive) throw new RtcError('ERR_CLOSED', `${what} was freed`);
      return handleId;
    },
    free: () => {
      if (!isLive) return;
      isLive = false;
      // After a trap the module's handle table may still be borrowed: leaking the handle is safer.
      if (ctx.guard.isPoisoned()) return;
      try {
        ctx.wasm.rtc_handle_free(handleId);
      } catch (err) {
        if (!(err instanceof WebAssembly.RuntimeError)) throw err;
        // free() runs in cleanup paths: retire the instance but do not throw.
        ctx.guard.poison();
      }
    },
  };
}

// ------------------------------------------------------------------ API pieces

function safetyNumberOf(ctx: ModuleContext, a: Uint8Array, b: Uint8Array): string {
  assertBytes(a);
  assertBytes(b);
  if (a.length !== PUBLIC_KEY_BYTES || b.length !== PUBLIC_KEY_BYTES) {
    throw new RtcError('ERR_MALFORMED', `public keys must be ${PUBLIC_KEY_BYTES} bytes`);
  }
  return copyIn(ctx, a, (ptrA) =>
    copyIn(ctx, b, (ptrB) =>
      utf8.decode(checkResult(ctx.wasm, ctx.wasm.rtc_safety_number(ptrA, ptrB))),
    ),
  );
}

function createSender(
  ctx: ModuleContext,
  kid: number,
  key: Uint8Array,
): WasmSframeSender {
  const { wasm, guard } = ctx;
  assertU32(kid, 'SFrame kid');
  assertInput(key, SFRAME_KEY_INPUT);
  assertSframeKey(key);
  const handleId = copyIn(ctx, key, (ptr, len) =>
    wasm.rtc_sframe_sender_new(kid, ptr, len),
  );
  if (handleId === 0)
    throw handleZeroError(
      wasm,
      'wasm core returned no SFrame sender handle (handle table full)',
    );
  const handle = createOwnedHandle(ctx, handleId, 'SFrame sender');
  return {
    encrypt: (frame, clearPrefix) =>
      guard.run(() => {
        assertU32(clearPrefix, 'clearPrefix');
        assertInput(frame, SFRAME_FRAME_INPUT);
        const id = handle.get();
        const code = copyIn(ctx, frame, (ptr, len) =>
          wasm.rtc_sframe_encrypt(id, ptr, len, clearPrefix),
        );
        return checkResult(wasm, code);
      }),
    free: handle.free,
  };
}

function createReceiver(ctx: ModuleContext): WasmSframeReceiver {
  const { wasm, guard } = ctx;
  const handleId = wasm.rtc_sframe_receiver_new();
  if (handleId === 0)
    throw handleZeroError(
      wasm,
      'wasm core returned no SFrame receiver handle (handle table full)',
    );
  const handle = createOwnedHandle(ctx, handleId, 'SFrame receiver');
  return {
    setKey: (kid, key) =>
      guard.run(() => {
        assertU32(kid, 'SFrame kid');
        assertInput(key, SFRAME_KEY_INPUT);
        assertSframeKey(key);
        const id = handle.get();
        const code = copyIn(ctx, key, (ptr, len) =>
          wasm.rtc_sframe_receiver_set_key(id, kid, ptr, len),
        );
        checkResult(wasm, code);
      }),
    decrypt: (data, clearPrefix) =>
      guard.run(() => {
        assertU32(clearPrefix, 'clearPrefix');
        assertInput(data, SFRAME_PROTECTED_INPUT);
        const id = handle.get();
        const code = copyIn(ctx, data, (ptr, len) =>
          wasm.rtc_sframe_decrypt(id, ptr, len, clearPrefix),
        );
        return checkResult(wasm, code);
      }),
    free: handle.free,
  };
}
