/**
 * Zero-dependency WebSocket server (RFC 6455), text frames only — exactly
 * what signaling needs. Enforces client masking, frame/message size limits,
 * fragment and frame-rate budgets, UTF-8 validity, control-frame and close-code
 * rules, origin checks, per-IP limits and backpressure.
 */
import { createHash } from 'node:crypto';
import type { IncomingMessage, Server } from 'node:http';
import { isIPv6 } from 'node:net';
import type { Duplex } from 'node:stream';

import { TypedEmitter } from '../../utils/helpers/emitter.js';

// RFC 6455 §1.3: the fixed GUID mixed into Sec-WebSocket-Accept.
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/**
 * Close the connection when this many bytes sit unsent in the socket buffer.
 * 4 MiB is ~30x the default message limit: enough to absorb a burst of
 * signaling fan-out, small enough that 10k slow consumers cannot exhaust memory.
 */
const MAX_BUFFERED = 4 * 1024 * 1024;
/** Frames allowed per message. Browsers never fragment small messages; 64 is generous. */
const MAX_FRAGMENTS = 64;
/**
 * Per-connection frame budget (token bucket). Every frame costs one token, including
 * empty and control frames, which the byte limits alone do not bound: 6 bytes on the
 * wire buy one frame of parser work.
 */
const FRAME_BURST = 1024;
const FRAME_REFILL_PER_SECOND = 512;
/** RFC 6455 §5.5: a control frame (close included) carries at most 125 bytes. */
const MAX_CLOSE_REASON_BYTES = 123; // 125 minus the 2-byte status code
/** How long a closing socket may linger before it is destroyed. */
const CLOSE_GRACE_MS = 1000;
/** Below this size a byte loop beats allocating an aligned buffer for word-wise XOR. */
const WORD_UNMASK_MIN_BYTES = 128;
const UINT32_RANGE = 0x1_0000_0000;
const MASK_BYTES = 4;
const KEY_PATTERN = /^[A-Za-z0-9+/]{22}==$/; // base64 of a 16-byte nonce

const Opcode = {
  Continuation: 0x0,
  Text: 0x1,
  Binary: 0x2,
  Close: 0x8,
  Ping: 0x9,
  Pong: 0xa,
} as const;
const FIN_BIT = 0x80;
const RSV_BITS = 0x70;
const OPCODE_BITS = 0x0f;
const MASK_BIT = 0x80;
const LENGTH_BITS = 0x7f;
const MAX_SHORT_LENGTH = 125;
const LENGTH_16_BIT = 126;
const LENGTH_64_BIT = 127;
const FIRST_CONTROL_OPCODE = 0x8;

const IS_LITTLE_ENDIAN = new Uint8Array(new Uint32Array([1]).buffer)[0] === 1;
// One shared decoder is safe: decode() without `stream` keeps no state between calls.
// ignoreBOM keeps a leading U+FEFF in the message instead of silently dropping it.
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const EMPTY = Buffer.alloc(0);

export const CloseCode = {
  Normal: 1000,
  GoingAway: 1001,
  ProtocolError: 1002,
  Unsupported: 1003,
  InvalidData: 1007,
  Policy: 1008,
  TooBig: 1009,
  Internal: 1011,
  TryAgainLater: 1013,
} as const;

export interface WsConnectionEvents {
  [k: string]: unknown[];
  message: [string];
  close: [code: number, reason: string];
}

declare const preparedBrand: unique symbol;
/** A text frame encoded once by {@link prepareText}, ready to send to many connections. */
export type PreparedMessage = Buffer & { readonly [preparedBrand]: true };

/**
 * Encode `text` as a single server text frame. Broadcasting the result with
 * {@link WsConnection.sendPrepared} encodes once instead of once per recipient.
 * The returned buffer must not be mutated.
 */
export function prepareText(text: string): PreparedMessage {
  return encodeFrame(Opcode.Text, text) as PreparedMessage;
}

export class WsConnection extends TypedEmitter<WsConnectionEvents> {
  readonly remoteAddress: string;
  readonly #socket: Duplex;
  readonly #maxMessageBytes: number;
  readonly #onClosed: (() => void) | undefined;
  // Incomplete frame bytes carried over between socket reads. Grows geometrically
  // (never past the declared frame size) so slow-dripped frames cost O(n), not O(n^2).
  #pending: Buffer = EMPTY;
  #pendingLength = 0;
  /** Bytes (from the start of the pending data) needed before parsing can progress. */
  #needed = 0;
  #fragments: Buffer[] = [];
  #fragmentBytes = 0;
  #frameTokens = FRAME_BURST;
  #lastRefillMs = performance.now();
  #destroyTimer: NodeJS.Timeout | undefined;
  #closed = false;

  constructor(
    socket: Duplex,
    remoteAddress: string,
    maxMessageBytes: number,
    onClosed?: () => void,
  ) {
    super();
    this.#socket = socket;
    this.remoteAddress = remoteAddress;
    this.#maxMessageBytes = maxMessageBytes;
    this.#onClosed = onClosed;
    socket.on('data', (chunk: Buffer) => {
      this.#onData(chunk);
    });
    // http.Server sockets are half-open capable: after the peer's FIN no 'close' follows
    // until we end our side too, so a client that just disconnects would leak the connection.
    socket.on('end', () => {
      this.#finish(CloseCode.GoingAway, 'socket ended');
      socket.end();
    });
    socket.on('close', () => {
      this.#finish(CloseCode.GoingAway, 'socket closed');
      clearTimeout(this.#destroyTimer);
    });
    socket.on('error', () => {
      this.#finish(CloseCode.GoingAway, 'socket error');
    });
  }

  get isOpen(): boolean {
    return !this.#closed;
  }

  send(text: string): void {
    this.#write(encodeFrame(Opcode.Text, text));
  }

  /** Send a frame built by {@link prepareText}; same backpressure rules as {@link send}. */
  sendPrepared(message: PreparedMessage): void {
    this.#write(message);
  }

  /**
   * Send a close frame and tear the connection down. A `code` that RFC 6455 forbids on
   * the wire (e.g. 1005, 1006) is replaced by 1011. `reason` is cut to 123 UTF-8 bytes
   * without splitting a character.
   */
  close(code: number = CloseCode.Normal, reason = ''): void {
    if (this.#closed) return;
    const sendable = isValidCloseCode(code) ? code : CloseCode.Internal;
    this.#socket.end(encodeFrame(Opcode.Close, closePayload(sendable, reason)));
    this.#finish(sendable, reason);
  }

  #write(data: Buffer): void {
    if (this.#closed) return;
    if (this.#socket.writableLength > MAX_BUFFERED) {
      this.close(CloseCode.TryAgainLater, 'slow consumer');
      return;
    }
    this.#socket.write(data);
  }

  #finish(code: number, reason: string): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#fragments = [];
    this.#fragmentBytes = 0;
    this.#resetPending();
    this.#destroyTimer = setTimeout(() => {
      this.#socket.destroy();
    }, CLOSE_GRACE_MS);
    this.#destroyTimer.unref();
    this.#onClosed?.();
    this.emit('close', code, reason);
  }

  #onData(chunk: Buffer): void {
    if (this.#closed) return;
    if (this.#pendingLength === 0) {
      this.#processFrames(chunk);
      return;
    }
    this.#appendPending(chunk);
    if (this.#pendingLength < this.#needed) return;
    this.#processFrames(this.#pending.subarray(0, this.#pendingLength));
  }

  #appendPending(data: Buffer): void {
    const total = this.#pendingLength + data.length;
    if (total > this.#pending.length) {
      const capacity = Math.min(
        Math.max(total, this.#pending.length * 2),
        Math.max(this.#needed, total),
      );
      const grown = Buffer.allocUnsafe(capacity);
      this.#pending.copy(grown, 0, 0, this.#pendingLength);
      this.#pending = grown;
    }
    data.copy(this.#pending, this.#pendingLength);
    this.#pendingLength = total;
  }

  #resetPending(): void {
    this.#pending = EMPTY;
    this.#pendingLength = 0;
    this.#needed = 0;
  }

  /** Parse every complete frame in `buf`; keep the incomplete tail for the next read. */
  #processFrames(buf: Buffer): void {
    this.#refillFrameBudget();
    let offset = 0;
    while (!this.#closed) {
      const consumed = this.#processFrame(buf, offset);
      if (consumed === 0) break;
      offset += consumed;
    }
    if (this.#closed) return;
    // The tail may be a view of the old pending buffer: reset first, then copy out of it.
    // A non-empty tail means #processFrame stopped on an incomplete frame and set #needed.
    const tail = buf.subarray(offset);
    const needed = this.#needed;
    this.#resetPending();
    if (tail.length === 0) return;
    this.#needed = needed;
    this.#appendPending(tail);
  }

  /** Bytes consumed, or 0 when the frame is incomplete or the connection was closed. */
  #processFrame(buf: Buffer, offset: number): number {
    const header = readHeader(buf, offset, this.#maxMessageBytes);
    if (typeof header === 'number') {
      this.close(header, describeViolation(header));
      return 0;
    }
    if ('needBytes' in header) {
      this.#needed = header.needBytes;
      return 0;
    }
    const total = header.headerBytes + header.payloadBytes;
    if (buf.length - offset < total) {
      this.#needed = total;
      return 0;
    }
    if (!this.#spendFrameToken()) {
      this.close(CloseCode.Policy, 'frame rate limit');
      return 0;
    }
    const maskOffset = offset + header.headerBytes - MASK_BYTES;
    const payload = unmask(buf, maskOffset, header.payloadBytes);
    this.#onFrame(header.fin, header.opcode, payload);
    return total;
  }

  #refillFrameBudget(): void {
    const now = performance.now();
    const refill = ((now - this.#lastRefillMs) / 1000) * FRAME_REFILL_PER_SECOND;
    this.#frameTokens = Math.min(FRAME_BURST, this.#frameTokens + refill);
    this.#lastRefillMs = now;
  }

  #spendFrameToken(): boolean {
    if (this.#frameTokens < 1) return false;
    this.#frameTokens -= 1;
    return true;
  }

  #onFrame(fin: boolean, opcode: number, payload: Buffer): void {
    if (opcode >= FIRST_CONTROL_OPCODE) this.#onControl(opcode, payload);
    else this.#onDataFrame(fin, opcode, payload);
  }

  #onControl(opcode: number, payload: Buffer): void {
    switch (opcode) {
      case Opcode.Close: {
        const parsed = parseClosePayload(payload);
        if (typeof parsed === 'number') this.close(parsed, describeViolation(parsed));
        else this.close(parsed.code, parsed.reason);
        return;
      }
      case Opcode.Ping:
        this.#write(encodeFrame(Opcode.Pong, payload));
        return;
      case Opcode.Pong:
        return;
      default:
        this.close(CloseCode.ProtocolError, 'unknown opcode');
    }
  }

  #onDataFrame(fin: boolean, opcode: number, payload: Buffer): void {
    if (opcode === Opcode.Binary) {
      this.close(CloseCode.Unsupported, 'binary frames not supported');
      return;
    }
    const startsMessage = opcode === Opcode.Text;
    const inMessage = this.#fragments.length > 0;
    if (startsMessage === inMessage) {
      this.close(
        CloseCode.ProtocolError,
        inMessage ? 'interleaved message' : 'unexpected continuation',
      );
      return;
    }
    this.#addFragment(fin, payload);
  }

  #addFragment(fin: boolean, payload: Buffer): void {
    if (this.#fragments.length >= MAX_FRAGMENTS) {
      this.close(CloseCode.Policy, 'too many fragments');
      return;
    }
    this.#fragmentBytes += payload.length;
    if (this.#fragmentBytes > this.#maxMessageBytes) {
      this.close(CloseCode.TooBig, 'message too big');
      return;
    }
    this.#fragments.push(payload);
    if (fin) this.#deliver();
  }

  #deliver(): void {
    const [first, ...rest] = this.#fragments;
    const data =
      first !== undefined && rest.length === 0
        ? first
        : Buffer.concat(this.#fragments, this.#fragmentBytes);
    this.#fragments = [];
    this.#fragmentBytes = 0;
    const text = decodeUtf8(data);
    if (text === undefined) this.close(CloseCode.InvalidData, 'invalid UTF-8');
    else this.emit('message', text);
  }
}

// ───────────── Frame encoding ─────────────

function headerSize(payloadBytes: number): number {
  if (payloadBytes <= MAX_SHORT_LENGTH) return 2;
  if (payloadBytes < 0x1_0000) return 4;
  return 10;
}

function writeHeader(out: Buffer, opcode: number, payloadBytes: number): void {
  out.writeUInt8(FIN_BIT | opcode, 0);
  if (payloadBytes <= MAX_SHORT_LENGTH) {
    out.writeUInt8(payloadBytes, 1);
  } else if (payloadBytes < 0x1_0000) {
    out.writeUInt8(LENGTH_16_BIT, 1);
    out.writeUInt16BE(payloadBytes, 2);
  } else {
    out.writeUInt8(LENGTH_64_BIT, 1);
    out.writeUInt32BE(Math.floor(payloadBytes / UINT32_RANGE), 2);
    out.writeUInt32BE(payloadBytes % UINT32_RANGE, 6);
  }
}

/** Build one unmasked, FIN-set server frame with a single allocation. */
function encodeFrame(opcode: number, payload: string | Buffer): Buffer {
  const isText = typeof payload === 'string';
  const payloadBytes = isText ? Buffer.byteLength(payload, 'utf8') : payload.length;
  const headerBytes = headerSize(payloadBytes);
  // allocUnsafe is safe: the header and payload below overwrite every byte.
  const out = Buffer.allocUnsafe(headerBytes + payloadBytes);
  writeHeader(out, opcode, payloadBytes);
  if (isText) out.write(payload, headerBytes, payloadBytes, 'utf8');
  else payload.copy(out, headerBytes);
  return out;
}

// ───────────── Frame parsing ─────────────

interface FrameHeader {
  fin: boolean;
  opcode: number;
  /** Bytes before the payload, masking key included. */
  headerBytes: number;
  payloadBytes: number;
}

interface Incomplete {
  /** Total bytes (from the frame start) required before parsing can progress. */
  needBytes: number;
}

interface Parsed {
  fin: boolean;
  opcode: number;
  payload: Buffer;
  consumed: number;
}

function isKnownOpcode(opcode: number): boolean {
  return opcode <= Opcode.Binary || (opcode >= Opcode.Close && opcode <= Opcode.Pong);
}

/** Close code for a violation visible in the first two header bytes, else undefined. */
function checkFirstBytes(b0: number, b1: number): number | undefined {
  const opcode = b0 & OPCODE_BITS;
  const isControl = opcode >= FIRST_CONTROL_OPCODE;
  // RSV bits: no extensions are negotiated. Clients MUST mask. Reserved opcodes are errors.
  if ((b0 & RSV_BITS) !== 0 || (b1 & MASK_BIT) === 0 || !isKnownOpcode(opcode)) {
    return CloseCode.ProtocolError;
  }
  // Control frames must be unfragmented and fit in 125 bytes.
  const fin = (b0 & FIN_BIT) !== 0;
  if (isControl && (!fin || (b1 & LENGTH_BITS) > MAX_SHORT_LENGTH)) {
    return CloseCode.ProtocolError;
  }
  return undefined;
}

function extendedLengthBytes(lengthCode: number): number {
  if (lengthCode === LENGTH_16_BIT) return 2;
  if (lengthCode === LENGTH_64_BIT) return 8;
  return 0;
}

function readPayloadLength(buf: Buffer, at: number, lengthCode: number): number {
  if (lengthCode === LENGTH_16_BIT) return buf.readUInt16BE(at);
  if (lengthCode === LENGTH_64_BIT) {
    // Two 32-bit reads avoid BigInt; anything with the high word set is far past any limit.
    return buf.readUInt32BE(at) * UINT32_RANGE + buf.readUInt32BE(at + 4);
  }
  return lengthCode;
}

/** Read the frame header at `offset`, or report what is missing / which rule broke. */
function readHeader(
  buf: Buffer,
  offset: number,
  maxBytes: number,
): FrameHeader | Incomplete | number {
  if (buf.length - offset < 2) return { needBytes: 2 };
  const b0 = buf.readUInt8(offset);
  const b1 = buf.readUInt8(offset + 1);
  const violation = checkFirstBytes(b0, b1);
  if (violation !== undefined) return violation;
  const lengthCode = b1 & LENGTH_BITS;
  const headerBytes = 2 + extendedLengthBytes(lengthCode) + MASK_BYTES;
  if (buf.length - offset < headerBytes) return { needBytes: headerBytes };
  const payloadBytes = readPayloadLength(buf, offset + 2, lengthCode);
  const opcode = b0 & OPCODE_BITS;
  // Control frames are capped at 125 bytes above; only data frames count against the limit.
  if (opcode < FIRST_CONTROL_OPCODE && payloadBytes > maxBytes) return CloseCode.TooBig;
  return { fin: (b0 & FIN_BIT) !== 0, opcode, headerBytes, payloadBytes };
}

/** Copy `length` payload bytes that follow the 4-byte mask at `maskOffset`, unmasked. */
function unmask(buf: Buffer, maskOffset: number, length: number): Buffer {
  const start = maskOffset + MASK_BYTES;
  if (length < WORD_UNMASK_MIN_BYTES) {
    const out = Buffer.allocUnsafe(length);
    for (let i = 0; i < length; i++) {
      out.writeUInt8(buf.readUInt8(start + i) ^ buf.readUInt8(maskOffset + (i & 3)), i);
    }
    return out;
  }
  // Word-wise XOR: copy into a 4-byte-aligned buffer, then XOR 32 bits at a time. The
  // mask word is read in native byte order so its memory layout matches the payload.
  const words = Math.ceil(length / 4);
  const backing = new ArrayBuffer(words * 4);
  new Uint8Array(backing).set(buf.subarray(start, start + length));
  const maskWord = new DataView(buf.buffer, buf.byteOffset, buf.length).getUint32(
    maskOffset,
    IS_LITTLE_ENDIAN,
  );
  const view = new Uint32Array(backing);
  for (let i = 0; i < words; i++) view[i] = ((view[i] ?? 0) ^ maskWord) >>> 0;
  return Buffer.from(backing, 0, length);
}

/** Returns a frame, `'incomplete'`, or a close code on violation. */
export function parseFrame(
  buf: Buffer,
  maxBytes: number,
): Parsed | 'incomplete' | number {
  const header = readHeader(buf, 0, maxBytes);
  if (typeof header === 'number') return header;
  if ('needBytes' in header) return 'incomplete';
  const consumed = header.headerBytes + header.payloadBytes;
  if (buf.length < consumed) return 'incomplete';
  const payload = unmask(buf, header.headerBytes - MASK_BYTES, header.payloadBytes);
  return { fin: header.fin, opcode: header.opcode, payload, consumed };
}

function describeViolation(code: number): string {
  if (code === CloseCode.TooBig) return 'message too big';
  if (code === CloseCode.InvalidData) return 'invalid UTF-8';
  return 'protocol error';
}

// ───────────── UTF-8 and close frames ─────────────

function decodeUtf8(bytes: Uint8Array): string | undefined {
  try {
    return UTF8.decode(bytes);
  } catch {
    return undefined;
  }
}

/** RFC 6455 §7.4: codes an endpoint may put in a close frame (1004-1006, 1015 and 1016-2999 may not). */
function isValidCloseCode(code: number): boolean {
  if (!Number.isInteger(code)) return false;
  return (
    (code >= 1000 && code <= 1003) ||
    (code >= 1007 && code <= 1014) ||
    (code >= 3000 && code <= 4999)
  );
}

/** Encode `reason` as UTF-8, cut at {@link MAX_CLOSE_REASON_BYTES} on a character boundary. */
function truncateUtf8(reason: string): Buffer {
  const bytes = Buffer.from(reason, 'utf8');
  if (bytes.length <= MAX_CLOSE_REASON_BYTES) return bytes;
  let end = MAX_CLOSE_REASON_BYTES;
  // A continuation byte (10xxxxxx) at the cut means the character straddles it: drop it whole.
  while (end > 0 && (bytes.readUInt8(end) & 0xc0) === 0x80) end--;
  return bytes.subarray(0, end);
}

function closePayload(code: number, reason: string): Buffer {
  const reasonBytes = truncateUtf8(reason);
  const payload = Buffer.allocUnsafe(2 + reasonBytes.length);
  payload.writeUInt16BE(code, 0);
  reasonBytes.copy(payload, 2);
  return payload;
}

/** The peer's close code and reason, or the close code to answer with on a violation. */
function parseClosePayload(payload: Buffer): { code: number; reason: string } | number {
  if (payload.length === 0) return { code: CloseCode.Normal, reason: '' };
  if (payload.length === 1) return CloseCode.ProtocolError;
  const code = payload.readUInt16BE(0);
  if (!isValidCloseCode(code)) return CloseCode.ProtocolError;
  const reason = decodeUtf8(payload.subarray(2));
  return reason === undefined ? CloseCode.InvalidData : { code, reason };
}

// ───────────── Server ─────────────

export interface WsServerOptions {
  path?: string;
  /** Largest accepted message in bytes (finite positive integer). Default 128 KiB. */
  maxMessageBytes?: number;
  /** Simultaneous connections accepted before answering 503. Default 10 000. */
  maxConnections?: number;
  /**
   * Maximum simultaneous connections from one client address (429 beyond it). Off by
   * default: behind a reverse proxy every client shares the proxy's address, so any finite
   * default here would silently throttle legitimate deployments. Pass a limit (the signaling
   * server does) when the socket address identifies the client.
   *
   * The key is the socket address with IPv4-mapped IPv6 (`::ffff:a.b.c.d`) folded into IPv4
   * and every other IPv6 address reduced to its /64 prefix, because one host usually owns a
   * whole /64 and could otherwise mint unlimited "distinct" addresses. Behind a proxy,
   * enforce per-client limits at the proxy instead.
   */
  maxConnectionsPerIp?: number;
  /**
   * Exact origins, or a predicate. A predicate that throws rejects the upgrade (403).
   *
   * SECURITY: omitting this allows ANY origin. If you authenticate WebSocket clients with
   * cookies (or any ambient credential such as HTTP auth or client certificates), a hostile
   * web page can then open the socket from a victim's browser: Cross-Site WebSocket
   * Hijacking. Set an allow-list in that case. Non-browser clients send no `Origin` header;
   * the array form rejects them, so use a predicate if you need to accept both.
   */
  allowedOrigins?: readonly string[] | ((origin: string | undefined) => boolean);
  /**
   * Called when `'error'` is emitted and nobody listens. Default: ignore. Errors here can be
   * provoked by remote input (for example a throwing `allowedOrigins` predicate), so unlike
   * a plain `EventEmitter` they never crash the process. Route them to your logger.
   */
  onUnhandledError?: (error: unknown) => void;
}

export interface WsServerEvents {
  [k: string]: unknown[];
  connection: [WsConnection, IncomingMessage];
  /** An unexpected failure while handling an upgrade (the socket was destroyed). */
  error: [error: unknown];
}

interface ResolvedOptions {
  path: string;
  maxMessageBytes: number;
  maxConnections: number;
  maxConnectionsPerIp: number;
  allowedOrigins: WsServerOptions['allowedOrigins'] | undefined;
}

/** An HTTP response that refuses the upgrade. */
interface Rejection {
  status: number;
  text: string;
  /** Extra header lines, each ending in CRLF. */
  headers: string;
}

const BAD_REQUEST: Rejection = { status: 400, text: 'Bad Request', headers: '' };
const FORBIDDEN: Rejection = { status: 403, text: 'Forbidden', headers: '' };
const NOT_FOUND: Rejection = { status: 404, text: 'Not Found', headers: '' };
const UPGRADE_REQUIRED: Rejection = {
  status: 426,
  text: 'Upgrade Required',
  headers: 'Sec-WebSocket-Version: 13\r\n',
};
const TOO_MANY_REQUESTS: Rejection = {
  status: 429,
  text: 'Too Many Requests',
  headers: '',
};
const UNAVAILABLE: Rejection = { status: 503, text: 'Service Unavailable', headers: '' };

export class WsServer extends TypedEmitter<WsServerEvents> {
  readonly #connections = new Set<WsConnection>();
  readonly #perAddress = new Map<string, number>();
  readonly #detachers = new Set<() => void>();
  readonly #opts: ResolvedOptions;

  constructor(options: WsServerOptions = {}) {
    super({ onUnhandledError: options.onUnhandledError ?? ignoreError });
    this.#opts = {
      path: options.path ?? '/',
      maxMessageBytes: positiveInteger(
        'maxMessageBytes',
        options.maxMessageBytes,
        128 * 1024,
      ),
      maxConnections: positiveInteger('maxConnections', options.maxConnections, 10_000),
      maxConnectionsPerIp: positiveInteger(
        'maxConnectionsPerIp',
        options.maxConnectionsPerIp,
        Number.POSITIVE_INFINITY,
      ),
      allowedOrigins: options.allowedOrigins,
    };
  }

  get size(): number {
    return this.#connections.size;
  }

  /** Handle `upgrade` events of `server`. Call {@link detach} (or {@link close}) to undo. */
  attach(server: Server): void {
    const onUpgrade = (req: IncomingMessage, socket: Duplex, head: Buffer): void => {
      this.handleUpgrade(req, socket, head);
    };
    server.on('upgrade', onUpgrade);
    this.#detachers.add(() => server.off('upgrade', onUpgrade));
  }

  /** Stop handling upgrades on every attached server. Open connections stay open. */
  detach(): void {
    for (const detach of this.#detachers) detach();
    this.#detachers.clear();
  }

  handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    // Node removes the HTTP parser's socket 'error' listeners before emitting 'upgrade'.
    // Without this, a peer reset on any path below is an uncaught ECONNRESET.
    socket.on('error', () => {
      socket.destroy();
    });
    try {
      this.#upgrade(req, socket, head);
    } catch (err) {
      socket.destroy();
      this.emit('error', err);
    }
  }

  closeAll(code: number = CloseCode.GoingAway, reason = 'server shutdown'): void {
    for (const c of this.#connections) c.close(code, reason);
  }

  /** {@link detach} and close every connection. */
  close(code: number = CloseCode.GoingAway, reason = 'server shutdown'): void {
    this.detach();
    this.closeAll(code, reason);
  }

  #upgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    if (socket.destroyed) return;
    // No address means the peer is already gone; counting it under a shared bucket would
    // let one such peer starve the rest.
    const address = req.socket.remoteAddress;
    if (address === undefined) {
      rejectUpgrade(socket, BAD_REQUEST);
      return;
    }
    const key = addressKey(address);
    const rejection = this.#findRejection(req, key);
    if (rejection) {
      rejectUpgrade(socket, rejection);
      return;
    }
    socket.write(handshakeResponse(req.headers['sec-websocket-key']));
    (socket as Duplex & { setNoDelay?: (v: boolean) => void }).setNoDelay?.(true);
    const conn: WsConnection = new WsConnection(
      socket,
      address,
      this.#opts.maxMessageBytes,
      () => {
        this.#release(conn, key);
      },
    );
    this.#connections.add(conn);
    this.#perAddress.set(key, (this.#perAddress.get(key) ?? 0) + 1);
    // Listeners attach during 'connection'; `head` is replayed afterwards (and read
    // asynchronously), so a message pipelined with the handshake is never lost.
    this.emit('connection', conn, req);
    if (head.length > 0 && conn.isOpen) socket.unshift(head);
  }

  #release(conn: WsConnection, address: string): void {
    this.#connections.delete(conn);
    const remaining = (this.#perAddress.get(address) ?? 1) - 1;
    if (remaining > 0) this.#perAddress.set(address, remaining);
    else this.#perAddress.delete(address);
  }

  #findRejection(req: IncomingMessage, key: string): Rejection | null {
    return (
      checkTarget(req.url, this.#opts.path) ??
      checkHandshakeHeaders(req) ??
      this.#checkOrigin(req.headers.origin) ??
      this.#checkCapacity(key)
    );
  }

  /** Fails closed: a throwing predicate (e.g. `new URL(undefined)`) rejects the upgrade. */
  #checkOrigin(origin: string | undefined): Rejection | null {
    const allowed = this.#opts.allowedOrigins;
    if (allowed === undefined) return null;
    try {
      const isAllowed =
        typeof allowed === 'function'
          ? allowed(origin)
          : origin !== undefined && allowed.includes(origin);
      return isAllowed ? null : FORBIDDEN;
    } catch (err) {
      this.emit('error', err);
      return FORBIDDEN;
    }
  }

  #checkCapacity(key: string): Rejection | null {
    if (this.#connections.size >= this.#opts.maxConnections) return UNAVAILABLE;
    const open = this.#perAddress.get(key) ?? 0;
    return open >= this.#opts.maxConnectionsPerIp ? TOO_MANY_REQUESTS : null;
  }
}

function ignoreError(): void {
  // Deliberately empty: see WsServerOptions.onUnhandledError.
}

/** A finite positive integer, or `fallback` when `value` is undefined. */
function positiveInteger(
  name: string,
  value: number | undefined,
  fallback: number,
): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive integer, got ${String(value)}`);
  }
  return value;
}

const IPV6_GROUPS = 8;
const IPV6_PREFIX_GROUPS = 4; // /64
const IPV4_MAPPED_GROUP = 0xffff;

/** Expand an IPv6 literal (no zone id) to eight 16-bit groups. */
function ipv6Groups(address: string): number[] {
  const [head = '', tail] = address.split('::');
  const toGroups = (part: string): number[] =>
    part === '' ? [] : part.split(':').flatMap(parseGroup);
  const front = toGroups(head);
  const back = tail === undefined ? [] : toGroups(tail);
  const zeros = new Array<number>(Math.max(0, IPV6_GROUPS - front.length - back.length));
  return [...front, ...zeros.fill(0), ...back];
}

/** One textual group as numbers; an embedded dotted IPv4 yields two groups. */
function parseGroup(group: string): number[] {
  if (!group.includes('.')) return [Number.parseInt(group, 16)];
  const [a = 0, b = 0, c = 0, d = 0] = group.split('.').map(Number);
  return [a * 256 + b, c * 256 + d];
}

/**
 * Key under which a client's connections are counted. IPv4-mapped IPv6 becomes plain IPv4
 * (dual-stack listeners report IPv4 clients that way, which would otherwise split one host
 * across two buckets); other IPv6 addresses collapse to their /64 prefix.
 */
export function addressKey(address: string): string {
  const bare = address.split('%')[0] ?? address; // strip a zone id such as %eth0
  if (!isIPv6(bare)) return bare;
  const groups = ipv6Groups(bare);
  const isMapped =
    groups.slice(0, 5).every((g) => g === 0) && groups[5] === IPV4_MAPPED_GROUP;
  if (isMapped) {
    const [hi = 0, lo = 0] = groups.slice(6);
    return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  }
  return `${groups
    .slice(0, IPV6_PREFIX_GROUPS)
    .map((g) => g.toString(16))
    .join(':')}::/64`;
}

/**
 * Match the request target against the configured path. Compared as a raw string rather
 * than through `new URL()`, which throws on `//` and would read `//host/ws` as host `host`.
 */
function checkTarget(target: string | undefined, path: string): Rejection | null {
  if (target === undefined || !target.startsWith('/') || target.startsWith('//')) {
    return BAD_REQUEST;
  }
  const queryStart = target.indexOf('?');
  const pathname = queryStart === -1 ? target : target.slice(0, queryStart);
  return pathname === path ? null : NOT_FOUND;
}

/** True when the comma-separated header `value` contains `token` (case-insensitive). */
function hasToken(value: string | undefined, token: string): boolean {
  if (value === undefined) return false;
  return value
    .toLowerCase()
    .split(',')
    .some((part) => part.trim() === token);
}

function checkHandshakeHeaders(req: IncomingMessage): Rejection | null {
  const { headers } = req;
  const key = headers['sec-websocket-key'];
  if (
    req.method !== 'GET' ||
    !hasToken(headers.upgrade, 'websocket') ||
    !hasToken(headers.connection, 'upgrade') ||
    typeof key !== 'string' ||
    !KEY_PATTERN.test(key)
  ) {
    return BAD_REQUEST;
  }
  return headers['sec-websocket-version'] === '13' ? null : UPGRADE_REQUIRED;
}

function handshakeResponse(key: string | undefined): string {
  // SHA-1 is mandated by RFC 6455 §4.2.2 for this handshake; it is not a security primitive
  // here. `key` was validated by checkHandshakeHeaders before this point.
  const accept = createHash('sha1')
    .update(`${key ?? ''}${GUID}`)
    .digest('base64');
  return `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`;
}

/**
 * Answer with an HTTP error, then destroy the socket once the response is flushed.
 * Ending alone leaves the socket half-open until the peer closes, which a hostile
 * peer never does (file-descriptor exhaustion); the timer covers a peer that never reads.
 */
function rejectUpgrade(socket: Duplex, rejection: Rejection): void {
  const timer = setTimeout(() => {
    socket.destroy();
  }, CLOSE_GRACE_MS);
  timer.unref();
  socket.once('close', () => {
    clearTimeout(timer);
  });
  const { status, text, headers } = rejection;
  socket.end(
    `HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n${headers}\r\n`,
    () => {
      socket.destroy();
    },
  );
}
