/** Helpers for WebSocket tests: hand-built client frames, a raw TCP client and a fake socket. */
import { once } from 'node:events';
import type { IncomingMessage } from 'node:http';
import { connect, type Socket } from 'node:net';
import { Duplex } from 'node:stream';

export const HANDSHAKE_KEY = 'dGhlIHNhbXBsZSBub25jZQ==';
const MASK = Buffer.from([0x11, 0x22, 0x33, 0x44]);

export interface FrameOptions {
  fin?: boolean;
  /** Length encoding; `auto` picks the shortest form. */
  lengthForm?: 'auto' | '7' | '16' | '64';
  /** Set to false to build an (illegal) unmasked client frame. */
  masked?: boolean;
  /** Extra bits OR-ed into the first byte (RSV flags). */
  rsv?: number;
}

/** Build one client-to-server frame by hand, independent of the code under test. */
export function clientFrame(
  opcode: number,
  payload: Buffer = Buffer.alloc(0),
  options: FrameOptions = {},
): Buffer {
  const { fin = true, lengthForm = 'auto', masked = true, rsv = 0 } = options;
  const maskBit = masked ? 0x80 : 0;
  const len = payload.length;
  const form = lengthForm === 'auto' ? shortestForm(len) : lengthForm;
  let lengthBytes: Buffer;
  if (form === '64') {
    lengthBytes = Buffer.alloc(9);
    lengthBytes.writeUInt8(maskBit | 127, 0);
    lengthBytes.writeBigUInt64BE(BigInt(len), 1);
  } else if (form === '16') {
    lengthBytes = Buffer.alloc(3);
    lengthBytes.writeUInt8(maskBit | 126, 0);
    lengthBytes.writeUInt16BE(len, 1);
  } else {
    lengthBytes = Buffer.from([maskBit | len]);
  }
  const first = Buffer.from([(fin ? 0x80 : 0) | rsv | opcode]);
  if (!masked) return Buffer.concat([first, lengthBytes, payload]);
  const body = Buffer.from(payload.map((byte, i) => byte ^ (MASK[i & 3] ?? 0)));
  return Buffer.concat([first, lengthBytes, MASK, body]);
}

function shortestForm(len: number): '7' | '16' | '64' {
  if (len > 0xffff) return '64';
  return len > 125 ? '16' : '7';
}

export const textFrame = (text: string, options?: FrameOptions): Buffer =>
  clientFrame(0x1, Buffer.from(text, 'utf8'), options);

export function closeFrame(code?: number, reason = ''): Buffer {
  if (code === undefined) return clientFrame(0x8);
  const payload = Buffer.alloc(2 + Buffer.byteLength(reason));
  payload.writeUInt16BE(code, 0);
  payload.write(reason, 2);
  return clientFrame(0x8, payload);
}

export interface ServerFrame {
  fin: boolean;
  opcode: number;
  payload: Buffer;
}

/** Decode unmasked server frames from `data`; returns the frames and the unread tail. */
export function readServerFrames(data: Buffer): { frames: ServerFrame[]; rest: Buffer } {
  const frames: ServerFrame[] = [];
  let off = 0;
  while (data.length - off >= 2) {
    const b1 = data.readUInt8(off + 1) & 0x7f;
    let header = 2;
    let len = b1;
    if (b1 === 126 && data.length - off >= 4) {
      len = data.readUInt16BE(off + 2);
      header = 4;
    } else if (b1 === 127 && data.length - off >= 10) {
      len = Number(data.readBigUInt64BE(off + 2));
      header = 10;
    } else if (b1 >= 126) break;
    if (data.length - off < header + len) break;
    frames.push({
      fin: (data.readUInt8(off) & 0x80) !== 0,
      opcode: data.readUInt8(off) & 0x0f,
      payload: data.subarray(off + header, off + header + len),
    });
    off += header + len;
  }
  return { frames, rest: data.subarray(off) };
}

export function parseClose(frame: ServerFrame): { code: number; reason: string } {
  return {
    code: frame.payload.readUInt16BE(0),
    reason: new TextDecoder('utf-8', { fatal: true }).decode(frame.payload.subarray(2)),
  };
}

export function upgradeRequest(
  overrides: { path?: string; headers?: Record<string, string> } = {},
): string {
  const headers: Record<string, string> = {
    'Host': 'localhost',
    'Upgrade': 'websocket',
    'Connection': 'Upgrade',
    'Sec-WebSocket-Version': '13',
    'Sec-WebSocket-Key': HANDSHAKE_KEY,
    ...overrides.headers,
  };
  const lines = Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`);
  return `GET ${overrides.path ?? '/ws'} HTTP/1.1\r\n${lines.join('')}\r\n`;
}

/** A TCP client that speaks raw WebSocket, with event-driven waits instead of polling. */
export class RawClient {
  readonly socket: Socket;
  statusLine = '';
  responseHeaders = new Map<string, string>();
  readonly #frames: ServerFrame[] = [];
  readonly #frameWaiters: (() => void)[] = [];
  readonly #closed: Promise<unknown>;
  #inbox: Buffer = Buffer.alloc(0);
  #handshakeDone = false;
  readonly #handshakeWaiters: (() => void)[] = [];

  private constructor(socket: Socket) {
    this.socket = socket;
    this.#closed = once(socket, 'close');
    socket.on('data', (chunk: Buffer) => {
      this.#onData(chunk);
    });
    socket.on('error', () => undefined); // resets are expected in some tests
  }

  /** Connect and send `request` (a full upgrade request, optionally with trailing bytes). */
  static async open(
    port: number,
    request: string | Buffer,
    options: { allowHalfOpen?: boolean } = {},
  ): Promise<RawClient> {
    const socket = connect({ port, host: '127.0.0.1', ...options });
    const client = new RawClient(socket);
    await once(socket, 'connect');
    socket.write(request);
    await client.handshake();
    return client;
  }

  /** Resolve once the HTTP response head has arrived (101 or an error). */
  handshake(): Promise<void> {
    if (this.#handshakeDone) return Promise.resolve();
    return new Promise((resolve) => {
      this.#handshakeWaiters.push(resolve);
    });
  }

  send(data: Buffer): void {
    this.socket.write(data);
  }

  /** Resolve with the next server frame. */
  async nextFrame(): Promise<ServerFrame> {
    for (;;) {
      const frame = this.#frames.shift();
      if (frame) return frame;
      await new Promise<void>((resolve) => {
        this.#frameWaiters.push(resolve);
      });
    }
  }

  /** Resolve with the next close frame, skipping anything before it. */
  async nextClose(): Promise<{ code: number; reason: string }> {
    for (;;) {
      const frame = await this.nextFrame();
      if (frame.opcode === 0x8) return parseClose(frame);
    }
  }

  closed(): Promise<unknown> {
    return this.#closed;
  }

  destroy(): void {
    this.socket.destroy();
  }

  #onData(chunk: Buffer): void {
    this.#inbox = Buffer.concat([this.#inbox, chunk]);
    if (!this.#handshakeDone) this.#readHead();
    if (!this.#handshakeDone) return;
    const { frames, rest } = readServerFrames(this.#inbox);
    this.#inbox = rest;
    this.#frames.push(...frames);
    for (const wake of this.#frameWaiters.splice(0)) wake();
  }

  #readHead(): void {
    const end = this.#inbox.indexOf('\r\n\r\n');
    if (end === -1) return;
    const [status = '', ...lines] = this.#inbox.subarray(0, end).toString().split('\r\n');
    this.statusLine = status;
    for (const line of lines) {
      const colon = line.indexOf(':');
      this.responseHeaders.set(
        line.slice(0, colon).toLowerCase(),
        line.slice(colon + 1).trim(),
      );
    }
    this.#inbox = this.#inbox.subarray(end + 4);
    this.#handshakeDone = true;
    for (const wake of this.#handshakeWaiters.splice(0)) wake();
  }
}

/** In-memory socket that records writes; `writableLength` can be forced to fake a slow peer. */
export class FakeSocket extends Duplex {
  readonly written: Buffer[] = [];
  /** Pretend `bytes` are queued in the socket buffer (a peer that does not read). */
  forceWritableLength(bytes: number): void {
    Object.defineProperty(this, 'writableLength', { value: bytes, configurable: true });
  }

  override _read(): void {
    // Input is injected with emit('data').
  }

  override _write(
    chunk: Buffer,
    _encoding: BufferEncoding,
    callback: (error?: Error | null) => void,
  ): void {
    this.written.push(chunk);
    callback();
  }

  /** Deliver bytes to the connection's 'data' listener exactly as given (no coalescing). */
  feed(data: Buffer): void {
    this.emit('data', data);
  }

  /** Every server frame written so far. */
  frames(): ServerFrame[] {
    return readServerFrames(Buffer.concat(this.written)).frames;
  }
}

/** Minimal stand-in for the request Node hands to an 'upgrade' listener. */
export function fakeRequest(
  path = '/ws',
  headers: Record<string, string> = {},
  /** `null` simulates a peer that already disconnected (no address). */
  remoteAddress: string | null = '203.0.113.7',
): IncomingMessage {
  return {
    url: path,
    method: 'GET',
    headers: {
      'upgrade': 'websocket',
      'connection': 'Upgrade',
      'sec-websocket-version': '13',
      'sec-websocket-key': HANDSHAKE_KEY,
      ...headers,
    },
    socket: { remoteAddress: remoteAddress ?? undefined },
  } as unknown as IncomingMessage;
}
