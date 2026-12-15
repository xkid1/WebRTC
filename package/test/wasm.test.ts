import { describe, expect, it, vi } from 'vitest';

import {
  bindWasmCore,
  loadWasmCore,
  type WasmExports,
} from '../src/apps/browser/wasm.js';
import { utf8 } from '../src/utils/helpers/bytes.js';

/** Fixed region where the fake module writes call results. */
const RESULT_BASE = 64;
const RESULT_CAPACITY = 900;
/** First address handed out by the fake allocator. */
const HEAP_BASE = 1024;
const PAGE_BYTES = 64 * 1024;
const MIB = 1024 * 1024;
const SFRAME_OVERHEAD = 33;

/**
 * In-memory stand-in for the Rust module: a bump allocator over a real
 * `WebAssembly.Memory`, a result buffer, and spies for every call.
 */
function fakeModule(pages = 16) {
  const memory = new WebAssembly.Memory({ initial: pages });
  let next = HEAP_BASE;
  let resultLen = 0;
  const setResult = (bytes: Uint8Array): void => {
    if (bytes.length > RESULT_CAPACITY) throw new Error('fake result too large');
    new Uint8Array(memory.buffer, RESULT_BASE, bytes.length).set(bytes);
    resultLen = bytes.length;
  };
  const read = (ptr: number, len: number): Uint8Array =>
    new Uint8Array(memory.buffer, ptr, len).slice();
  const ok = (json: string): number => {
    setResult(utf8.encode(json));
    return 0;
  };
  const exports = {
    memory,
    rtc_alloc: vi.fn((len: number): number => {
      const ptr = next;
      next += Math.max(len, 1);
      return ptr;
    }),
    rtc_free: vi.fn((_ptr: number, _len: number): void => undefined),
    rtc_result_ptr: vi.fn((): number => RESULT_BASE),
    rtc_result_len: vi.fn((): number => resultLen),
    rtc_sdp_parse: vi.fn((_ptr: number, _len: number): number => ok('{"version":0}')),
    rtc_sdp_serialize: vi.fn((_ptr: number, _len: number): number => ok('v=0\r\n')),
    rtc_candidate_parse: vi.fn((_ptr: number, _len: number): number => ok('{"port":9}')),
    rtc_quality_score: vi.fn((): number => 4.5),
    rtc_safety_number: vi.fn((_a: number, _b: number): number => ok('12345')),
    rtc_sframe_sender_new: vi.fn(
      (_kid: number, _key: number, _keyLen: number): number => 7,
    ),
    rtc_sframe_encrypt: vi.fn(
      (_h: number, ptr: number, len: number, _prefix: number): number => {
        setResult(read(ptr, len));
        return 0;
      },
    ),
    rtc_sframe_receiver_new: vi.fn((): number => 8),
    rtc_sframe_receiver_set_key: vi.fn(
      (_h: number, _kid: number, _key: number, _keyLen: number): number => {
        setResult(new Uint8Array(0));
        return 0;
      },
    ),
    rtc_sframe_decrypt: vi.fn(
      (_h: number, ptr: number, len: number, _prefix: number): number => {
        setResult(read(ptr, len));
        return 0;
      },
    ),
    rtc_handle_free: vi.fn((_h: number): void => undefined),
  } satisfies WasmExports;
  return { exports, memory, read, setResult, core: bindWasmCore(exports) };
}

/** Runs `fn` and returns what it threw. */
function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (err) {
    return err;
  }
  throw new Error('expected the call to throw');
}

const KEY = new Uint8Array(16).fill(0x42);

describe('wasm loader exports validation', () => {
  it('rejects a module without the expected exports', async () => {
    const emptyModule = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    // Exports one page of memory named "memory" and nothing else.
    const memoryOnlyModule = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07,
      0x0a, 0x01, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
    ]);

    await expect(loadWasmCore(emptyModule.buffer)).rejects.toMatchObject({
      code: 'ERR_UNSUPPORTED',
    });
    await expect(loadWasmCore(memoryOnlyModule.buffer)).rejects.toMatchObject({
      code: 'ERR_UNSUPPORTED',
    });
  });

  it('rejects a missing function or a memory export of the wrong kind', () => {
    const { exports } = fakeModule();

    const missing = { ...exports, rtc_free: undefined } as unknown as WebAssembly.Exports;
    const wrongMemory = {
      ...exports,
      memory: new ArrayBuffer(8),
    } as unknown as WebAssembly.Exports;

    expect(thrown(() => bindWasmCore(missing))).toMatchObject({
      code: 'ERR_UNSUPPORTED',
    });
    expect(thrown(() => bindWasmCore(wrongMemory))).toMatchObject({
      code: 'ERR_UNSUPPORTED',
    });
  });
});

describe('wasm loader input handling', () => {
  it('copies input into the allocation and frees it with the same pointer and length', () => {
    const { exports, core } = fakeModule();
    const sdp = 'v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\n';

    expect(core.parseSdp(sdp)).toEqual({ version: 0 });

    const len = utf8.encode(sdp).length;
    expect(exports.rtc_alloc).toHaveBeenCalledWith(len);
    expect(exports.rtc_sdp_parse).toHaveBeenCalledWith(HEAP_BASE, len);
    expect(exports.rtc_free).toHaveBeenCalledWith(HEAP_BASE, len);
  });

  it('writes input correctly when rtc_alloc grows memory', () => {
    const { exports, memory, read, setResult, core } = fakeModule(1);
    exports.rtc_alloc.mockImplementation(() => memory.grow(1) * PAGE_BYTES);
    exports.rtc_sdp_parse.mockImplementation((ptr: number, len: number) => {
      setResult(utf8.encode(JSON.stringify({ echo: utf8.decode(read(ptr, len)) })));
      return 0;
    });

    expect(core.parseSdp('v=0')).toEqual({ echo: 'v=0' });
    expect(exports.rtc_free).toHaveBeenCalledWith(PAGE_BYTES, 3);
  });

  it('throws ERR_LIMIT when rtc_alloc returns 0, without writing to memory or calling the module', () => {
    const { exports, memory, core } = fakeModule();
    exports.rtc_alloc.mockReturnValue(0);
    const sdp = 'v=0\r\n'.repeat(20);

    expect(thrown(() => core.parseSdp(sdp))).toMatchObject({
      name: 'RtcError',
      code: 'ERR_LIMIT',
    });

    expect(new Uint8Array(memory.buffer, 0, sdp.length).every((b) => b === 0)).toBe(true);
    expect(exports.rtc_sdp_parse).not.toHaveBeenCalled();
    expect(exports.rtc_free).not.toHaveBeenCalled();
  });

  it('frees the first buffer when a nested allocation fails', () => {
    const { exports, core } = fakeModule();
    exports.rtc_alloc.mockReturnValueOnce(HEAP_BASE).mockReturnValueOnce(0);

    const err = thrown(() =>
      core.safetyNumber(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)),
    );

    expect(err).toMatchObject({ code: 'ERR_LIMIT' });
    expect(exports.rtc_safety_number).not.toHaveBeenCalled();
    expect(exports.rtc_free).toHaveBeenCalledTimes(1);
    expect(exports.rtc_free).toHaveBeenCalledWith(HEAP_BASE, 32);
  });

  it('rejects SDP over 256 KiB (UTF-8 bytes) before encoding or allocating', () => {
    const { exports, core } = fakeModule();
    const encode = vi.spyOn(TextEncoder.prototype, 'encode');

    expect(thrown(() => core.parseSdp('a'.repeat(256 * 1024 + 1)))).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(encode).not.toHaveBeenCalled();
    // 2-byte characters: under the cap in UTF-16 code units, over it in UTF-8 bytes.
    expect(thrown(() => core.parseSdp('é'.repeat(128 * 1024 + 1)))).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(exports.rtc_alloc).not.toHaveBeenCalled();
  });

  it('accepts a candidate of exactly 4 KiB and an SDP model whose JSON is exactly 1 MiB', () => {
    const { exports, core } = fakeModule(20);
    const jsonOverhead = JSON.stringify({ s: '' }).length;

    core.parseCandidate('x'.repeat(4 * 1024));
    core.serializeSdp({ s: 'x'.repeat(MIB - jsonOverhead) });

    expect(exports.rtc_alloc).toHaveBeenCalledWith(4 * 1024);
    expect(exports.rtc_alloc).toHaveBeenCalledWith(MIB);
    expect(
      thrown(() => core.serializeSdp({ s: 'x'.repeat(MIB - jsonOverhead + 1) })),
    ).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(exports.rtc_alloc).toHaveBeenCalledTimes(2);
  });

  it('reads the result after rtc_result_ptr and rtc_result_len, even if they grow memory', () => {
    const { exports, memory, core } = fakeModule(1);
    exports.rtc_result_ptr.mockImplementation(() => {
      memory.grow(1);
      return RESULT_BASE;
    });
    exports.rtc_result_len.mockImplementation(() => {
      memory.grow(1);
      return '{"version":0}'.length;
    });

    expect(core.parseSdp('v=0')).toEqual({ version: 0 });
  });

  it('accepts SDP of exactly 256 KiB', () => {
    const { exports, core } = fakeModule();

    core.parseSdp('a'.repeat(256 * 1024));

    expect(exports.rtc_alloc).toHaveBeenCalledWith(256 * 1024);
  });

  it('rejects oversize candidates, SDP models and SFrame input before allocating', () => {
    const { exports, core } = fakeModule();
    const sender = core.createSframeSender(1, KEY);
    const receiver = core.createSframeReceiver();
    exports.rtc_alloc.mockClear();

    expect(thrown(() => core.parseCandidate('x'.repeat(4 * 1024 + 1)))).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(thrown(() => core.serializeSdp({ s: 'x'.repeat(MIB) }))).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(thrown(() => sender.encrypt(new Uint8Array(4 * MIB + 1), 0))).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(
      thrown(() => receiver.decrypt(new Uint8Array(4 * MIB + SFRAME_OVERHEAD + 1), 0)),
    ).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(thrown(() => receiver.setKey(1, new Uint8Array(1025)))).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(thrown(() => core.createSframeSender(2, new Uint8Array(1025)))).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(exports.rtc_alloc).not.toHaveBeenCalled();
  });

  it('accepts input exactly at the caps', () => {
    const { exports, core } = fakeModule((2 * 4 * MIB) / PAGE_BYTES + 2);
    exports.rtc_sframe_encrypt.mockReturnValue(0);
    exports.rtc_sframe_decrypt.mockReturnValue(0);
    const key = new Uint8Array(1024).fill(1);
    const sender = core.createSframeSender(1, key);
    const receiver = core.createSframeReceiver();

    receiver.setKey(1, key);
    sender.encrypt(new Uint8Array(4 * MIB), 0);
    receiver.decrypt(new Uint8Array(4 * MIB + SFRAME_OVERHEAD), 0);

    expect(exports.rtc_sframe_sender_new).toHaveBeenCalledWith(
      1,
      expect.any(Number),
      1024,
    );
    expect(exports.rtc_sframe_receiver_set_key).toHaveBeenCalledWith(
      8,
      1,
      expect.any(Number),
      1024,
    );
    expect(exports.rtc_sframe_encrypt).toHaveBeenCalledWith(
      7,
      expect.any(Number),
      4 * MIB,
      0,
    );
    expect(exports.rtc_sframe_decrypt).toHaveBeenCalledWith(
      8,
      expect.any(Number),
      4 * MIB + SFRAME_OVERHEAD,
      0,
    );
  });

  it('accepts the smallest and largest u32 kid', () => {
    const { exports, core } = fakeModule();

    core.createSframeSender(0, KEY);
    core.createSframeSender(2 ** 32 - 1, KEY);

    expect(exports.rtc_sframe_sender_new.mock.calls.map(([kid]) => kid)).toEqual([
      0,
      2 ** 32 - 1,
    ]);
  });

  it('rejects kids and clear prefixes that are not u32 before calling the module', () => {
    const { exports, core } = fakeModule();

    for (const kid of [-1, 1.5, 2 ** 32, Number.NaN]) {
      expect(thrown(() => core.createSframeSender(kid, KEY))).toMatchObject({
        code: 'ERR_MALFORMED',
      });
    }
    const sender = core.createSframeSender(1, KEY);
    expect(thrown(() => sender.encrypt(new Uint8Array(4), -1))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(thrown(() => core.createSframeReceiver().setKey(-1, KEY))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(exports.rtc_sframe_sender_new).toHaveBeenCalledTimes(1);
    expect(exports.rtc_sframe_encrypt).not.toHaveBeenCalled();
    expect(exports.rtc_sframe_receiver_set_key).not.toHaveBeenCalled();
  });

  it('rejects inputs of the wrong runtime type before allocating', () => {
    const { exports, core } = fakeModule();
    const sender = core.createSframeSender(1, KEY);
    exports.rtc_alloc.mockClear();
    const circular: Record<string, unknown> = {};
    circular.self = circular;

    // An encoded-transform `frame.data` is an ArrayBuffer, not a Uint8Array.
    expect(
      thrown(() => sender.encrypt(new ArrayBuffer(8) as unknown as Uint8Array, 0)),
    ).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(thrown(() => core.parseSdp(42 as unknown as string))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(thrown(() => core.serializeSdp(undefined))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(thrown(() => core.serializeSdp(circular))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(thrown(() => core.serializeSdp({ n: 1n }))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(thrown(() => core.serializeSdp({ toJSON: () => undefined }))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(exports.rtc_alloc).not.toHaveBeenCalled();
  });

  it('sanitises and truncates module error text', () => {
    const { exports, setResult, core } = fakeModule();
    exports.rtc_candidate_parse.mockImplementation(() => {
      setResult(
        new Uint8Array([
          ...utf8.encode('ERR_MALFORMED: bad token \u001b[31m'),
          0xff,
          0xfe,
          ...utf8.encode('x'.repeat(600)),
        ]),
      );
      return 1;
    });

    const err = thrown(() =>
      core.parseCandidate('candidate:1 1 udp 1 0.0.0.0 9 typ host'),
    );

    expect(err).toMatchObject({ name: 'RtcError', code: 'ERR_MALFORMED' });
    const { message } = err as Error;
    expect(message).toMatch(/^bad token \?\[31m\?\?x+\.\.\.$/);
    expect(message.length).toBe(256 - 'ERR_MALFORMED: '.length);
  });

  it('caps module error text without an ERR_ prefix at 256 characters including the cut mark', () => {
    const { exports, setResult, core } = fakeModule();
    exports.rtc_candidate_parse.mockImplementation(() => {
      setResult(utf8.encode('y'.repeat(600)));
      return 1;
    });

    const err = thrown(() =>
      core.parseCandidate('candidate:1 1 udp 1 0.0.0.0 9 typ host'),
    );

    expect(err).toMatchObject({ name: 'RtcError', code: 'ERR_IO' });
    expect((err as Error).message).toBe(`${'y'.repeat(253)}...`);
  });

  it('keeps short module error text unchanged', () => {
    const { exports, setResult, core } = fakeModule();
    exports.rtc_candidate_parse.mockImplementation(() => {
      setResult(utf8.encode(`ERR_MALFORMED: ${'z'.repeat(241)}`));
      return 1;
    });

    expect(thrown(() => core.parseCandidate('candidate:1'))).toMatchObject({
      message: 'z'.repeat(241),
    });
  });
});

describe('wasm loader SFrame handles', () => {
  it('throws at creation with the code from the module error line when the sender handle is 0', () => {
    const { exports, setResult, core } = fakeModule();
    const lines = [
      'ERR_MALFORMED: SFrame key too short',
      'ERR_STATE: SFrame (kid, key) already used',
      'ERR_LIMIT: full',
    ];
    const codes: unknown[] = [];

    for (const line of lines) {
      exports.rtc_sframe_sender_new.mockImplementationOnce(() => {
        setResult(utf8.encode(line));
        return 0;
      });
      codes.push(
        (thrown(() => core.createSframeSender(1, KEY)) as { code: unknown }).code,
      );
    }

    expect(codes).toEqual(['ERR_MALFORMED', 'ERR_STATE', 'ERR_LIMIT']);
    expect(exports.rtc_free).toHaveBeenCalledWith(HEAP_BASE, KEY.length);
    expect(exports.rtc_handle_free).not.toHaveBeenCalled();
  });

  it('falls back to ERR_LIMIT when the handle-0 error line is empty or unparsable', () => {
    const { exports, setResult, core } = fakeModule();
    exports.rtc_sframe_sender_new.mockReturnValue(0);
    exports.rtc_sframe_receiver_new.mockReturnValue(0);

    setResult(new Uint8Array(0));
    const empty = thrown(() => core.createSframeSender(1, KEY));
    setResult(new Uint8Array([0xff, 0xfe, 0x80, 0x00]));
    const binary = thrown(() => core.createSframeReceiver());

    expect(empty).toMatchObject({
      name: 'RtcError',
      code: 'ERR_LIMIT',
      message: expect.stringContaining('handle'),
    });
    expect(binary).toMatchObject({
      name: 'RtcError',
      code: 'ERR_LIMIT',
      message: expect.stringContaining('handle'),
    });
  });

  it('uses the module error line when the receiver handle is 0', () => {
    const { exports, setResult, core } = fakeModule();
    exports.rtc_sframe_receiver_new.mockImplementation(() => {
      setResult(utf8.encode('ERR_LIMIT: handle table full'));
      return 0;
    });

    expect(thrown(() => core.createSframeReceiver())).toMatchObject({
      name: 'RtcError',
      code: 'ERR_LIMIT',
      message: 'handle table full',
    });
  });

  it('rejects SFrame keys shorter than 16 bytes before calling the module', () => {
    const { exports, core } = fakeModule();
    const receiver = core.createSframeReceiver();

    expect(thrown(() => core.createSframeSender(1, new Uint8Array(15)))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(thrown(() => receiver.setKey(1, new Uint8Array(15)))).toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(exports.rtc_sframe_sender_new).not.toHaveBeenCalled();
    expect(exports.rtc_sframe_receiver_set_key).not.toHaveBeenCalled();
  });

  it('refuses use after free and frees the handle only once', () => {
    const { exports, core } = fakeModule();
    const sender = core.createSframeSender(1, KEY);
    const receiver = core.createSframeReceiver();

    sender.free();
    sender.free();
    receiver.free();

    expect(thrown(() => sender.encrypt(new Uint8Array(4), 0))).toMatchObject({
      code: 'ERR_CLOSED',
    });
    expect(thrown(() => receiver.decrypt(new Uint8Array(20), 0))).toMatchObject({
      code: 'ERR_CLOSED',
    });
    expect(thrown(() => receiver.setKey(1, KEY))).toMatchObject({ code: 'ERR_CLOSED' });
    expect(exports.rtc_handle_free.mock.calls).toEqual([[7], [8]]);
  });

  it('passes frames through a live handle', () => {
    const { core } = fakeModule();
    const sender = core.createSframeSender(1, KEY);
    const receiver = core.createSframeReceiver();
    receiver.setKey(1, KEY);
    const frame = utf8.encode('frame');

    expect(receiver.decrypt(sender.encrypt(frame, 1), 1)).toEqual(frame);
  });
});

describe('wasm loader traps', () => {
  it('retires the instance after a trap, without freeing handles into it', () => {
    const { exports, core } = fakeModule();
    const sender = core.createSframeSender(1, KEY);
    exports.rtc_sdp_parse.mockImplementation(() => {
      throw new WebAssembly.RuntimeError('unreachable');
    });

    expect(thrown(() => core.parseSdp('v=0'))).toMatchObject({
      name: 'RtcError',
      code: 'ERR_STATE',
    });
    expect(thrown(() => core.qualityScore(0, 0, 0))).toMatchObject({ code: 'ERR_STATE' });
    expect(thrown(() => sender.encrypt(new Uint8Array(4), 0))).toMatchObject({
      code: 'ERR_STATE',
    });
    sender.free();

    expect(exports.rtc_quality_score).not.toHaveBeenCalled();
    expect(exports.rtc_handle_free).not.toHaveBeenCalled();
    expect(exports.rtc_free).toHaveBeenCalledTimes(1); // the sender's key buffer, before the trap
  });

  it('retires the instance when rtc_alloc traps, without freeing', () => {
    const { exports, core } = fakeModule();
    exports.rtc_alloc.mockImplementation(() => {
      throw new WebAssembly.RuntimeError('unreachable');
    });

    expect(thrown(() => core.parseSdp('v=0'))).toMatchObject({ code: 'ERR_STATE' });
    expect(thrown(() => core.parseSdp('v=0'))).toMatchObject({ code: 'ERR_STATE' });
    expect(exports.rtc_alloc).toHaveBeenCalledTimes(1);
    expect(exports.rtc_free).not.toHaveBeenCalled();
  });

  it('retires the instance when rtc_free traps', () => {
    const { exports, core } = fakeModule();
    exports.rtc_free.mockImplementation(() => {
      throw new WebAssembly.RuntimeError('unreachable');
    });

    expect(thrown(() => core.parseSdp('v=0'))).toMatchObject({ code: 'ERR_STATE' });
    expect(thrown(() => core.qualityScore(0, 0, 0))).toMatchObject({ code: 'ERR_STATE' });
    expect(exports.rtc_free).toHaveBeenCalledTimes(1);
  });

  it('does not throw from free() when rtc_handle_free traps, and retires the instance', () => {
    const { exports, core } = fakeModule();
    const sender = core.createSframeSender(1, KEY);
    const receiver = core.createSframeReceiver();
    exports.rtc_handle_free.mockImplementation(() => {
      throw new WebAssembly.RuntimeError('unreachable');
    });

    sender.free();
    receiver.free();
    sender.free();

    expect(exports.rtc_handle_free).toHaveBeenCalledTimes(1);
    expect(thrown(() => sender.encrypt(new Uint8Array(4), 0))).toMatchObject({
      code: 'ERR_STATE',
    });
    expect(thrown(() => core.qualityScore(0, 0, 0))).toMatchObject({ code: 'ERR_STATE' });
  });

  it('rejects bytes that are not a valid wasm module', async () => {
    await expect(loadWasmCore(new Uint8Array([1, 2, 3, 4]).buffer)).rejects.toMatchObject(
      {
        name: 'RtcError',
        code: 'ERR_UNSUPPORTED',
      },
    );
  });

  it('keeps the instance usable after ordinary errors', () => {
    const { exports, core } = fakeModule();

    expect(thrown(() => core.parseCandidate('x'.repeat(5000)))).toMatchObject({
      code: 'ERR_LIMIT',
    });
    expect(core.qualityScore(0, 0, 0)).toBe(4.5);
    expect(exports.rtc_quality_score).toHaveBeenCalledTimes(1);
  });
});
