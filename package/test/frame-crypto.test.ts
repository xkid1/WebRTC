import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  type FrameCryptoEvent,
  FrameCryptoState,
  parseKeyRequest,
  parseTransformOptions,
  processKeyRequest,
} from '../src/apps/browser/frame-crypto.js';
import { SframeSender } from '../src/libs/e2ee/index.js';
import { utf8 } from '../src/utils/helpers/bytes.js';
import { RtcError } from '../src/utils/helpers/errors.js';

type Frame = RTCEncodedAudioFrame | RTCEncodedVideoFrame;

const freshKey = (): Uint8Array => crypto.getRandomValues(new Uint8Array(16));

/** A fake encoded VP9 frame (VP9: nothing stays in the clear). */
function frame(text: string, mimeType = 'video/VP9'): Frame {
  const bytes = utf8.encode(text);
  return {
    data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
    type: 'delta',
    getMetadata: () => ({ mimeType }),
  } as unknown as Frame;
}

const textOf = (f: Frame): string => utf8.decode(new Uint8Array(f.data));

/**
 * Pushes frames through a transformer and returns, per input, the frame if it came out the
 * other end (the transformer passes the same object on) or `undefined` if it was dropped.
 */
async function run(
  t: TransformStream<Frame, Frame>,
  frames: Frame[],
): Promise<(Frame | undefined)[]> {
  const produced: Frame[] = [];
  const collector = (async () => {
    const reader = t.readable.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      produced.push(value);
    }
  })();
  const writer = t.writable.getWriter();
  for (const f of frames) await writer.write(f);
  await writer.close();
  await collector;
  return frames.map((f) => (produced.includes(f) ? f : undefined));
}

/** Drives frames through a decrypting transformer; returns how many came out. */
async function decryptAll(state: FrameCryptoState, frames: Frame[]): Promise<number> {
  const t = state.transformer('decrypt', 'peer', 'video/VP9');
  const results = await run(t, frames);
  return results.filter(Boolean).length;
}

async function protect(sender: SframeSender, text: string): Promise<Frame> {
  const f = frame(text);
  const out = await sender.encrypt(new Uint8Array(f.data), 0);
  return Object.assign(frame(''), { data: out.buffer as ArrayBuffer });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('FrameCryptoState encrypt path', () => {
  it('encrypts frames and counts them', async () => {
    const state = new FrameCryptoState();
    await state.apply({ type: 'sender-key', kid: 700, key: freshKey() });

    const [out] = await run(state.transformer('encrypt', undefined, ''), [
      frame('hello'),
    ]);

    expect(out).toBeDefined();
    expect(Buffer.from(out!.data).toString('latin1')).not.toContain('hello');
    expect(state.counters).toMatchObject({
      encrypted: 1,
      dropped: 0,
      encryptFailures: 0,
    });
  });

  it('drops a frame whose encryption throws, keeps the stream alive and reports it', async () => {
    const events: FrameCryptoEvent[] = [];
    const state = new FrameCryptoState({ onEvent: (e) => events.push(e) });
    await state.apply({ type: 'sender-key', kid: 701, key: freshKey() });
    vi.spyOn(SframeSender.prototype, 'encrypt').mockRejectedValueOnce(
      new RtcError('ERR_LIMIT', 'SFrame counter exhausted; rotate key'),
    );

    const [failed, ok] = await run(state.transformer('encrypt', undefined, ''), [
      frame('first'),
      frame('second'),
    ]);

    expect(failed).toBeUndefined(); // dropped, and never passed on in the clear
    expect(ok).toBeDefined();
    expect(state.counters).toMatchObject({
      encrypted: 1,
      dropped: 1,
      encryptFailures: 1,
    });
    expect(events).toMatchObject([
      { type: 'frame-error', role: 'encrypt', code: 'ERR_LIMIT', count: 1 },
    ]);
    expect(events[0]).toMatchObject({ counters: { encryptFailures: 1 } });
  });

  it('drops frames while there is no key, or the codec is unsupported', async () => {
    const state = new FrameCryptoState();
    const t = state.transformer('encrypt', undefined, '');
    expect(await run(t, [frame('early')])).toEqual([undefined]);

    await state.apply({ type: 'sender-key', kid: 702, key: freshKey() });
    const t2 = state.transformer('encrypt', undefined, '');
    expect(await run(t2, [frame('h264', 'video/H264')])).toEqual([undefined]);
    expect(state.counters).toMatchObject({
      encrypted: 0,
      dropped: 2,
      encryptFailures: 0,
    });
  });

  it('drops a keyframe shorter than its clear prefix instead of sending it broken', async () => {
    const state = new FrameCryptoState();
    await state.apply({ type: 'sender-key', kid: 703, key: freshKey() });
    const tiny = Object.assign(frame('abc', 'video/VP8'), { type: 'key' });

    expect(await run(state.transformer('encrypt', undefined, ''), [tiny])).toEqual([
      undefined,
    ]);
    expect(state.counters.encryptFailures).toBe(1);
  });

  it('reports the first failure of a kind and then every 100th', async () => {
    const events: FrameCryptoEvent[] = [];
    const state = new FrameCryptoState({ onEvent: (e) => events.push(e) });
    await state.apply({ type: 'sender-key', kid: 704, key: freshKey() });
    vi.spyOn(SframeSender.prototype, 'encrypt').mockRejectedValue(new Error('boom'));
    const frames = Array.from({ length: 200 }, () => frame('x'));

    await run(state.transformer('encrypt', undefined, ''), frames);

    expect(state.counters.encryptFailures).toBe(200);
    expect(events.map((e) => (e.type === 'frame-error' ? e.count : 0))).toEqual([
      1, 100, 200,
    ]);
  });

  it('survives an observer that throws', async () => {
    const state = new FrameCryptoState({
      onEvent: () => {
        throw new Error('observer bug');
      },
    });
    await state.apply({ type: 'sender-key', kid: 705, key: freshKey() });
    vi.spyOn(SframeSender.prototype, 'encrypt').mockRejectedValueOnce(new Error('boom'));

    const [failed, ok] = await run(state.transformer('encrypt', undefined, ''), [
      frame('a'),
      frame('b'),
    ]);

    expect(failed).toBeUndefined();
    expect(ok).toBeDefined();
  });
});

describe('FrameCryptoState decrypt counters', () => {
  async function receiverWithSender(
    kid: number,
  ): Promise<{ state: FrameCryptoState; sender: SframeSender }> {
    const key = freshKey();
    const state = new FrameCryptoState();
    await state.apply({ type: 'receiver-key', peerId: 'peer', kid, key });
    return { state, sender: await SframeSender.create(kid, key) };
  }

  it('counts each failure kind separately and keeps authFailures for bad tags', async () => {
    const { state, sender } = await receiverWithSender(710);
    const good = await protect(sender, 'good');
    const replay = Object.assign(frame(''), { data: good.data.slice(0) });
    const tampered = await protect(sender, 'tampered');
    const bytes = new Uint8Array(tampered.data);
    bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1;
    const stranger = await protect(await SframeSender.create(711, freshKey()), 'who');
    const truncated = Object.assign(frame(''), {
      data: new Uint8Array([0x00, 1, 2]).buffer,
    });

    const delivered = await decryptAll(state, [
      good,
      replay,
      tampered,
      stranger,
      truncated,
    ]);

    expect(delivered).toBe(1);
    expect(state.counters).toMatchObject({
      decrypted: 1,
      authFailures: 1,
      replayedFrames: 1,
      unknownKeyFrames: 1,
      malformedFrames: 1,
      dropped: 4,
      encryptFailures: 0,
    });
  });

  it('reports decrypt failures with their error code', async () => {
    const events: FrameCryptoEvent[] = [];
    const state = new FrameCryptoState({ onEvent: (e) => events.push(e) });
    await state.apply({
      type: 'receiver-key',
      peerId: 'peer',
      kid: 712,
      key: freshKey(),
    });
    const stranger = await protect(await SframeSender.create(713, freshKey()), 'who');

    await decryptAll(state, [stranger]);

    expect(events).toMatchObject([
      { type: 'frame-error', role: 'decrypt', code: 'ERR_NOT_FOUND', count: 1 },
    ]);
  });

  it('drops frames of an unknown peer and empty frames', async () => {
    const state = new FrameCryptoState();
    const t = state.transformer('decrypt', 'nobody', 'video/VP9');
    const empty = Object.assign(frame(''), { data: new ArrayBuffer(0) });

    expect(await run(t, [frame('x'), empty])).toEqual([undefined, undefined]);
    expect(state.counters.dropped).toBe(2);
  });

  it('decrypts what the encrypt side produced, end to end', async () => {
    const key = freshKey();
    const tx = new FrameCryptoState();
    const rx = new FrameCryptoState();
    await tx.apply({ type: 'sender-key', kid: 714, key });
    await rx.apply({ type: 'receiver-key', peerId: 'p', kid: 714, key });
    const [enc] = await run(tx.transformer('encrypt', undefined, ''), [
      frame('over the wire'),
    ]);

    const [dec] = await run(rx.transformer('decrypt', 'p', 'video/VP9'), [enc!]);

    expect(textOf(dec!)).toBe('over the wire');
  });
});

describe('worker message validation', () => {
  it('parses well-formed requests', () => {
    const key = freshKey();
    expect(
      parseKeyRequest({ type: 'sender-key', kid: 1, key, requestId: 4 }),
    ).toMatchObject({
      kid: 1,
    });
    expect(
      parseKeyRequest({ type: 'receiver-key', peerId: 'p', kid: 0, key }),
    ).toBeDefined();
    expect(
      parseKeyRequest({ type: 'remove-peer', peerId: 'p', requestId: 0 }),
    ).toBeDefined();
  });

  it('rejects malformed requests with ERR_MALFORMED', () => {
    const key = freshKey();
    const bad: unknown[] = [
      null,
      'sender-key',
      42,
      {},
      { type: 'nope' },
      { type: 'sender-key', kid: 1 },
      { type: 'sender-key', kid: 1, key: [1, 2, 3] },
      { type: 'sender-key', kid: 1, key: new ArrayBuffer(16) },
      { type: 'sender-key', kid: -1, key },
      { type: 'sender-key', kid: 1.5, key },
      { type: 'sender-key', kid: '1', key },
      { type: 'sender-key', kid: 1, key, requestId: 'x' },
      { type: 'receiver-key', kid: 1, key },
      { type: 'receiver-key', peerId: '', kid: 1, key },
      { type: 'remove-peer' },
      { type: 'remove-peer', peerId: 5 },
    ];
    for (const message of bad)
      expect(() => parseKeyRequest(message)).toThrow(
        expect.objectContaining({ code: 'ERR_MALFORMED' }) as Error,
      );
  });

  it('answers a bad message that carries a requestId with an error ack', async () => {
    const state = new FrameCryptoState();

    const ack = await processKeyRequest(state, {
      type: 'sender-key',
      kid: 1,
      key: 'not bytes',
      requestId: 7,
    });

    expect(ack).toMatchObject({
      type: 'key-ack',
      requestId: 7,
      ok: false,
      code: 'ERR_MALFORMED',
    });
  });

  it('never throws, and acks nothing without a requestId', async () => {
    const state = new FrameCryptoState();

    await expect(processKeyRequest(state, null)).resolves.toBeUndefined();
    await expect(processKeyRequest(state, { type: 'bogus' })).resolves.toBeUndefined();
    await expect(
      processKeyRequest(state, { type: 'sender-key', kid: 1, key: null }),
    ).resolves.toBeUndefined();
  });

  it('acks success, reports state errors and wipes the key it was given', async () => {
    const state = new FrameCryptoState();
    const key = freshKey();
    const ok = await processKeyRequest(state, {
      type: 'sender-key',
      kid: 720,
      key,
      requestId: 1,
    });
    expect(ok).toEqual({ type: 'key-ack', requestId: 1, ok: true });
    expect(key.every((b) => b === 0)).toBe(true);

    const stale = await processKeyRequest(state, {
      type: 'sender-key',
      kid: 719,
      key: freshKey(),
      requestId: 2,
    });
    expect(stale).toMatchObject({ requestId: 2, ok: false, code: 'ERR_STATE' });

    const short = new Uint8Array(4).fill(9);
    const rejected = await processKeyRequest(state, {
      type: 'sender-key',
      kid: 721,
      key: short,
      requestId: 3,
    });
    expect(rejected).toMatchObject({ ok: false, code: 'ERR_MALFORMED' });
    expect(short.every((b) => b === 0)).toBe(true);
  });

  it('validates transform options', () => {
    expect(parseTransformOptions({ role: 'encrypt' })).toEqual({ role: 'encrypt' });
    expect(
      parseTransformOptions({ role: 'decrypt', peerId: 'p', codec: 'vp8' }),
    ).toBeDefined();
    for (const bad of [
      undefined,
      null,
      'encrypt',
      { role: 'other' },
      { role: 'decrypt' },
      { role: 'decrypt', peerId: '' },
      { role: 'encrypt', codec: 5 },
    ])
      expect(() => parseTransformOptions(bad)).toThrow(
        expect.objectContaining({ code: 'ERR_MALFORMED' }) as Error,
      );
  });
});

describe('e2ee-worker entry', () => {
  interface Scope {
    onmessage?: (e: { data: unknown }) => void;
    onrtctransform?: unknown;
  }

  it('acks a malformed key message with an error and keeps processing later ones', async () => {
    const posted: unknown[] = [];
    vi.stubGlobal('postMessage', (m: unknown) => posted.push(m));
    vi.resetModules();
    await import('../src/apps/browser/e2ee-worker.js');
    const scope = globalThis as unknown as Scope;

    scope.onmessage?.({ data: { type: 'sender-key', kid: 1, key: 'x', requestId: 1 } });
    scope.onmessage?.({
      data: { type: 'sender-key', kid: 730, key: freshKey(), requestId: 2 },
    });

    await vi.waitFor(() => expect(posted).toHaveLength(2));
    expect(posted[0]).toMatchObject({ requestId: 1, ok: false, code: 'ERR_MALFORMED' });
    expect(posted[1]).toEqual({ type: 'key-ack', requestId: 2, ok: true });
    delete scope.onmessage;
    delete scope.onrtctransform;
  });
});
