import { describe, expect, it } from 'vitest';

import { FrameCryptoState } from '../src/apps/browser/frame-crypto.js';
import { isNativeAvailable, loadNative } from '../src/apps/node/native.js';
import {
  CIPHER_SUITE_AES256,
  clearPrefixBytes,
  configureSframeRegistry,
  decodeHeader,
  derivePairwiseSecret,
  E2eeKeyManager,
  encodeHeader,
  generateIdentity,
  identityFromSeed,
  ratchet,
  safetyNumber,
  SframeReceiver,
  SframeSender,
  sframeRegistryUsage,
} from '../src/libs/e2ee/index.js';
import { deriveKeyMaterial } from '../src/libs/e2ee/sframe-keys.js';
import { fromHex, toHex, utf8 } from '../src/utils/helpers/bytes.js';

/** Produced by `cargo test interop_vector -- --nocapture` in rust/. */
const RUST_VECTOR = '72515fa6ef65c69b1f76047eb04f4048e582f82ad3649c4bbd';

describe('SFrame header', () => {
  it('matches the Rust encoding', () => {
    expect(toHex(encodeHeader(0n, 0n))).toBe('00');
    expect(toHex(encodeHeader(7n, 7n))).toBe('77');
    expect(toHex(encodeHeader(8n, 0n))).toBe('8008');
    expect(toHex(encodeHeader(0x1234n, 0x10000n))).toBe('9a1234010000');
    const max = (1n << 64n) - 1n;
    for (const [k, c] of [
      [0n, 0n],
      [7n, 9n],
      [300n, 1n],
      [max, max],
    ] as const) {
      const h = encodeHeader(k, c);
      expect(decodeHeader(h)).toEqual({ kid: k, ctr: c, length: h.length });
    }
    expect(() => decodeHeader(new Uint8Array([0x9a, 0x12]))).toThrow();
  });
});

describe('SFrame encryption', () => {
  it('is byte-compatible with the Rust core', async () => {
    const tx = await SframeSender.create(5, new Uint8Array(16).fill(0x42));
    await tx.encrypt(utf8.encode('skip ctr 0'), 0);
    const ct = await tx.encrypt(utf8.encode('rtcstack'), 1);
    expect(toHex(ct)).toBe(RUST_VECTOR);

    const rx = new SframeReceiver();
    await rx.setKey(5, new Uint8Array(16).fill(0x42));
    const { kid, frame } = await rx.decrypt(fromHex(RUST_VECTOR), 1);
    expect(kid).toBe(5n);
    expect(utf8.decode(frame)).toBe('rtcstack');
  });

  it('keeps the clear prefix, detects replay and tampering', async () => {
    const key = crypto.getRandomValues(new Uint8Array(16));
    const tx = await SframeSender.create(1, key);
    const rx = new SframeReceiver();
    await rx.setKey(1, key);
    const frame = utf8.encode('\x90\x80\x00 keyframe');
    const ct = await tx.encrypt(frame, 3);
    expect(ct.subarray(0, 3)).toEqual(frame.subarray(0, 3));
    expect((await rx.decrypt(ct, 3)).frame).toEqual(frame);
    await expect(rx.decrypt(ct, 3)).rejects.toMatchObject({ code: 'ERR_REPLAY' });

    const ct2 = await tx.encrypt(frame, 3);
    const bad = ct2.slice();
    bad[1] = bad[1]! ^ 1; // inside the authenticated clear prefix
    await expect(rx.decrypt(bad, 3)).rejects.toMatchObject({ code: 'ERR_AUTH' });
    await expect(new SframeReceiver().decrypt(ct2, 3)).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
    });
  });

  it('accepts reordered frames inside the window, then rejects each as a replay', async () => {
    const key = new Uint8Array(16).fill(9);
    const tx = await SframeSender.create(2, key);
    const rx = new SframeReceiver();
    await rx.setKey(2, key);
    const texts = ['f0', 'f1', 'f2', 'f3'];
    const frames = await Promise.all(texts.map((t) => tx.encrypt(utf8.encode(t))));

    const order = [1, 0, 3, 2];
    for (const i of order) {
      const { frame } = await rx.decrypt(frames[i]!);
      expect(utf8.decode(frame)).toBe(texts[i]);
    }
    for (const i of order)
      await expect(rx.decrypt(frames[i]!)).rejects.toMatchObject({ code: 'ERR_REPLAY' });
  });

  it('rejects counters older than the 128-frame window', async () => {
    const key = freshKey();
    const tx = await SframeSender.create(3, key);
    const rx = new SframeReceiver();
    await rx.setKey(3, key);
    const first = await tx.encrypt(utf8.encode('old'));
    for (let i = 0; i < 128; i++) await tx.encrypt(utf8.encode('skip'));
    await rx.decrypt(await tx.encrypt(utf8.encode('new')));

    await expect(rx.decrypt(first)).rejects.toMatchObject({ code: 'ERR_REPLAY' });
  });

  it('writes the same header as encodeHeader for every counter width', async () => {
    const tx = await SframeSender.create(0x1_0000_0001, freshKey());
    for (let ctr = 0; ctr < 600; ctr++) {
      const out = await tx.encrypt(utf8.encode('x'), 0);
      const header = encodeHeader(0x1_0000_0001n, BigInt(ctr));
      expect(toHex(out.subarray(0, header.length))).toBe(toHex(header));
    }
    const wide = encodeHeader(5n, BigInt(Number.MAX_SAFE_INTEGER));
    expect(decodeHeader(wide).ctr).toBe(BigInt(Number.MAX_SAFE_INTEGER));
  });

  it('validates the clear prefix and kids with RtcErrors', async () => {
    const key = freshKey();
    const tx = await SframeSender.create(4, key);
    const frame = utf8.encode('abcdef');

    for (const bad of [-1, 7, 1.5, Number.NaN])
      await expect(tx.encrypt(frame, bad)).rejects.toMatchObject({
        code: 'ERR_MALFORMED',
      });
    expect(tx.counter).toBe(0n); // rejected frames do not consume a counter

    const rx = new SframeReceiver();
    await rx.setKey(4, key);
    const ct = await tx.encrypt(frame, 2);
    await expect(rx.decrypt(ct, -1)).rejects.toMatchObject({ code: 'ERR_MALFORMED' });
    await expect(rx.decrypt(ct, ct.length + 1)).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    for (const bad of [-1, 1.5, 1n << 64n]) {
      expect(() => rx.removeKey(bad)).toThrow(
        expect.objectContaining({ code: 'ERR_MALFORMED' }) as Error,
      );
      expect(() => rx.hasKey(bad)).toThrow(
        expect.objectContaining({ code: 'ERR_MALFORMED' }) as Error,
      );
    }
  });

  it('encrypts into a fresh buffer without touching the input', async () => {
    const tx = await SframeSender.create(6, freshKey());
    const frame = utf8.encode('plaintext frame');
    const copy = frame.slice();

    const out = await tx.encrypt(frame, 4);

    expect(frame).toEqual(copy);
    expect(out.buffer).not.toBe(frame.buffer);
    expect(out.byteOffset).toBe(0);
    expect(out.byteLength).toBe(out.buffer.byteLength);
  });

  it('accepts frames that are views into a larger buffer', async () => {
    const key = freshKey();
    const tx = await SframeSender.create(7, key);
    const rx = new SframeReceiver();
    await rx.setKey(7, key);
    const big = new Uint8Array(64).fill(0xee);
    big.set(utf8.encode('payload'), 10);

    const ct = await tx.encrypt(big.subarray(10, 17), 2);
    const padded = new Uint8Array(ct.length + 20);
    padded.set(ct, 5);

    const { frame } = await rx.decrypt(padded.subarray(5, 5 + ct.length), 2);
    expect(utf8.decode(frame)).toBe('payload');
  });

  it.skipIf(!isNativeAvailable())(
    'interoperates live with the native addon in both directions',
    async () => {
      const native = loadNative();
      const key = crypto.getRandomValues(new Uint8Array(16));
      const nSender = new native.NativeSframeSender(9, key);
      const tsReceiver = new SframeReceiver();
      await tsReceiver.setKey(9, key);
      const payload = crypto.getRandomValues(new Uint8Array(1200));
      expect((await tsReceiver.decrypt(nSender.encrypt(payload, 10), 10)).frame).toEqual(
        payload,
      );

      const tsSender = await SframeSender.create(11, key);
      const nReceiver = new native.NativeSframeReceiver();
      nReceiver.setKey(11, key);
      expect(
        new Uint8Array(nReceiver.decrypt(await tsSender.encrypt(payload, 1), 1)),
      ).toEqual(payload);
    },
  );
});

/** A fresh random 16-byte key: senders must never share a (kid, key) within this file's realm. */
const freshKey = (): Uint8Array => crypto.getRandomValues(new Uint8Array(16));

describe('SFrame key rules', () => {
  it('rejects base keys shorter than 16 bytes', async () => {
    const short = new Uint8Array(15).fill(1);
    const tx = await SframeSender.create(1, freshKey());

    await expect(SframeSender.create(1, short)).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    await expect(tx.rotate(2, short)).rejects.toMatchObject({ code: 'ERR_MALFORMED' });
    await expect(new SframeReceiver().setKey(1, short)).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(tx.kid).toBe(1n);
  });

  it('rejects invalid kids', async () => {
    await expect(SframeSender.create(-1, freshKey())).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    await expect(SframeSender.create(1.5, freshKey())).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    await expect(
      new SframeReceiver().setKey(1n << 64n, freshKey()),
    ).rejects.toMatchObject({ code: 'ERR_MALFORMED' });
  });

  it('rotates only to a strictly greater kid and restarts the counter', async () => {
    const tx = await SframeSender.create(10, freshKey());
    await tx.encrypt(utf8.encode('a'));

    await expect(tx.rotate(10, freshKey())).rejects.toMatchObject({ code: 'ERR_STATE' });
    await expect(tx.rotate(9, freshKey())).rejects.toMatchObject({ code: 'ERR_STATE' });
    expect(tx.kid).toBe(10n);
    expect(tx.counter).toBe(1n);

    const next = freshKey();
    await tx.rotate(11, next);
    expect(tx.kid).toBe(11n);
    expect(tx.counter).toBe(0n);
    const rx = new SframeReceiver();
    await rx.setKey(11, next);
    expect((await rx.decrypt(await tx.encrypt(utf8.encode('b')))).kid).toBe(11n);
  });

  it('refuses a second sender with the same (kid, key)', async () => {
    const key = freshKey();
    await SframeSender.create(20, key);

    await expect(SframeSender.create(20, key)).rejects.toMatchObject({
      code: 'ERR_STATE',
    });
    await expect(SframeSender.create(21, key)).resolves.toBeInstanceOf(SframeSender);
  });

  it('keeps the replay window when the same key is installed again', async () => {
    const key = freshKey();
    const tx = await SframeSender.create(30, key);
    const rx = new SframeReceiver();
    await rx.setKey(30, key);
    const ct = await tx.encrypt(utf8.encode('once'));
    await rx.decrypt(ct);

    await rx.setKey(30, key);

    await expect(rx.decrypt(ct)).rejects.toMatchObject({ code: 'ERR_REPLAY' });
  });

  it('restores a retired key with its replay window (A -> B -> A)', async () => {
    const keyA = freshKey();
    const tx = await SframeSender.create(40, keyA);
    const rx = new SframeReceiver();
    await rx.setKey(40, keyA);
    const ct = await tx.encrypt(utf8.encode('under A'));
    await rx.decrypt(ct);

    await rx.setKey(40, freshKey());
    await rx.setKey(40, keyA);
    await expect(rx.decrypt(ct)).rejects.toMatchObject({ code: 'ERR_REPLAY' });

    rx.removeKey(40);
    await rx.setKey(40, keyA);
    await expect(rx.decrypt(ct)).rejects.toMatchObject({ code: 'ERR_REPLAY' });
  });

  it('evicts the least recently used key instead of refusing the 257th', async () => {
    const rx = new SframeReceiver();
    const keyA = freshKey();
    const tx = await SframeSender.create(1000, keyA);
    await rx.setKey(1000, keyA);
    for (let kid = 1001; kid < 1256; kid++) await rx.setKey(kid, freshKey());
    await rx.decrypt(await tx.encrypt(utf8.encode('touch'))); // 1000 is now the most recently used

    await rx.setKey(5000, freshKey());

    expect(rx.hasKey(5000)).toBe(true);
    expect(rx.hasKey(1000)).toBe(true);
    expect(rx.hasKey(1001)).toBe(false);
  });
});

describe('SFrame AES_256_GCM_SHA512_128 (0x0005)', () => {
  const opts = { cipherSuite: CIPHER_SUITE_AES256 } as const;

  it('round-trips, keeping the clear prefix authenticated', async () => {
    const key = crypto.getRandomValues(new Uint8Array(32));
    const tx = await SframeSender.create(100, key, opts);
    const rx = new SframeReceiver(opts);
    await rx.setKey(100, key);

    const ct = await tx.encrypt(utf8.encode('suite five'), 3);
    expect((await rx.decrypt(ct, 3)).frame).toEqual(utf8.encode('suite five'));
    const bad = (await tx.encrypt(utf8.encode('suite five'), 3)).slice();
    bad[0] = bad[0]! ^ 1; // inside the authenticated clear prefix
    await expect(rx.decrypt(bad, 3)).rejects.toMatchObject({ code: 'ERR_AUTH' });
  });

  it('derives different keys than 0x0004 and needs a 32-byte base key', async () => {
    const base = fromHex(
      '000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f',
    );
    const four = await deriveKeyMaterial(base, 1n);
    const five = await deriveKeyMaterial(base, 1n, CIPHER_SUITE_AES256);
    expect(toHex(five.salt)).not.toBe(toHex(four.salt));
    expect(toHex(five.fingerprint)).not.toBe(toHex(four.fingerprint));

    await expect(SframeSender.create(101, freshKey(), opts)).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
  });

  it('does not decrypt across suites and refuses unknown suites', async () => {
    const key = crypto.getRandomValues(new Uint8Array(32));
    const tx = await SframeSender.create(102, key, opts);
    const rx = new SframeReceiver();
    await rx.setKey(102, key);

    await expect(rx.decrypt(await tx.encrypt(utf8.encode('x')))).rejects.toMatchObject({
      code: 'ERR_AUTH',
    });
    await expect(
      SframeSender.create(103, key, { cipherSuite: 0x0001 as never }),
    ).rejects.toMatchObject({ code: 'ERR_UNSUPPORTED' });
  });
});

describe('SFrame key fingerprints and registry', () => {
  it('fingerprints (kid, key) exactly like the Rust core (RFC 9605 C.3 base key, kid 0x123)', async () => {
    const material = await deriveKeyMaterial(
      fromHex('000102030405060708090a0b0c0d0e0f'),
      0x123n,
    );

    // RFC 9605 C.3 (suite 0x0004): sframe_salt; the key itself is not extractable.
    expect(toHex(material.salt)).toBe('75234edefe07819026751816');
    // SHA-256("rtcstack sframe key fingerprint v1" || 0x0000000000000123 || sframe_key || sframe_salt)
    // with sframe_key = d34f547f4ca4f9a7447006fe7fcbf768 (RFC 9605 C.3).
    const input = new Uint8Array([
      ...utf8.encode('rtcstack sframe key fingerprint v1'),
      ...fromHex('0000000000000123'),
      ...fromHex('d34f547f4ca4f9a7447006fe7fcbf768'),
      ...fromHex('75234edefe07819026751816'),
    ]);
    const expected = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
    expect(toHex(material.fingerprint)).toBe(toHex(expected));
    expect(toHex(material.fingerprint)).toBe(
      'd2d3331cddfaf0d9ec455badadfc2d76f00ac4244efc754ac5abfde6ec11b765',
    );
  });

  it('refuses new senders with ERR_LIMIT when the registry is full, without evicting', async () => {
    const { used } = sframeRegistryUsage();
    const first = freshKey();
    configureSframeRegistry(used + 1);
    try {
      await SframeSender.create(90, first);
      expect(sframeRegistryUsage()).toEqual({
        used: used + 1,
        remaining: 0,
        limit: used + 1,
      });

      await expect(SframeSender.create(91, freshKey())).rejects.toMatchObject({
        code: 'ERR_LIMIT',
      });
      expect(() => configureSframeRegistry(used)).toThrow(
        expect.objectContaining({ code: 'ERR_MALFORMED' }) as Error,
      );
      configureSframeRegistry(used + 2);
      // The first pair was not evicted to make room.
      await expect(SframeSender.create(90, first)).rejects.toMatchObject({
        code: 'ERR_STATE',
      });
    } finally {
      configureSframeRegistry(65_536);
    }
  });

  it('does not expose the sender key', () => {
    expect(
      Object.getOwnPropertyDescriptor(SframeSender.prototype, 'key'),
    ).toBeUndefined();
  });
});

describe('SFrame concurrency', () => {
  it('keeps counters and keys consistent when rotate races encrypt', async () => {
    const [oldKey, newKey] = [freshKey(), freshKey()];
    const tx = await SframeSender.create(70, oldKey);
    const rx = new SframeReceiver();
    await rx.setKey(70, oldKey);
    await rx.setKey(71, newKey);

    const before = tx.encrypt(utf8.encode('a'));
    const rotation = tx.rotate(71, newKey);
    const during = tx.encrypt(utf8.encode('b'));
    await rotation;
    const after = tx.encrypt(utf8.encode('c'));

    const headers = (await Promise.all([before, during, after])).map((ct) =>
      decodeHeader(ct),
    );
    expect(headers.map(({ kid, ctr }) => [kid, ctr])).toEqual([
      [70n, 0n],
      [70n, 1n],
      [71n, 0n],
    ]);
    for (const ct of await Promise.all([before, during, after])) await rx.decrypt(ct);
  });

  it('accepts only one of two concurrent decrypts of the same frame', async () => {
    const key = freshKey();
    const tx = await SframeSender.create(80, key);
    const rx = new SframeReceiver();
    await rx.setKey(80, key);
    const ct = await tx.encrypt(utf8.encode('once'));

    const results = await Promise.allSettled([rx.decrypt(ct), rx.decrypt(ct)]);

    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    const rejected = results.find((r) => r.status === 'rejected');
    expect(rejected?.reason).toMatchObject({ code: 'ERR_REPLAY' });
  });
});

describe('FrameCryptoState receiver keys', () => {
  it('refuses a dropped kid until the peer is removed', async () => {
    const state = new FrameCryptoState();
    for (let kid = 1; kid <= 9; kid++) {
      await state.apply({ type: 'receiver-key', peerId: 'p', kid, key: freshKey() });
    }

    await expect(
      state.apply({ type: 'receiver-key', peerId: 'p', kid: 1, key: freshKey() }),
    ).rejects.toMatchObject({
      code: 'ERR_REPLAY',
    });
    await state.apply({ type: 'receiver-key', peerId: 'p', kid: 2, key: freshKey() });
    await state.apply({ type: 'remove-peer', peerId: 'p' });
    await expect(
      state.apply({ type: 'receiver-key', peerId: 'p', kid: 1, key: freshKey() }),
    ).resolves.toBeUndefined();
  });
});

describe('FrameCryptoState sender keys', () => {
  it('rotates its sender, ignores a repeated key and refuses a kid that does not increase', async () => {
    const state = new FrameCryptoState();
    const first = freshKey();
    await state.apply({ type: 'sender-key', kid: 50, key: first });

    await expect(
      state.apply({ type: 'sender-key', kid: 50, key: first }),
    ).resolves.toBeUndefined();
    await expect(
      state.apply({ type: 'sender-key', kid: 50, key: freshKey() }),
    ).rejects.toMatchObject({
      code: 'ERR_STATE',
    });
    await state.apply({ type: 'sender-key', kid: 51, key: freshKey() });
    await expect(
      state.apply({ type: 'sender-key', kid: 50, key: first }),
    ).rejects.toMatchObject({
      code: 'ERR_STATE',
    });
    await expect(
      state.apply({ type: 'sender-key', kid: 52, key: new Uint8Array(8) }),
    ).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
  });

  it('keeps applying updates after a rejected one', async () => {
    const state = new FrameCryptoState();
    await state.apply({ type: 'sender-key', kid: 60, key: freshKey() });
    const bad = state.apply({ type: 'sender-key', kid: 59, key: freshKey() });
    const good = state.apply({ type: 'sender-key', kid: 61, key: freshKey() });

    await expect(bad).rejects.toMatchObject({ code: 'ERR_STATE' });
    await expect(good).resolves.toBeUndefined();
  });
});

describe('key agreement', () => {
  it('derives symmetric pairwise secrets and rejects low-order keys', async () => {
    const a = await generateIdentity();
    const b = await generateIdentity();
    expect(await derivePairwiseSecret(a, b.publicKey)).toEqual(
      await derivePairwiseSecret(b, a.publicKey),
    );
    await expect(derivePairwiseSecret(a, new Uint8Array(32))).rejects.toMatchObject({
      code: 'ERR_AUTH',
    });
  });

  it('derives the RFC 7748 public key without an extractable private key', async () => {
    const id = await identityFromSeed(
      fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'),
    );

    expect(toHex(id.publicKey)).toBe(
      '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
    );
    expect(id.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('pkcs8', id.privateKey)).rejects.toThrow();
    const peer = await identityFromSeed(new Uint8Array(32).fill(7));
    expect(await derivePairwiseSecret(id, peer.publicKey)).toEqual(
      await derivePairwiseSecret(peer, id.publicKey),
    );
  });

  it('keeps the safety number stable', async () => {
    const a = Uint8Array.from({ length: 32 }, (_, i) => i);
    const b = Uint8Array.from({ length: 32 }, (_, i) => 255 - i);
    expect(await safetyNumber(a, b)).toBe(
      '16908 00435 94528 40584 88181 83160 74530 42695 06611 88168 18370 09607',
    );
  });

  it('supports deterministic identities', async () => {
    const seed = new Uint8Array(32).fill(1);
    expect((await identityFromSeed(seed)).publicKey).toEqual(
      (await identityFromSeed(seed)).publicKey,
    );
    expect(await ratchet(new Uint8Array(16))).toHaveLength(16);
  });

  it.skipIf(!isNativeAvailable())('computes the same safety number as Rust', async () => {
    const a = crypto.getRandomValues(new Uint8Array(32));
    const b = crypto.getRandomValues(new Uint8Array(32));
    const sn = await safetyNumber(a, b);
    expect(sn.split(' ')).toHaveLength(12);
    expect(sn.replaceAll(' ', '')).toMatch(/^\d{60}$/);
    expect(sn).toBe(loadNative().safetyNumber(a, b));
    expect(sn).toBe(await safetyNumber(b, a));
  });
});

describe('E2eeKeyManager', () => {
  it('wraps, unwraps and rotates sender keys', async () => {
    const alice = await E2eeKeyManager.create('alice');
    const bob = await E2eeKeyManager.create('bob');
    const eve = await E2eeKeyManager.create('eve');
    await alice.addPeer('bob', bob.publicKey);
    await bob.addPeer('alice', alice.publicKey);
    await eve.addPeer('alice', alice.publicKey);

    const env = await alice.envelopeFor('bob');
    const got = await bob.openEnvelope('alice', env);
    expect(got).toEqual({ kid: alice.currentKid, key: alice.currentKey });
    // Someone else cannot open it, and it cannot be re-targeted.
    await expect(eve.openEnvelope('alice', env)).rejects.toMatchObject({
      code: 'ERR_AUTH',
    });

    expect(await alice.safetyNumber('bob')).toBe(await bob.safetyNumber('alice'));

    const before = alice.currentKid;
    const rotated = alice.waitFor('sender-key', 2000);
    await alice.removePeer('bob');
    const [kid] = await rotated;
    expect(kid).toBe(before + 1);
    await expect(alice.envelopeFor('bob')).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
    });
  });

  it('hands out copies of the sender key', async () => {
    const alice = await E2eeKeyManager.create('alice');
    const copy = alice.currentKey;
    copy.fill(0);

    expect(alice.currentKey).not.toEqual(copy);
  });

  it('rotates end to end: fresh, increasing kids work with SFrame senders and receivers', async () => {
    const alice = await E2eeKeyManager.create('alice');
    const bob = await E2eeKeyManager.create('bob');
    await alice.addPeer('bob', bob.publicKey, { rekey: false });
    await bob.addPeer('alice', alice.publicKey);
    const tx = await SframeSender.create(alice.currentKid, alice.currentKey);
    const rx = new SframeReceiver();
    const install = async (): Promise<void> => {
      const { kid, key } = await bob.openEnvelope(
        'alice',
        await alice.envelopeFor('bob'),
      );
      await rx.setKey(kid, key);
    };
    await install();
    expect(
      utf8.decode((await rx.decrypt(await tx.encrypt(utf8.encode('epoch 1')))).frame),
    ).toBe('epoch 1');

    for (let i = 0; i < 3; i++) {
      const rotated = alice.waitFor('sender-key', 1000);
      await alice.rotate();
      const [kid, key] = await rotated;
      expect(key).toHaveLength(16);
      await tx.rotate(kid, key);
      await install();
      const { kid: got, frame } = await rx.decrypt(
        await tx.encrypt(utf8.encode('next epoch')),
      );
      expect(got).toBe(BigInt(kid));
      expect(utf8.decode(frame)).toBe('next epoch');
    }
  });
});

describe('codec rules', () => {
  it('knows which bytes must stay clear', () => {
    expect(clearPrefixBytes('audio/opus', false)).toBe(1);
    expect(clearPrefixBytes('video/VP8', true)).toBe(10);
    expect(clearPrefixBytes('VP8', false)).toBe(3);
    expect(clearPrefixBytes('video/vp9', true)).toBe(0);
    expect(() => clearPrefixBytes('video/H264', true)).toThrow(
      expect.objectContaining({ code: 'ERR_UNSUPPORTED' }) as Error,
    );
  });
});
