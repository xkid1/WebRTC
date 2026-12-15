import { afterEach, describe, expect, it, vi } from 'vitest';

import { envelopeAad } from '../src/libs/e2ee/envelope.js';
import {
  derivePairwiseSecret,
  E2eeKeyManager,
  generateIdentity,
  identityFromSeed,
  type IdentityKeyPair,
  type KeyManagerOptions,
} from '../src/libs/e2ee/index.js';
import { toBase64 } from '../src/utils/helpers/bytes.js';
import { randomBytes } from '../src/utils/helpers/random.js';

const NO_DEBOUNCE = { rotationDebounceMs: 0 } as const;

async function manager(
  peerId: string,
  options: KeyManagerOptions = {},
  identity?: IdentityKeyPair,
): Promise<E2eeKeyManager> {
  return E2eeKeyManager.create(peerId, identity, options);
}

/** Two managers that know each other's identity (no rotation noise: `rekey: false`). */
async function pair(options: KeyManagerOptions = NO_DEBOUNCE): Promise<{
  alice: E2eeKeyManager;
  bob: E2eeKeyManager;
}> {
  const alice = await manager('alice', options);
  const bob = await manager('bob', options);
  await alice.addPeer('bob', bob.publicKey, { rekey: false });
  await bob.addPeer('alice', alice.publicKey, { rekey: false });
  return { alice, bob };
}

/** Collects the kids of every `sender-key` event. */
function rotations(m: E2eeKeyManager): number[] {
  const kids: number[] = [];
  m.on('sender-key', (kid) => kids.push(kid));
  return kids;
}

afterEach(() => {
  vi.useRealTimers();
});

describe('identity pinning', () => {
  it('refuses a different key for a known peer and keeps the pinned one', async () => {
    const alice = await manager('alice', NO_DEBOUNCE);
    const bob = await manager('bob', NO_DEBOUNCE);
    const mallory = await manager('mallory', NO_DEBOUNCE);
    await bob.addPeer('alice', alice.publicKey);
    await mallory.addPeer('alice', alice.publicKey);
    expect(await alice.addPeer('bob', bob.publicKey)).toBe('added');
    const changes: unknown[][] = [];
    alice.on('identity-changed', (...args) => changes.push(args));

    const result = await alice.addPeer('bob', mallory.publicKey);

    expect(result).toBe('identity-changed');
    expect(changes).toEqual([['bob', bob.publicKey, mallory.publicKey]]);
    const env = await alice.envelopeFor('bob');
    await expect(mallory.openEnvelope('alice', env)).rejects.toMatchObject({
      code: 'ERR_AUTH',
    });
    await expect(bob.openEnvelope('alice', env)).resolves.toMatchObject({
      kid: alice.currentKid,
    });
    expect(await alice.safetyNumber('bob')).toBe(await bob.safetyNumber('alice'));
  });

  it('treats the same key announced again as a no-op', async () => {
    const { alice, bob } = await pair();
    const changed = vi.fn();
    alice.on('identity-changed', changed);

    expect(await alice.addPeer('bob', bob.publicKey)).toBe('unchanged');
    expect(changed).not.toHaveBeenCalled();
  });

  it('uses the new key only after acceptIdentityChange, and then it is unverified', async () => {
    const { alice, bob } = await pair();
    const bob2 = await manager('bob', NO_DEBOUNCE);
    await bob2.addPeer('alice', alice.publicKey, { rekey: false });
    alice.markVerified('bob');
    await alice.addPeer('bob', bob2.publicKey);

    await alice.acceptIdentityChange('bob', { rekey: false });

    expect(alice.isVerified('bob')).toBe(false);
    const env = await alice.envelopeFor('bob');
    await expect(bob2.openEnvelope('alice', env)).resolves.toMatchObject({
      kid: alice.currentKid,
    });
    await expect(bob.openEnvelope('alice', env)).rejects.toMatchObject({
      code: 'ERR_AUTH',
    });
    await expect(alice.acceptIdentityChange('bob')).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
    });
  });

  it('drops an offered key on rejectIdentityChange', async () => {
    const { alice } = await pair();
    const other = await manager('bob');
    await alice.addPeer('bob', other.publicKey);

    alice.rejectIdentityChange('bob');

    await expect(alice.acceptIdentityChange('bob')).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
    });
  });

  it('pins one identity when two adds for a new peer race', async () => {
    const alice = await manager('alice', NO_DEBOUNCE);
    const [k1, k2] = [await manager('x'), await manager('y')];

    const results = await Promise.all([
      alice.addPeer('bob', k1.publicKey),
      alice.addPeer('bob', k2.publicKey),
    ]);

    expect([...results].sort()).toEqual(['added', 'identity-changed']);
  });

  it('discards an offered low-order key when it is accepted', async () => {
    const { alice } = await pair();
    await alice.addPeer('bob', toBase64(new Uint8Array(32)));

    await expect(alice.acceptIdentityChange('bob')).rejects.toMatchObject({
      code: 'ERR_AUTH',
    });
    await expect(alice.acceptIdentityChange('bob')).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
    });
  });

  it('forgets pins when the peer leaves', async () => {
    const { alice } = await pair();
    const other = await manager('bob');
    await alice.addPeer('bob', other.publicKey);
    await alice.removePeer('bob');

    expect(await alice.addPeer('bob', other.publicKey)).toBe('added');
    await expect(alice.acceptIdentityChange('bob')).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
    });
  });
});

describe('verification', () => {
  it('refuses key distribution to unverified peers when requireVerified is set', async () => {
    const alice = await manager('alice', { ...NO_DEBOUNCE, requireVerified: true });
    const bob = await manager('bob');
    await alice.addPeer('bob', bob.publicKey, { rekey: false });
    await bob.addPeer('alice', alice.publicKey);

    await expect(alice.envelopeFor('bob')).rejects.toMatchObject({
      code: 'ERR_PERMISSION',
    });
    alice.markVerified('bob');
    expect(alice.isVerified('bob')).toBe(true);
    const env = await alice.envelopeFor('bob');
    await expect(bob.openEnvelope('alice', env)).resolves.toMatchObject({
      kid: alice.currentKid,
    });
  });

  it('distributes to unverified peers by default', async () => {
    const { alice } = await pair();

    await expect(alice.envelopeFor('bob')).resolves.toEqual(expect.any(String));
    expect(alice.isVerified('bob')).toBe(false);
    expect(alice.isVerified('nobody')).toBe(false);
  });

  it('cannot verify an unknown peer or one with a pending identity change', async () => {
    const { alice } = await pair();
    expect(() => alice.markVerified('nobody')).toThrow(
      expect.objectContaining({ code: 'ERR_NOT_FOUND' }) as Error,
    );

    await alice.addPeer('bob', (await manager('bob')).publicKey);

    expect(() => alice.markVerified('bob')).toThrow(
      expect.objectContaining({ code: 'ERR_STATE' }) as Error,
    );
  });
});

describe('peerIds', () => {
  it('lists every known peer and forgets removed ones', async () => {
    const alice = await manager('alice', NO_DEBOUNCE);
    expect(alice.peerIds()).toEqual([]);
    for (const id of ['p1', 'p2', 'p3'])
      await alice.addPeer(id, (await manager(id)).publicKey, { rekey: false });

    expect(alice.peerIds()).toEqual(['p1', 'p2', 'p3']);
    await alice.removePeer('p2');
    expect(alice.peerIds()).toEqual(['p1', 'p3']);
  });
});

describe('rotation on join and leave', () => {
  it('rekeys before the key is shared with a newcomer', async () => {
    const alice = await manager('alice'); // default debounce
    const bob = await manager('bob');
    await bob.addPeer('alice', alice.publicKey);
    const before = alice.currentKid;
    const kids = rotations(alice);

    await alice.addPeer('bob', bob.publicKey);
    const { kid } = await bob.openEnvelope('alice', await alice.envelopeFor('bob'));

    expect(kid).toBe(before + 1);
    expect(kids).toEqual([before + 1]);
    expect(alice.currentKid).toBe(before + 1);
  });

  it('can opt out of the join rotation', async () => {
    const { alice } = await pair();
    const before = alice.currentKid;
    const kids = rotations(alice);

    await alice.envelopeFor('bob');

    expect(kids).toEqual([]);
    expect(alice.currentKid).toBe(before);
  });

  it('coalesces a burst of joins and leaves into one rotation', async () => {
    vi.useFakeTimers();
    const alice = await manager('alice', { rotationDebounceMs: 250 });
    const before = alice.currentKid;
    const kids = rotations(alice);
    for (const id of ['a', 'b', 'c', 'd'])
      await alice.addPeer(id, (await manager(id)).publicKey);
    await alice.removePeer('a');
    await alice.removePeer('b');

    expect(kids).toEqual([]);
    await vi.advanceTimersByTimeAsync(249);
    expect(kids).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);

    expect(kids).toEqual([before + 1]);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(kids).toEqual([before + 1]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('rotates a pending key out before handing it to anyone', async () => {
    vi.useFakeTimers();
    const alice = await manager('alice', { rotationDebounceMs: 60_000 });
    const [b, c] = [await manager('b'), await manager('c')];
    await alice.addPeer('b', b.publicKey, { rekey: false });
    await alice.addPeer('c', c.publicKey, { rekey: false });
    await b.addPeer('alice', alice.publicKey, { rekey: false });
    const before = alice.currentKid;

    await alice.removePeer('c'); // the key c knew is slated for replacement
    const { kid } = await b.openEnvelope('alice', await alice.envelopeFor('b'));

    expect(kid).toBe(before + 1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('rotates at once without a debounce, and rotate() satisfies a pending request', async () => {
    const { alice } = await pair();
    const kids = rotations(alice);
    await alice.addPeer('x', (await manager('x')).publicKey);
    await alice.removePeer('x');
    expect(kids).toHaveLength(2);

    vi.useFakeTimers();
    const slow = await manager('slow', { rotationDebounceMs: 1000 });
    const slowKids = rotations(slow);
    await slow.addPeer('x', (await manager('x')).publicKey);
    await slow.rotate();
    await vi.advanceTimersByTimeAsync(5000);

    expect(slowKids).toHaveLength(1);
  });

  it('rewrites the previous key and gives listeners their own copy', async () => {
    const { alice } = await pair();
    const old = alice.currentKey;
    let received: Uint8Array | undefined;
    alice.on('sender-key', (_kid, key) => {
      received = key;
    });

    await alice.rotate();

    received?.fill(0);
    expect(alice.currentKey).not.toEqual(old);
    expect(alice.currentKey.some((b) => b !== 0)).toBe(true);
  });
});

describe('kid exhaustion', () => {
  it('refuses to rotate past 2^32 - 1 and never wraps', async () => {
    const alice = await manager('alice', { ...NO_DEBOUNCE, initialKid: 0xffff_fffe });

    await alice.rotate();
    expect(alice.currentKid).toBe(0xffff_ffff);
    const before = alice.currentKey;

    await expect(alice.rotate()).rejects.toMatchObject({ code: 'ERR_LIMIT' });
    expect(alice.currentKid).toBe(0xffff_ffff);
    expect(alice.currentKey).toEqual(before);
  });

  it('fails closed: a scheduled rotation that cannot happen blocks key distribution', async () => {
    const alice = await manager('alice', { ...NO_DEBOUNCE, initialKid: 0xffff_ffff });
    const bob = await manager('bob');
    await alice.addPeer('bob', bob.publicKey, { rekey: false });
    const errors: unknown[] = [];
    alice.on('rotation-error', (err) => errors.push(err));

    await alice.removePeer('carol'); // unknown: no rotation
    expect(errors).toHaveLength(0);
    await alice.addPeer('dave', (await manager('dave')).publicKey);

    expect(errors).toMatchObject([{ code: 'ERR_LIMIT' }]);
    await expect(alice.envelopeFor('bob')).rejects.toMatchObject({ code: 'ERR_LIMIT' });
  });

  it('validates the options', async () => {
    for (const initialKid of [-1, 1.5, 0x1_0000_0000])
      await expect(manager('a', { initialKid })).rejects.toMatchObject({
        code: 'ERR_MALFORMED',
      });
    await expect(manager('a', { rotationDebounceMs: -1 })).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    await expect(manager('')).rejects.toMatchObject({ code: 'ERR_MALFORMED' });
  });
});

describe('envelope validation', () => {
  /** Valid structure, key sealed by hand so a test can choose kid, ids and plaintext. */
  async function seal(
    alice: E2eeKeyManager,
    bobIdentity: IdentityKeyPair,
    plaintext: Uint8Array,
    ids: { from: string; to: string; kid: number },
  ): Promise<string> {
    const secret = new Uint8Array(
      await derivePairwiseSecret(
        bobIdentity,
        Uint8Array.from(Buffer.from(alice.publicKey, 'base64')),
      ),
    );
    const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, [
      'encrypt',
    ]);
    const iv = randomBytes(12);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: envelopeAad(ids.from, ids.to, ids.kid) },
      key,
      new Uint8Array(plaintext),
    );
    return JSON.stringify({
      v: 2,
      kid: ids.kid,
      iv: toBase64(iv),
      ct: toBase64(new Uint8Array(ct)),
    });
  }

  async function bobWithIdentity(): Promise<{
    alice: E2eeKeyManager;
    bob: E2eeKeyManager;
    bobIdentity: IdentityKeyPair;
  }> {
    const bobIdentity = await generateIdentity();
    const alice = await manager('alice', NO_DEBOUNCE);
    const bob = await manager('bob', NO_DEBOUNCE, bobIdentity);
    await alice.addPeer('bob', bob.publicKey, { rekey: false });
    await bob.addPeer('alice', alice.publicKey, { rekey: false });
    return { alice, bob, bobIdentity };
  }

  it('accepts a hand-sealed 16-byte key (harness sanity check)', async () => {
    const { alice, bob, bobIdentity } = await bobWithIdentity();
    const env = await seal(alice, bobIdentity, new Uint8Array(16).fill(5), {
      from: 'alice',
      to: 'bob',
      kid: 9,
    });

    await expect(bob.openEnvelope('alice', env)).resolves.toEqual({
      kid: 9,
      key: new Uint8Array(16).fill(5),
    });
  });

  it('rejects an authentic envelope whose key has the wrong length', async () => {
    const { alice, bob, bobIdentity } = await bobWithIdentity();
    const ids = { from: 'alice', to: 'bob', kid: 9 };
    const received = vi.fn();
    bob.on('receiver-key', received);

    for (const size of [0, 8, 15, 17, 32]) {
      const env = await seal(alice, bobIdentity, new Uint8Array(size), ids);
      await expect(bob.openEnvelope('alice', env)).rejects.toMatchObject({
        code: 'ERR_MALFORMED',
      });
    }
    expect(received).not.toHaveBeenCalled();
  });

  it('rejects bad base64, field sizes, JSON, versions and oversized payloads', async () => {
    const { alice, bob } = await pair();
    const good = JSON.parse(await alice.envelopeFor('bob')) as Record<string, unknown>;
    const variants: unknown[] = [
      { ...good, iv: '***not base64***' },
      { ...good, ct: '!!!' },
      { ...good, iv: toBase64(new Uint8Array(11)) },
      { ...good, iv: toBase64(new Uint8Array(13)) },
      { ...good, ct: toBase64(new Uint8Array(31)) },
      { ...good, ct: toBase64(new Uint8Array(33)) },
      { ...good, v: 1 },
      { ...good, v: 3 },
      { ...good, kid: -1 },
      { ...good, kid: 1.5 },
      { ...good, kid: 2 ** 32 },
      { ...good, kid: '5' },
      { ...good, iv: 7 },
      null,
      'text',
      [],
    ];

    for (const v of variants)
      await expect(bob.openEnvelope('alice', JSON.stringify(v))).rejects.toMatchObject({
        code: 'ERR_MALFORMED',
      });
    for (const payload of ['', '{', 'not json', 'x'.repeat(2000)])
      await expect(bob.openEnvelope('alice', payload)).rejects.toMatchObject({
        code: 'ERR_MALFORMED',
      });
    await expect(bob.openEnvelope('alice', 42 as never)).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
  });

  it('rejects a tampered ciphertext, iv or kid', async () => {
    const { alice, bob } = await pair();
    const good = JSON.parse(await alice.envelopeFor('bob')) as {
      kid: number;
      iv: string;
      ct: string;
    };
    const flip = (b64: string): string => {
      const bytes = Uint8Array.from(Buffer.from(b64, 'base64'));
      bytes[0] = bytes[0]! ^ 1;
      return toBase64(bytes);
    };

    for (const v of [
      { ...good, ct: flip(good.ct) },
      { ...good, iv: flip(good.iv) },
      { ...good, kid: good.kid + 1 },
    ])
      await expect(
        bob.openEnvelope('alice', JSON.stringify({ v: 2, ...v })),
      ).rejects.toMatchObject({
        code: 'ERR_AUTH',
      });
  });

  it('binds the envelope to sender and recipient', async () => {
    const { alice, bob } = await pair();
    const env = await alice.envelopeFor('bob');

    // bob replays alice's envelope back to alice as if it came from bob (from/to swapped)
    await expect(alice.openEnvelope('bob', env)).rejects.toMatchObject({
      code: 'ERR_AUTH',
    });
    await expect(bob.openEnvelope('nobody', env)).rejects.toMatchObject({
      code: 'ERR_NOT_FOUND',
    });
  });

  it('length-prefixes the AAD so ids containing the old separator cannot collide', () => {
    const a = envelopeAad('a|b', 'c', 1);
    const b = envelopeAad('a', 'b|c', 1);

    expect(a).not.toEqual(b);
    expect(envelopeAad('alice', 'bob', 1)).not.toEqual(envelopeAad('bob', 'alice', 1));
    expect(envelopeAad('alice', 'bob', 1)).not.toEqual(envelopeAad('alice', 'bob', 2));
    expect(envelopeAad('alice', 'bob', 7)).toEqual(envelopeAad('alice', 'bob', 7));
  });

  it('rejects v1 envelopes (ambiguous AAD)', async () => {
    const { alice, bob } = await pair();
    const v1 = { ...JSON.parse(await alice.envelopeFor('bob')), v: 1 } as unknown;

    await expect(bob.openEnvelope('alice', JSON.stringify(v1))).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
  });

  it('rejects invalid announced identities', async () => {
    const alice = await manager('alice', NO_DEBOUNCE);

    await expect(alice.addPeer('p', '***')).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    await expect(alice.addPeer('p', toBase64(new Uint8Array(31)))).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    await expect(alice.addPeer('p', toBase64(new Uint8Array(32)))).rejects.toMatchObject({
      code: 'ERR_AUTH',
    });
    await expect(alice.addPeer('', alice.publicKey)).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    await expect(alice.addPeer('x'.repeat(257), alice.publicKey)).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    expect(alice.peerIds()).toEqual([]);
  });
});

describe('dispose', () => {
  it('stops timers, wipes the key and refuses further use', async () => {
    vi.useFakeTimers();
    const alice = await manager('alice', { rotationDebounceMs: 1000 });
    const bob = await manager('bob');
    await alice.addPeer('bob', bob.publicKey);
    expect(vi.getTimerCount()).toBe(1);

    alice.dispose();

    expect(vi.getTimerCount()).toBe(0);
    expect(alice.peerIds()).toEqual([]);
    expect(alice.currentKey.every((b) => b === 0)).toBe(true);
    await expect(alice.envelopeFor('bob')).rejects.toMatchObject({ code: 'ERR_CLOSED' });
    await expect(alice.addPeer('bob', bob.publicKey)).rejects.toMatchObject({
      code: 'ERR_CLOSED',
    });
    await expect(alice.rotate()).rejects.toMatchObject({ code: 'ERR_CLOSED' });
  });
});

describe('deterministic identities as peers', () => {
  it('pins a seeded identity like any other', async () => {
    const identity = await identityFromSeed(new Uint8Array(32).fill(3));
    const alice = await manager('alice', NO_DEBOUNCE);
    const bob = await manager('bob', NO_DEBOUNCE, identity);

    expect(await alice.addPeer('bob', bob.publicKey)).toBe('added');
    expect(await alice.addPeer('bob', bob.publicKey)).toBe('unchanged');
  });
});
