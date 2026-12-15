import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  isNativeAvailable,
  parseSdp,
  platformSuffixes,
  RtcServer,
} from '../src/apps/node/index.js';
import {
  loadNative,
  NATIVE_BINARY_NAME,
  nativeCandidates,
} from '../src/apps/node/native.js';
import { chromeOffer, until } from './fixtures.js';

describe('native loader', () => {
  it('knows the platform triple', () => {
    expect(platformSuffixes()[0]).toContain(process.arch);
  });

  it('looks for the addon under the napi binaryName from package.json', () => {
    const pkg = JSON.parse(
      readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
    ) as {
      napi: { binaryName: string };
    };
    const dir = join('/pkg', 'native');

    expect(NATIVE_BINARY_NAME).toBe(pkg.napi.binaryName);
    expect(nativeCandidates(dir)).toContain(
      join(dir, `${pkg.napi.binaryName}.${platformSuffixes()[0]}.node`),
    );
  });
});

describe.skipIf(!isNativeAvailable())('RtcServer (native)', () => {
  it('runs the session lifecycle with typed events', async () => {
    const server = await RtcServer.start({
      bindIp: '127.0.0.1',
      workers: 2,
      statsIntervalMs: 0,
    });
    expect(server.localAddresses).toHaveLength(2);
    expect(server.fingerprint).toMatch(/^sha-256 ([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

    const states: string[] = [];
    const published: string[] = [];
    server.on('session-state', (s) =>
      states.push(`${s.peerId}:${s.state}${s.reason ? `:${s.reason}` : ''}`),
    );
    server.on('track-published', (t) => published.push(t.trackId));

    const sid = server.createSession('room', 'alice');
    const res = server.negotiate(sid, chromeOffer());
    expect(res.answer).toMatch(/a=group:BUNDLE 0 1 2/);
    expect(res.answer).toContain('a=candidate:');
    expect(res.answer).not.toContain('alice');
    expect(res.published).toHaveLength(2);
    await until(() => published.length === 2);

    expect(
      server
        .roomTracks('room')
        .map((t) => t.kind)
        .sort(),
    ).toEqual(['audio', 'video']);
    expect(server.sessionStats(sid)).toMatchObject({
      peerId: 'alice',
      state: 'new',
      quality: 5,
    });
    const stats = server.stats();
    expect(stats.sessions).toBe(1);
    expect(Object.keys(stats.transport).sort()).toEqual(
      [
        'addressChanges',
        'addressClaimsRefused',
        'addressSwitchesDeferred',
        'degraded',
        'degradedEvents',
        'eventsDropped',
        'feedbackCapped',
        'feedbackCoalesced',
        'feedbackUnauthorized',
        'lockPoisoned',
        'noConsentDrops',
        'preAuthPanics',
        'recvErrors',
        'recvWorkersAlive',
        'sendErrors',
        'sessionPanics',
        'srtpSendErrors',
        'stunRateLimited',
        'stunUnauthDropped',
        'taskPanics',
        'unknownSsrcDrops',
      ].sort(),
    );
    expect(stats.transport).toMatchObject({
      degraded: false,
      recvWorkersAlive: 2,
      taskPanics: 0,
    });

    // Renegotiation that changes the DTLS identity before DTLS starts is allowed; bad input is typed.
    expect(() => server.negotiate(sid, 'v=0\r\nm=audio')).toThrow(
      expect.objectContaining({ code: 'ERR_MALFORMED' }) as Error,
    );
    expect(() => server.createSession('room', 'alice')).toThrow(
      expect.objectContaining({ code: 'ERR_STATE' }) as Error,
    );
    expect(() => server.sessionStats('123')).toThrow(
      expect.objectContaining({ code: 'ERR_NOT_FOUND' }) as Error,
    );

    await server.closeSession(sid);
    await until(() => states.includes('alice:closed:kicked'));
    expect(server.roomTracks('room')).toEqual([]);
    await server.close();
    expect(states[0]).toBe('alice:new');
  });

  it('rotates native SFrame senders and reports registry usage', () => {
    const native = loadNative();
    const before = native.sframeRegistryUsage();
    const key = crypto.getRandomValues(new Uint8Array(16));
    const sender = new native.NativeSframeSender(1, key);

    // The raw addon classes throw napi errors whose message starts with the RtcError code.
    expect(() => sender.rotate(1, crypto.getRandomValues(new Uint8Array(16)))).toThrow(
      /^ERR_STATE: /,
    );
    expect(() => new native.NativeSframeSender(1, key)).toThrow(/^ERR_STATE: /);
    expect(() => new native.NativeSframeSender(2, new Uint8Array(15))).toThrow(
      /^ERR_MALFORMED: /,
    );
    sender.rotate(2, crypto.getRandomValues(new Uint8Array(16)));

    const after = native.sframeRegistryUsage();
    expect(after.used).toBe(before.used + 2);
    expect(after.used + after.remaining).toBe(after.limit);
  });

  it('exposes the Rust SDP parser', () => {
    const model = parseSdp(chromeOffer()) as { media: { kind: string }[] };
    expect(model.media.map((m) => m.kind)).toEqual(['audio', 'video', 'video']);
  });
});
