import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import { afterEach, describe, expect, it } from 'vitest';

import {
  RtcServer,
  SignalingServer,
  SignalingClient,
  type ServerMessage,
} from '../src/apps/node/index.js';
import { isNativeAvailable } from '../src/apps/node/native.js';
import { chromeOffer, subscriberOffer, until } from './fixtures.js';

interface Harness {
  url: string;
  signaling: SignalingServer;
  http: Server;
}

const cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const c of cleanups.splice(0).reverse()) await c();
});

async function harness(
  opts: ConstructorParameters<typeof SignalingServer>[0],
): Promise<Harness> {
  const signaling = new SignalingServer({ path: '/rtc', ...opts });
  const http = createServer();
  signaling.attach(http);
  await new Promise<void>((r) => http.listen(0, '127.0.0.1', r));
  cleanups.push(() => {
    signaling.close();
    http.close();
  });
  return {
    url: `ws://127.0.0.1:${(http.address() as AddressInfo).port}/rtc`,
    signaling,
    http,
  };
}

async function client(
  url: string,
): Promise<{ c: SignalingClient; inbox: ServerMessage[] }> {
  const c = new SignalingClient({ url, reconnect: false });
  const inbox: ServerMessage[] = [];
  c.on('message', (m) => inbox.push(m));
  await c.connect();
  cleanups.push(() => {
    c.close();
  });
  return { c, inbox };
}

describe('SignalingServer (p2p mode)', () => {
  it('relays signals and E2EE keys only inside a room', async () => {
    const { url, signaling } = await harness({
      mode: 'p2p',
      iceServers: [{ urls: 'stun:stun.example.org' }],
    });
    const a = await client(url);
    const b = await client(url);
    const x = await client(url);
    a.c.send({ type: 'join', room: 'room1', peerId: 'alice', e2eePublicKey: 'AAAA' });
    await until(() => a.inbox.some((m) => m.type === 'joined'));
    b.c.send({ type: 'join', room: 'room1', peerId: 'bob' });
    x.c.send({ type: 'join', room: 'other', peerId: 'mallory' });
    await until(
      () =>
        b.inbox.some((m) => m.type === 'joined') &&
        x.inbox.some((m) => m.type === 'joined'),
    );

    const joined = b.inbox.find((m) => m.type === 'joined');
    expect(joined).toMatchObject({
      mode: 'p2p',
      peers: [{ peerId: 'alice', e2eePublicKey: 'AAAA' }],
      iceServers: [{ urls: 'stun:stun.example.org' }],
    });
    await until(() => a.inbox.some((m) => m.type === 'peer-joined'));

    b.c.send({
      type: 'signal',
      to: 'alice',
      data: { kind: 'description', description: { type: 'offer', sdp: 'v=0\r\n' } },
    });
    b.c.send({ type: 'e2ee-key', to: 'alice', payload: 'opaque' });
    await until(
      () =>
        a.inbox.filter((m) => m.type === 'signal' || m.type === 'e2ee-key').length === 2,
    );
    expect(a.inbox.find((m) => m.type === 'signal')).toMatchObject({
      from: 'bob',
      data: { kind: 'description' },
    });

    x.c.send({
      type: 'signal',
      to: 'alice',
      data: { kind: 'candidate', candidate: null },
    });
    await until(() => x.inbox.some((m) => m.type === 'error'));
    expect(x.inbox.find((m) => m.type === 'error')).toMatchObject({
      code: 'ERR_NOT_FOUND',
    });
    expect(signaling.rooms().get('room1')).toEqual(['alice', 'bob']);

    b.c.close();
    await until(() => a.inbox.some((m) => m.type === 'peer-left'));
    expect(signaling.rooms().get('room1')).toEqual(['alice']);
  });

  it('authenticates, rejects duplicates, validates input and rate-limits', async () => {
    const { url } = await harness({
      mode: 'p2p',
      authenticate: ({ token }) => token === 'good',
      rateLimit: { burst: 5, perSecond: 1 },
    });
    const bad = await client(url);
    const closed = new Promise<void>((r) => {
      bad.c.on('state', (s) => {
        if (s === 'closed') r();
      });
    });
    bad.c.send({ type: 'join', room: 'r', peerId: 'p', token: 'bad' });
    await closed;
    expect(bad.inbox.find((m) => m.type === 'error')).toMatchObject({ code: 'ERR_AUTH' });

    const a = await client(url);
    a.c.send({ type: 'join', room: 'r', peerId: 'p', token: 'good' });
    await until(() => a.inbox.some((m) => m.type === 'joined'));
    const dup = await client(url);
    dup.c.send({ type: 'join', room: 'r', peerId: 'p', token: 'good' });
    await until(() => dup.inbox.some((m) => m.type === 'error'));

    a.c.send({ type: 'offer', requestId: '1', sdp: 'v=0', subscriptions: {} });
    for (let i = 0; i < 10; i++) a.c.send({ type: 'ping', ts: i });
    await until(() =>
      a.inbox.some((m) => m.type === 'error' && m.code === 'ERR_RATE_LIMITED'),
    );
    expect(
      a.inbox.find((m) => m.type === 'error' && m.code === 'ERR_STATE'),
    ).toBeDefined();
  });
});

describe.skipIf(!isNativeAvailable())('SignalingServer (sfu mode, native core)', () => {
  it('negotiates with the Rust media server and announces tracks', async () => {
    const rtc = await RtcServer.start({
      bindIp: '127.0.0.1',
      workers: 2,
      statsIntervalMs: 0,
    });
    cleanups.push(() => rtc.close());
    const { url } = await harness({ mode: 'sfu', rtc });

    const alice = await client(url);
    alice.c.send({ type: 'join', room: 'demo', peerId: 'alice' });
    await until(() => alice.inbox.some((m) => m.type === 'joined'));
    const answer = await alice.c.request({
      type: 'offer',
      sdp: chromeOffer('ALIC'),
      subscriptions: {},
    });
    expect(answer.type).toBe('answer');
    if (answer.type !== 'answer') return;
    expect(answer.sdp).toContain('a=ice-lite');
    expect(answer.sdp).toContain(`a=fingerprint:${rtc.fingerprint}`);
    expect(answer.published.map((t) => t.trackId).sort()).toEqual(['alice:0', 'alice:1']);

    const bob = await client(url);
    bob.c.send({ type: 'join', room: 'demo', peerId: 'bob' });
    await until(() => bob.inbox.some((m) => m.type === 'joined'));
    expect(bob.inbox.find((m) => m.type === 'joined')).toMatchObject({
      mode: 'sfu',
      tracks: expect.arrayContaining([
        expect.objectContaining({ trackId: 'alice:0', kind: 'audio', ssrc: 1111 }),
      ]) as unknown,
    });

    const sub = await bob.c.request({
      type: 'offer',
      sdp: subscriberOffer(),
      subscriptions: { '0': 'alice:0' },
    });
    expect(sub.type).toBe('answer');
    if (sub.type !== 'answer') return;
    // Subscribers see a pooled SSRC and opaque HMAC ids (`c`/`s`/`t` + 24 hex), never the
    // publisher's SSRC, peer id or track id.
    const cname = /^a=ssrc:(\d+) cname:c[0-9a-f]{24}\r?$/m.exec(sub.sdp);
    expect(cname).not.toBeNull();
    const ssrc = Number(cname?.[1]);
    expect(ssrc).not.toBe(1111);
    expect(sub.sdp).toMatch(
      new RegExp(`^a=ssrc:${ssrc} msid:s[0-9a-f]{24} t[0-9a-f]{24}\\r?$`, 'm'),
    );
    expect(sub.sdp).toMatch(/^a=msid:s[0-9a-f]{24} t[0-9a-f]{24}\r?$/m);
    expect(sub.sdp).not.toContain('alice');

    // Errors come back correlated to the request.
    await expect(
      bob.c.request({ type: 'offer', sdp: 'garbage', subscriptions: {} }),
    ).rejects.toMatchObject({
      code: 'ERR_MALFORMED',
    });
    await expect(
      bob.c.request({
        type: 'offer',
        sdp: subscriberOffer(),
        subscriptions: { '0': 'nobody:9' },
      }),
    ).rejects.toMatchObject({ code: 'ERR_NOT_FOUND' });

    // Alice leaves: her tracks are withdrawn from Bob.
    alice.c.close();
    await until(
      () =>
        bob.inbox.filter((m) => m.type === 'track-removed').length === 2 &&
        bob.inbox.some((m) => m.type === 'peer-left'),
    );
    expect(rtc.roomTracks('demo')).toEqual([]);
  });
});
