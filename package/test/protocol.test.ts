import { describe, expect, it } from 'vitest';

import {
  encodeMessage,
  parseClientMessage,
  parseServerMessage,
  toBase64,
} from '../src/index.js';

const KEY = toBase64(new Uint8Array(32).fill(7));
const track = {
  trackId: 'bob:1',
  room: 'r',
  peerId: 'bob',
  kind: 'video',
  codec: 'video/VP8',
  clockRate: 90000,
  ssrc: 1234,
  streamId: 's1',
};
const server = (m: unknown): string => JSON.stringify(m);
const malformed = expect.objectContaining({ code: 'ERR_MALFORMED' }) as Error;

describe('signaling protocol validation', () => {
  it('accepts well-formed client messages', () => {
    expect(
      parseClientMessage(
        JSON.stringify({ type: 'join', room: 'r-1', peerId: 'alice', token: 't' }),
      ),
    ).toEqual({
      type: 'join',
      room: 'r-1',
      peerId: 'alice',
      token: 't',
    });
    const offer = parseClientMessage(
      JSON.stringify({
        type: 'offer',
        requestId: '1',
        sdp: 'v=0',
        subscriptions: { '2': 'bob:0' },
      }),
    );
    expect(offer).toEqual({
      type: 'offer',
      requestId: '1',
      sdp: 'v=0',
      subscriptions: { '2': 'bob:0' },
    });
    const sig = parseClientMessage(
      JSON.stringify({
        type: 'signal',
        to: 'bob',
        data: {
          kind: 'candidate',
          candidate: { candidate: 'candidate:1 1 udp 1 1.2.3.4 5 typ host', sdpMid: '0' },
        },
      }),
    );
    expect(sig).toMatchObject({
      type: 'signal',
      to: 'bob',
      data: { kind: 'candidate', candidate: { sdpMid: '0', sdpMLineIndex: null } },
    });
  });

  it.each([
    ['not json', 'ERR_MALFORMED'],
    [JSON.stringify([1]), 'ERR_MALFORMED'],
    [JSON.stringify({ type: 'nope' }), 'ERR_MALFORMED'],
    [JSON.stringify({ type: 'join', room: 'bad room', peerId: 'a' }), 'ERR_MALFORMED'],
    [
      JSON.stringify({ type: 'join', room: 'r', peerId: 'x'.repeat(200) }),
      'ERR_MALFORMED',
    ],
    [JSON.stringify({ type: 'offer', requestId: '1', sdp: 5 }), 'ERR_MALFORMED'],
    [JSON.stringify({ type: 'offer', requestId: 'a b', sdp: 'v=0' }), 'ERR_MALFORMED'],
    [
      JSON.stringify({ type: 'offer', requestId: '1', sdp: 'v=0', subscriptions: [] }),
      'ERR_MALFORMED',
    ],
    [
      JSON.stringify({
        type: 'offer',
        requestId: '1',
        sdp: 'v=0',
        subscriptions: { 'm id': 'bob:0' },
      }),
      'ERR_MALFORMED',
    ],
    [
      JSON.stringify({
        type: 'offer',
        requestId: '1',
        sdp: 'v=0',
        subscriptions: { '0': 'bad track!' },
      }),
      'ERR_MALFORMED',
    ],
    [
      JSON.stringify({ type: 'join', room: 'r', peerId: 'a', e2eePublicKey: 'AAAA' }),
      'ERR_MALFORMED',
    ],
    [JSON.stringify({ type: 'ping', ts: 'x' }), 'ERR_MALFORMED'],
    [
      JSON.stringify({ type: 'e2ee-key', to: 'b', payload: 'x'.repeat(5000) }),
      'ERR_MALFORMED',
    ],
    [
      JSON.stringify({
        type: 'signal',
        to: 'b',
        data: { kind: 'description', description: { type: 'evil' } },
      }),
      'ERR_MALFORMED',
    ],
    [
      JSON.stringify({
        type: 'signal',
        to: 'b',
        data: { kind: 'candidate', candidate: { candidate: 'x', sdpMLineIndex: -1 } },
      }),
      'ERR_MALFORMED',
    ],
  ])('rejects %s', (raw, code) => {
    expect(() => parseClientMessage(raw)).toThrow(
      expect.objectContaining({ code }) as Error,
    );
  });

  it('enforces the size limit', () => {
    expect(() =>
      parseClientMessage(
        JSON.stringify({ type: 'ping', ts: 1, pad: 'x'.repeat(200) }),
        100,
      ),
    ).toThrow(expect.objectContaining({ code: 'ERR_LIMIT' }) as Error);
    expect(() => parseClientMessage(new Uint8Array(3) as unknown as string)).toThrow();
  });

  it('validates server messages on the client', () => {
    expect(parseServerMessage(JSON.stringify({ type: 'pong', ts: 1 }))).toEqual({
      type: 'pong',
      ts: 1,
    });
    expect(() =>
      parseServerMessage(JSON.stringify({ type: 'signal', from: 'a b', data: {} })),
    ).toThrow();
    expect(() => parseServerMessage(JSON.stringify({ type: 'unknown' }))).toThrow();
  });

  it('rejects frames whose UTF-8 size exceeds the limit even if the UTF-16 length fits', () => {
    const raw = JSON.stringify({ type: 'ping', ts: 1, pad: '€'.repeat(40) });
    expect(raw.length).toBeLessThan(100);
    expect(() => parseClientMessage(raw, 100)).toThrow(
      expect.objectContaining({ code: 'ERR_LIMIT' }) as Error,
    );
    expect(() => parseClientMessage(raw, 200)).not.toThrow();
  });

  it('preserves usernameFragment on candidates and does not invent description fields', () => {
    const sig = parseClientMessage(
      JSON.stringify({
        type: 'signal',
        to: 'bob',
        data: {
          kind: 'candidate',
          candidate: {
            candidate: 'c',
            sdpMid: '0',
            sdpMLineIndex: 0,
            usernameFragment: 'abcd',
          },
        },
      }),
    );
    expect(sig).toMatchObject({ data: { candidate: { usernameFragment: 'abcd' } } });
    const rollback = parseClientMessage(
      JSON.stringify({
        type: 'signal',
        to: 'bob',
        data: { kind: 'description', description: { type: 'rollback' } },
      }),
    );
    expect(rollback).toEqual({
      type: 'signal',
      to: 'bob',
      data: { kind: 'description', description: { type: 'rollback' } },
    });
  });

  it('keeps __proto__ subscriptions as inert data', () => {
    const raw =
      '{"type":"offer","requestId":"1","sdp":"v=0","subscriptions":{"__proto__":"bob:0"}}';
    const msg = parseClientMessage(raw);
    if (msg.type !== 'offer') throw new Error('unexpected');
    expect(Object.getPrototypeOf(msg.subscriptions)).toBeNull();
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
    expect(Object.keys(msg.subscriptions)).toEqual(['__proto__']);
  });

  it('bounds the number of subscriptions', () => {
    const subscriptions = Object.fromEntries(
      Array.from({ length: 257 }, (_, i) => [`m${i}`, 'bob:0']),
    );
    expect(() =>
      parseClientMessage(
        JSON.stringify({ type: 'offer', requestId: '1', sdp: 'v=0', subscriptions }),
      ),
    ).toThrow(malformed);
  });

  it('parses leave, ping and e2ee-key client messages', () => {
    expect(parseClientMessage('{"type":"leave"}')).toEqual({ type: 'leave' });
    expect(parseClientMessage('{"type":"ping","ts":5}')).toEqual({ type: 'ping', ts: 5 });
    expect(
      parseClientMessage('{"type":"e2ee-key","to":"bob","payload":"opaque"}'),
    ).toEqual({ type: 'e2ee-key', to: 'bob', payload: 'opaque' });
    expect(
      parseClientMessage(
        server({ type: 'join', room: 'r', peerId: 'a', e2eePublicKey: KEY }),
      ),
    ).toMatchObject({ e2eePublicKey: KEY });
  });
});

describe('server message validation', () => {
  const peer = { peerId: 'alice', e2eePublicKey: KEY };
  const joined = {
    type: 'joined',
    peerId: 'me',
    mode: 'sfu',
    peers: [peer],
    tracks: [track],
    iceServers: [
      {
        urls: ['stun:stun.example.org:3478', 'turns:turn.example.org:443'],
        username: 'u',
        credential: 'c',
      },
      { urls: 'stun:stun2.example.org' },
    ],
  };
  const valid: [string, unknown][] = [
    ['joined', joined],
    ['answer', { type: 'answer', requestId: 'r1', sdp: 'v=0', published: [track] }],
    ['peer-joined', { type: 'peer-joined', peer }],
    ['peer-joined without key', { type: 'peer-joined', peer: { peerId: 'a' } }],
    ['peer-left', { type: 'peer-left', peerId: 'alice' }],
    ['track-published', { type: 'track-published', track }],
    ['track-removed', { type: 'track-removed', trackId: 'bob:1' }],
    [
      'signal',
      {
        type: 'signal',
        from: 'bob',
        data: { kind: 'description', description: { type: 'offer', sdp: 'v=0' } },
      },
    ],
    ['e2ee-key', { type: 'e2ee-key', from: 'bob', payload: 'opaque' }],
    ['connection-state', { type: 'connection-state', state: 'connected', reason: null }],
    [
      'connection-state closed',
      { type: 'connection-state', state: 'closed', reason: 'kicked' },
    ],
    ['error', { type: 'error', code: 'ERR_AUTH', message: 'nope', requestId: 'r1' }],
    ['pong', { type: 'pong', ts: 1 }],
  ];

  it.each(valid)('accepts a valid %s message', (_name, msg) => {
    expect(parseServerMessage(server(msg))).toMatchObject(msg as object);
  });

  it('round-trips through encodeMessage', () => {
    const parsed = parseServerMessage(encodeMessage(joined as never));
    expect(parsed).toEqual(joined);
  });

  const bad = (m: object, patch: object): string => server({ ...m, ...patch });
  const track0 = (patch: object): object => ({ ...track, ...patch });
  const invalid: [string, string][] = [
    ['joined: bad peerId', bad(joined, { peerId: 'a b' })],
    ['joined: bad mode', bad(joined, { mode: 'mcu' })],
    ['joined: peers not array', bad(joined, { peers: {} })],
    [
      'joined: too many peers',
      bad(joined, { peers: Array.from({ length: 1025 }, () => peer) }),
    ],
    [
      'joined: too many tracks',
      bad(joined, { tracks: Array.from({ length: 4097 }, () => track) }),
    ],
    [
      'joined: too many iceServers',
      bad(joined, { iceServers: Array.from({ length: 17 }, () => ({ urls: 'stun:a' })) }),
    ],
    [
      'joined: iceServer url scheme',
      bad(joined, { iceServers: [{ urls: 'http://evil' }] }),
    ],
    ['joined: iceServer urls missing', bad(joined, { iceServers: [{}] })],
    [
      'joined: iceServer credential type',
      bad(joined, { iceServers: [{ urls: 'stun:a', credential: 5 }] }),
    ],
    [
      'joined: peer key short',
      bad(joined, { peers: [{ peerId: 'a', e2eePublicKey: 'AAAA' }] }),
    ],
    [
      'joined: peer key not base64',
      bad(joined, { peers: [{ peerId: 'a', e2eePublicKey: `${'!'.repeat(43)}=` }] }),
    ],
    [
      'joined: peer key non-canonical',
      bad(joined, { peers: [{ peerId: 'a', e2eePublicKey: `${KEY.slice(0, 42)}B=` }] }),
    ],
    ['joined: track kind', bad(joined, { tracks: [track0({ kind: 'text' })] })],
    ['joined: track ssrc range', bad(joined, { tracks: [track0({ ssrc: 2 ** 32 })] })],
    [
      'joined: track clockRate float',
      bad(joined, { tracks: [track0({ clockRate: 1.5 })] }),
    ],
    ['joined: track id charset', bad(joined, { tracks: [track0({ trackId: '<x>' })] })],
    ['joined: track not object', bad(joined, { tracks: ['x'] })],
    ['answer: missing requestId', server({ type: 'answer', sdp: 'v=0', published: [] })],
    ['answer: published missing', server({ type: 'answer', requestId: 'r', sdp: 'v=0' })],
    [
      'answer: sdp too large',
      server({
        type: 'answer',
        requestId: 'r',
        sdp: 'x'.repeat(100 * 1024 + 1),
        published: [],
      }),
    ],
    ['peer-joined: no peer', server({ type: 'peer-joined' })],
    ['peer-left: bad id', server({ type: 'peer-left', peerId: '../x' })],
    [
      'track-published: bad track',
      server({ type: 'track-published', track: { trackId: 'x' } }),
    ],
    ['track-removed: bad id', server({ type: 'track-removed', trackId: 5 })],
    ['signal: bad from', server({ type: 'signal', from: 'a b', data: {} })],
    ['signal: bad kind', server({ type: 'signal', from: 'a', data: { kind: 'x' } })],
    ['e2ee-key: bad from', server({ type: 'e2ee-key', from: '', payload: 'x' })],
    [
      'e2ee-key: payload too big',
      server({ type: 'e2ee-key', from: 'a', payload: 'x'.repeat(4097) }),
    ],
    [
      'connection-state: bad state',
      server({ type: 'connection-state', state: 'exploded', reason: null }),
    ],
    [
      'connection-state: bad reason',
      server({ type: 'connection-state', state: 'closed', reason: 'because' }),
    ],
    ['error: no message', server({ type: 'error', code: 'ERR_AUTH' })],
    ['error: code type', server({ type: 'error', code: 5, message: 'm' })],
    [
      'error: bad requestId',
      server({ type: 'error', code: 'ERR_AUTH', message: 'm', requestId: 'a b' }),
    ],
    ['pong: no ts', server({ type: 'pong' })],
    ['pong: ts string', server({ type: 'pong', ts: '1' })],
    ['unknown type', server({ type: 'join', room: 'r', peerId: 'a' })],
  ];

  it.each(invalid)('rejects %s', (_name, raw) => {
    expect(() => parseServerMessage(raw)).toThrow(malformed);
  });

  it('drops unknown properties instead of passing them through', () => {
    const msg = parseServerMessage(
      server({ type: 'peer-left', peerId: 'a', more: { x: 1 }, extra: 'y' }),
    );
    expect(msg).toEqual({ type: 'peer-left', peerId: 'a' });
  });

  it('degrades unknown error codes and truncates long error text', () => {
    const msg = parseServerMessage(
      server({ type: 'error', code: 'ERR_FUTURE', message: 'm'.repeat(5000) }),
    );
    expect(msg).toMatchObject({ type: 'error', code: 'ERR_IO' });
    expect((msg as { message: string }).message).toHaveLength(1024);
  });

  it('preserves usernameFragment on candidates from the server', () => {
    const msg = parseServerMessage(
      server({
        type: 'signal',
        from: 'bob',
        data: {
          kind: 'candidate',
          candidate: { candidate: 'c', usernameFragment: 'uf' },
        },
      }),
    );
    expect(msg).toMatchObject({ data: { candidate: { usernameFragment: 'uf' } } });
  });

  it('enforces the server frame size limit and text frames', () => {
    expect(() =>
      parseServerMessage(server({ type: 'pong', ts: 1, pad: 'x'.repeat(300) }), 100),
    ).toThrow(expect.objectContaining({ code: 'ERR_LIMIT' }) as Error);
    expect(() => parseServerMessage(new Uint8Array(3))).toThrow(malformed);
  });
});
