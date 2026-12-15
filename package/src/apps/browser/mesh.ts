/**
 * Small-group peer-to-peer mesh over the signaling server's `p2p` mode.
 * Every pair of peers gets a `BrowserPeer` (perfect negotiation). Media is
 * DTLS-SRTP end-to-end by construction: no server ever decrypts it.
 * Use the SFU for more than ~4–6 participants.
 */
import { SignalingClient } from '../../libs/signaling/client.js';
import type {
  IceServerConfig,
  Logger,
  PeerSummary,
  QualityReport,
  ServerMessage,
  WebSocketFactory,
} from '../../types/index.js';
import { TypedEmitter } from '../../utils/helpers/emitter.js';
import { RtcError } from '../../utils/helpers/errors.js';
import { withTimeout } from '../../utils/helpers/timing.js';
import { BrowserPeer, isPolite } from './peer.js';

export interface MeshRoomOptions {
  url: string;
  room: string;
  peerId: string;
  token?: string;
  localStream?: MediaStream;
  iceTransportPolicy?: RTCIceTransportPolicy;
  webSocketFactory?: WebSocketFactory;
  logger?: Logger;
}

export interface MeshRoomEvents {
  [k: string]: unknown[];
  'peer-joined': [peerId: string, peer: BrowserPeer];
  'peer-left': [peerId: string];
  'track': [peerId: string, track: MediaStreamTrack, streams: readonly MediaStream[]];
  'quality': [peerId: string, report: QualityReport];
  'error': [RtcError];
}

export class MeshRoom extends TypedEmitter<MeshRoomEvents> {
  readonly peers = new Map<string, BrowserPeer>();
  #iceServers: IceServerConfig[] = [];

  private constructor(
    private readonly opts: MeshRoomOptions,
    private readonly signaling: SignalingClient,
  ) {
    super();
    signaling.on('message', (m) => {
      this.#onMessage(m);
    });
  }

  static async join(opts: MeshRoomOptions): Promise<MeshRoom> {
    const signaling = new SignalingClient({
      url: opts.url,
      ...(opts.webSocketFactory ? { webSocketFactory: opts.webSocketFactory } : {}),
      ...(opts.logger ? { logger: opts.logger } : {}),
    });
    const room = new MeshRoom(opts, signaling);
    await signaling.connect();
    const joined = new Promise<Extract<ServerMessage, { type: 'joined' }>>(
      (resolve, reject) => {
        const off = signaling.on('message', (m) => {
          if (m.type === 'joined') {
            off();
            resolve(m);
          } else if (m.type === 'error') {
            off();
            reject(new RtcError(m.code, m.message));
          }
        });
      },
    );
    signaling.send({
      type: 'join',
      room: opts.room,
      peerId: opts.peerId,
      ...(opts.token ? { token: opts.token } : {}),
    });
    const msg = await withTimeout(joined, 15_000, 'join');
    if (msg.mode !== 'p2p')
      throw new RtcError('ERR_STATE', `server is in ${msg.mode} mode; use SfuClient`);
    room.#iceServers = msg.iceServers;
    // Newcomers initiate towards existing peers; perfect negotiation handles any glare.
    for (const p of msg.peers) room.#connect(p);
    return room;
  }

  leave(): void {
    for (const p of this.peers.values()) p.close();
    this.peers.clear();
    this.signaling.close();
  }

  #connect(summary: PeerSummary): BrowserPeer {
    const existing = this.peers.get(summary.peerId);
    if (existing) return existing;
    const peer = new BrowserPeer({
      remotePeerId: summary.peerId,
      polite: isPolite(this.opts.peerId, summary.peerId),
      signal: (data) => {
        this.signaling.send({ type: 'signal', to: summary.peerId, data });
      },
      iceServers: this.#iceServers,
      ...(this.opts.iceTransportPolicy
        ? { iceTransportPolicy: this.opts.iceTransportPolicy }
        : {}),
      ...(this.opts.logger ? { logger: this.opts.logger } : {}),
    });
    peer.on('track', (track, streams) => {
      this.emit('track', summary.peerId, track, streams);
    });
    peer.on('quality', (r) => {
      this.emit('quality', summary.peerId, r);
    });
    peer.on('error', (e) => {
      this.emit('error', e);
    });
    for (const t of this.opts.localStream?.getTracks() ?? [])
      peer.addTrack(t, this.opts.localStream!);
    this.peers.set(summary.peerId, peer);
    this.emit('peer-joined', summary.peerId, peer);
    return peer;
  }

  #onMessage(m: ServerMessage): void {
    switch (m.type) {
      case 'peer-joined':
        this.#connect(m.peer);
        return;
      case 'peer-left':
        this.peers.get(m.peerId)?.close();
        this.peers.delete(m.peerId);
        this.emit('peer-left', m.peerId);
        return;
      case 'signal':
        void this.#connect({ peerId: m.from }).handleSignal(m.data);
        return;
      case 'error':
        this.emit('error', new RtcError(m.code, m.message));
        return;
      default:
        return;
    }
  }
}
