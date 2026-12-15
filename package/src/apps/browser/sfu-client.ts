/**
 * Browser client for the rtcstack SFU.
 *
 * The client is always the offerer and the server the answerer, so there is
 * no glare; negotiations are serialised through a queue. Publishing uses
 * `sendonly` transceivers; each remote track gets a `recvonly` transceiver
 * whose mid is mapped to the track id in the offer's `subscriptions`.
 */
import { E2EE_COMPATIBLE_VIDEO_CODECS } from '../../libs/e2ee/codecs.js';
import { E2eeKeyManager } from '../../libs/e2ee/key-manager.js';
import { SignalingClient } from '../../libs/signaling/client.js';
import { StatsMonitor } from '../../libs/stats/index.js';
import type {
  ConnectionState,
  Logger,
  PeerSummary,
  QualityReport,
  ServerMessage,
  TrackInfo,
  WebSocketFactory,
} from '../../types/index.js';
import { TypedEmitter } from '../../utils/helpers/emitter.js';
import { RtcError } from '../../utils/helpers/errors.js';
import { silentLogger } from '../../utils/helpers/logger.js';
import { AsyncQueue, withTimeout } from '../../utils/helpers/timing.js';
import { e2eePeerConnectionConfig, FrameCryptor } from './e2ee-transform.js';

export interface SfuClientOptions {
  url: string;
  room: string;
  peerId: string;
  token?: string;
  /** Subscribe to every published track automatically (default true). */
  autoSubscribe?: boolean;
  e2ee?: { enabled: boolean; worker?: Worker; rotationIntervalMs?: number };
  iceTransportPolicy?: RTCIceTransportPolicy;
  statsIntervalMs?: number;
  webSocketFactory?: WebSocketFactory;
  logger?: Logger;
}

export interface RemoteTrack {
  trackId: string;
  peerId: string;
  kind: string;
  track: MediaStreamTrack;
  stream: MediaStream;
}

export interface SfuClientEvents {
  [k: string]: unknown[];
  'track': [RemoteTrack];
  'track-ended': [trackId: string];
  'track-available': [TrackInfo];
  'peer-joined': [PeerSummary];
  'peer-left': [peerId: string];
  'connection-state': [RTCPeerConnectionState];
  'server-state': [ConnectionState];
  'quality': [QualityReport];
  'error': [RtcError];
}

interface Subscription {
  info: TrackInfo;
  transceiver: RTCRtpTransceiver;
  stream: MediaStream;
}

export class SfuClient extends TypedEmitter<SfuClientEvents> {
  readonly pc: RTCPeerConnection;
  readonly #signaling: SignalingClient;
  readonly #queue = new AsyncQueue();
  readonly #available = new Map<string, TrackInfo>();
  readonly #subs = new Map<string, Subscription>();
  readonly #published = new Map<MediaStreamTrack, RTCRtpTransceiver>();
  readonly #stats: StatsMonitor;
  readonly #opts: SfuClientOptions;
  readonly #log: Logger;
  #keys: E2eeKeyManager | undefined;
  #cryptor: FrameCryptor | undefined;
  #rotation: ReturnType<typeof setInterval> | undefined;
  #closed = false;

  private constructor(
    opts: SfuClientOptions,
    signaling: SignalingClient,
    pc: RTCPeerConnection,
  ) {
    super();
    this.#opts = opts;
    this.#log = opts.logger ?? silentLogger;
    this.#signaling = signaling;
    this.pc = pc;
    this.#stats = new StatsMonitor(() => pc.getStats(), opts.statsIntervalMs ?? 2000);
    this.#stats.on('report', (r) => {
      this.emit('quality', r);
    });
    pc.onconnectionstatechange = () => {
      this.emit('connection-state', pc.connectionState);
      if (pc.connectionState === 'connected') this.#stats.start();
    };
    pc.ontrack = (ev) => {
      this.#onTrack(ev);
    };
    signaling.on('message', (m) => {
      void this.#onMessage(m);
    });
    signaling.on('error', (e) => {
      this.emit('error', e);
    });
  }

  /** Connect signaling, join the room and set up E2EE if requested. */
  static async join(opts: SfuClientOptions): Promise<SfuClient> {
    const e2ee = opts.e2ee?.enabled === true;
    const cryptor = e2ee
      ? new FrameCryptor(opts.e2ee?.worker ? { worker: opts.e2ee.worker } : {})
      : undefined;
    const pc = new RTCPeerConnection({
      bundlePolicy: 'max-bundle',
      rtcpMuxPolicy: 'require',
      iceTransportPolicy: opts.iceTransportPolicy ?? 'all',
      ...e2eePeerConnectionConfig(cryptor?.usesWorker ?? false),
    });
    const signaling = new SignalingClient({
      url: opts.url,
      ...(opts.webSocketFactory ? { webSocketFactory: opts.webSocketFactory } : {}),
      ...(opts.logger ? { logger: opts.logger } : {}),
    });
    const client = new SfuClient(opts, signaling, pc);
    client.#cryptor = cryptor;
    if (e2ee) client.#keys = await E2eeKeyManager.create(opts.peerId);
    await signaling.connect();
    const joined = new Promise<Extract<ServerMessage, { type: 'joined' }>>(
      (resolve, reject) => {
        const offMsg = signaling.on('message', (m) => {
          if (m.type === 'joined') {
            offMsg();
            resolve(m);
          } else if (m.type === 'error') {
            offMsg();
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
      ...(client.#keys ? { e2eePublicKey: client.#keys.publicKey } : {}),
    });
    const msg = await withTimeout(joined, 15_000, 'join');
    if (msg.mode !== 'sfu')
      throw new RtcError('ERR_STATE', `server is in ${msg.mode} mode; use MeshRoom`);
    if (msg.iceServers.length > 0)
      pc.setConfiguration({ ...pc.getConfiguration(), iceServers: msg.iceServers });
    await client.#setupE2ee(msg.peers);
    for (const t of msg.tracks) client.#available.set(t.trackId, t);
    if (opts.autoSubscribe !== false)
      for (const t of msg.tracks) client.#addSubscription(t);
    await client.#negotiate();
    return client;
  }

  get remoteTracks(): RemoteTrack[] {
    return [...this.#subs.values()].flatMap((s) => {
      const track = s.transceiver.receiver.track;
      return [
        {
          trackId: s.info.trackId,
          peerId: s.info.peerId,
          kind: s.info.kind,
          track,
          stream: s.stream,
        },
      ];
    });
  }

  get availableTracks(): TrackInfo[] {
    return [...this.#available.values()];
  }

  /** Publish a local track. Resolves when the server has accepted it. */
  async publish(track: MediaStreamTrack, stream?: MediaStream): Promise<void> {
    const tr = this.pc.addTransceiver(track, {
      direction: 'sendonly',
      streams: stream ? [stream] : [],
    });
    if (this.#cryptor && track.kind === 'video')
      this.#preferCodecs(tr, E2EE_COMPATIBLE_VIDEO_CODECS);
    this.#cryptor?.attachSender(tr.sender);
    this.#published.set(track, tr);
    await this.#negotiate();
  }

  async unpublish(track: MediaStreamTrack): Promise<void> {
    const tr = this.#published.get(track);
    if (!tr) return;
    this.#published.delete(track);
    tr.stop();
    await this.#negotiate();
  }

  async subscribe(trackId: string): Promise<void> {
    const info = this.#available.get(trackId);
    if (!info) throw new RtcError('ERR_NOT_FOUND', `track ${trackId} is not available`);
    if (this.#subs.has(trackId)) return;
    this.#addSubscription(info);
    await this.#negotiate();
  }

  async unsubscribe(trackId: string): Promise<void> {
    const s = this.#subs.get(trackId);
    if (!s) return;
    this.#subs.delete(trackId);
    s.transceiver.stop();
    this.emit('track-ended', trackId);
    await this.#negotiate();
  }

  /** Safety number to compare out-of-band with `peerId` (E2EE only). */
  safetyNumber(peerId: string): Promise<string> {
    if (!this.#keys)
      return Promise.reject(new RtcError('ERR_STATE', 'E2EE is not enabled'));
    return this.#keys.safetyNumber(peerId);
  }

  async leave(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    clearInterval(this.#rotation);
    this.#stats.stop();
    this.#signaling.close();
    for (const tr of this.pc.getTransceivers()) tr.stop();
    this.pc.close();
    return Promise.resolve();
  }

  // ------------------------------------------------------------ internals

  #addSubscription(info: TrackInfo): void {
    if (
      info.peerId === this.#opts.peerId ||
      this.#subs.has(info.trackId) ||
      (info.kind !== 'audio' && info.kind !== 'video')
    )
      return;
    const transceiver = this.pc.addTransceiver(info.kind, { direction: 'recvonly' });
    if (this.#cryptor) {
      if (info.kind === 'video')
        this.#preferCodecs(transceiver, E2EE_COMPATIBLE_VIDEO_CODECS);
      this.#cryptor.attachReceiver(
        transceiver.receiver,
        info.peerId,
        `${info.kind}/${info.codec}`,
      );
    }
    this.#subs.set(info.trackId, { info, transceiver, stream: new MediaStream() });
  }

  #preferCodecs(tr: RTCRtpTransceiver, names: readonly string[]): void {
    const caps = RTCRtpReceiver.getCapabilities('video');
    if (!caps) return;
    const wanted = caps.codecs.filter((c) =>
      names.some((n) => c.mimeType.toLowerCase() === `video/${n.toLowerCase()}`),
    );
    if (wanted.length > 0) tr.setCodecPreferences(wanted);
  }

  #negotiate(): Promise<void> {
    return this.#queue.run(async () => {
      if (this.#closed) return;
      await this.pc.setLocalDescription(await this.pc.createOffer());
      const subscriptions: Record<string, string> = {};
      for (const s of this.#subs.values())
        if (s.transceiver.mid) subscriptions[s.transceiver.mid] = s.info.trackId;
      const sdp = this.pc.localDescription?.sdp;
      if (!sdp) throw new RtcError('ERR_STATE', 'no local description');
      const reply = await this.#signaling.request({ type: 'offer', sdp, subscriptions });
      if (reply.type !== 'answer')
        throw new RtcError('ERR_STATE', `unexpected reply ${reply.type}`);
      await this.pc.setRemoteDescription({ type: 'answer', sdp: reply.sdp });
    });
  }

  #onTrack(ev: RTCTrackEvent): void {
    const sub = [...this.#subs.values()].find((s) => s.transceiver === ev.transceiver);
    if (!sub) return;
    sub.stream.addTrack(ev.track);
    this.emit('track', {
      trackId: sub.info.trackId,
      peerId: sub.info.peerId,
      kind: sub.info.kind,
      track: ev.track,
      stream: sub.stream,
    });
  }

  async #setupE2ee(peers: PeerSummary[]): Promise<void> {
    const keys = this.#keys;
    const cryptor = this.#cryptor;
    if (!keys || !cryptor) return;
    await cryptor.setSenderKey(keys.currentKid, keys.currentKey);
    keys.on('sender-key', (kid, key) => {
      // Distribute only a key that is actually in use; on failure peers keep the previous key.
      cryptor.setSenderKey(kid, key).then(
        () => this.#distributeKey(),
        (err: unknown) => {
          this.#log.warn('sender key not applied; keeping the previous key', {
            kid,
            err: String(err),
          });
        },
      );
    });
    keys.on('receiver-key', (peerId, kid, key) => {
      void cryptor.setReceiverKey(peerId, kid, key);
    });
    for (const p of peers)
      if (p.e2eePublicKey) await keys.addPeer(p.peerId, p.e2eePublicKey);
    await this.#distributeKey();
    const every = this.#opts.e2ee?.rotationIntervalMs ?? 10 * 60_000;
    this.#rotation = setInterval(() => {
      keys.rotate().catch((err: unknown) => {
        this.#log.warn('sender key rotation failed', { err: String(err) });
      });
    }, every);
  }

  async #distributeKey(peerIds?: string[]): Promise<void> {
    const keys = this.#keys;
    if (!keys) return;
    const targets = peerIds ?? [
      ...new Set([...this.#available.values()].map((t) => t.peerId)),
    ];
    for (const id of targets) {
      try {
        this.#signaling.send({
          type: 'e2ee-key',
          to: id,
          payload: await keys.envelopeFor(id),
        });
      } catch (e) {
        this.#log.debug('key distribution skipped', { peer: id, err: String(e) });
      }
    }
  }

  async #onMessage(m: ServerMessage): Promise<void> {
    try {
      switch (m.type) {
        case 'track-published':
          this.#available.set(m.track.trackId, m.track);
          this.emit('track-available', m.track);
          if (this.#opts.autoSubscribe !== false) {
            this.#addSubscription(m.track);
            await this.#negotiate();
          }
          return;
        case 'track-removed': {
          this.#available.delete(m.trackId);
          const s = this.#subs.get(m.trackId);
          if (s) {
            this.#subs.delete(m.trackId);
            s.transceiver.stop();
            this.emit('track-ended', m.trackId);
            await this.#negotiate();
          }
          return;
        }
        case 'peer-joined':
          if (this.#keys && m.peer.e2eePublicKey) {
            await this.#keys.addPeer(m.peer.peerId, m.peer.e2eePublicKey);
            await this.#distributeKey([m.peer.peerId]);
          }
          this.emit('peer-joined', m.peer);
          return;
        case 'peer-left':
          await this.#keys?.removePeer(m.peerId);
          await this.#cryptor?.removePeer(m.peerId);
          this.emit('peer-left', m.peerId);
          return;
        case 'e2ee-key':
          await this.#keys?.openEnvelope(m.from, m.payload);
          return;
        case 'connection-state':
          this.emit('server-state', m.state);
          return;
        case 'error':
          this.emit('error', new RtcError(m.code, m.message));
          return;
        default:
          return;
      }
    } catch (e) {
      this.emit('error', RtcError.from(e));
    }
  }
}
