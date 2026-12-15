/**
 * Peer-to-peer connection with "perfect negotiation" (W3C WebRTC §10.7):
 * glare-free renegotiation, trickle ICE, automatic ICE restart and quality
 * monitoring. Signaling is injected, so any transport works.
 */
import { validateIceServers } from '../../libs/ice/index.js';
import { StatsMonitor } from '../../libs/stats/index.js';
import type {
  IceServerConfig,
  Logger,
  P2PSignal,
  QualityReport,
} from '../../types/index.js';
import { TypedEmitter } from '../../utils/helpers/emitter.js';
import { RtcError } from '../../utils/helpers/errors.js';
import { silentLogger } from '../../utils/helpers/logger.js';

export interface BrowserPeerOptions {
  remotePeerId: string;
  /** The polite peer yields on offer collisions. Use `isPolite(localId, remoteId)`. */
  polite: boolean;
  /** Deliver a signal to the remote peer (via `SignalingClient` or anything else). */
  signal: (data: P2PSignal) => void;
  iceServers?: IceServerConfig[];
  /** `relay` hides local IPs from the remote peer (privacy mode). */
  iceTransportPolicy?: RTCIceTransportPolicy;
  statsIntervalMs?: number;
  /** Extra `RTCConfiguration` fields (e.g. `encodedInsertableStreams`). */
  rtcConfig?: Record<string, unknown>;
  logger?: Logger;
}

export interface BrowserPeerEvents {
  [k: string]: unknown[];
  track: [MediaStreamTrack, readonly MediaStream[], RTCRtpTransceiver];
  state: [RTCPeerConnectionState];
  datachannel: [RTCDataChannel];
  quality: [QualityReport];
  error: [RtcError];
}

/** Deterministic politeness: both sides agree without coordination. */
export function isPolite(localPeerId: string, remotePeerId: string): boolean {
  return localPeerId < remotePeerId;
}

export class BrowserPeer extends TypedEmitter<BrowserPeerEvents> {
  readonly pc: RTCPeerConnection;
  readonly remotePeerId: string;
  #makingOffer = false;
  #ignoreOffer = false;
  #settingRemoteAnswer = false;
  #restartTimer: ReturnType<typeof setTimeout> | undefined;
  readonly #stats: StatsMonitor;
  readonly #opts: BrowserPeerOptions;
  readonly #log: Logger;

  constructor(options: BrowserPeerOptions) {
    super();
    this.#opts = options;
    this.#log = options.logger ?? silentLogger;
    this.remotePeerId = options.remotePeerId;
    const config = {
      iceServers: validateIceServers(options.iceServers ?? []),
      iceTransportPolicy: options.iceTransportPolicy ?? 'all',
      bundlePolicy: 'max-bundle',
      rtcpMuxPolicy: 'require',
      ...options.rtcConfig,
    } as RTCConfiguration;
    this.pc = new RTCPeerConnection(config);
    this.#wire();
    this.#stats = new StatsMonitor(
      () => this.pc.getStats(),
      options.statsIntervalMs ?? 2000,
    );
    this.#stats.on('report', (r) => {
      this.emit('quality', r);
    });
  }

  addTrack(track: MediaStreamTrack, ...streams: MediaStream[]): RTCRtpSender {
    return this.pc.addTrack(track, ...streams);
  }

  createDataChannel(
    label: string,
    init: RTCDataChannelInit = { ordered: true },
  ): RTCDataChannel {
    return this.pc.createDataChannel(label, init);
  }

  /** Feed a signal received from the remote peer. */
  async handleSignal(data: P2PSignal): Promise<void> {
    const pc = this.pc;
    try {
      if (data.kind === 'description') {
        const desc = data.description;
        const readyForOffer =
          !this.#makingOffer &&
          (pc.signalingState === 'stable' || this.#settingRemoteAnswer);
        const collision = desc.type === 'offer' && !readyForOffer;
        this.#ignoreOffer = !this.#opts.polite && collision;
        if (this.#ignoreOffer) {
          this.#log.debug('ignoring colliding offer');
          return;
        }
        this.#settingRemoteAnswer = desc.type === 'answer';
        await pc.setRemoteDescription(desc);
        this.#settingRemoteAnswer = false;
        if (desc.type === 'offer') {
          await pc.setLocalDescription();
          this.#sendDescription();
        }
      } else {
        try {
          await pc.addIceCandidate(data.candidate ?? undefined);
        } catch (e) {
          if (!this.#ignoreOffer) throw e;
        }
      }
    } catch (e) {
      this.emit('error', RtcError.from(e, 'ERR_STATE'));
    }
  }

  restartIce(): void {
    this.pc.restartIce();
  }

  close(): void {
    clearTimeout(this.#restartTimer);
    this.#stats.stop();
    this.pc.close();
    this.emit('state', 'closed');
    this.removeAllListeners();
  }

  #sendDescription(): void {
    const d = this.pc.localDescription;
    if (d)
      this.#opts.signal({
        kind: 'description',
        description: { type: d.type, sdp: d.sdp },
      });
  }

  #wire(): void {
    const pc = this.pc;
    pc.onnegotiationneeded = async () => {
      try {
        this.#makingOffer = true;
        await pc.setLocalDescription();
        this.#sendDescription();
      } catch (e) {
        this.emit('error', RtcError.from(e, 'ERR_STATE'));
      } finally {
        this.#makingOffer = false;
      }
    };
    pc.onicecandidate = ({ candidate }) => {
      this.#opts.signal({
        kind: 'candidate',
        candidate: candidate ? (candidate.toJSON() as { candidate: string }) : null,
      });
    };
    pc.ontrack = ({ track, streams, transceiver }) => {
      this.emit('track', track, streams, transceiver);
    };
    pc.ondatachannel = ({ channel }) => {
      this.emit('datachannel', channel);
    };
    pc.onconnectionstatechange = () => {
      const s = pc.connectionState;
      this.emit('state', s);
      if (s === 'connected') this.#stats.start();
      if (s === 'failed') pc.restartIce();
      // "disconnected" often recovers by itself; restart only if it persists.
      clearTimeout(this.#restartTimer);
      if (s === 'disconnected') {
        this.#restartTimer = setTimeout(() => {
          if (pc.connectionState === 'disconnected') pc.restartIce();
        }, 5000);
      }
      if (s === 'closed') this.#stats.stop();
    };
  }
}
