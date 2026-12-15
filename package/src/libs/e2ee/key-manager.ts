/**
 * Group key management ("sender keys"):
 * - each participant owns a random 128-bit sender key, identified by `kid`;
 * - the key is wrapped for every peer with AES-GCM under the pairwise
 *   X25519 secret and relayed opaquely by the signaling server;
 * - identity keys are pinned per peer: a different key for a known peer is never used until
 *   the application calls {@link E2eeKeyManager.acceptIdentityChange};
 * - the sender key rotates when a peer leaves or joins (so departed members cannot read future
 *   media and newcomers cannot read past media; bursts are coalesced) and periodically.
 */
import { constantTimeEqual, toBase64 } from '../../utils/helpers/bytes.js';
import { TypedEmitter } from '../../utils/helpers/emitter.js';
import { RtcError } from '../../utils/helpers/errors.js';
import { randomBytes } from '../../utils/helpers/random.js';
import {
  assertPeerId,
  decodePublicKey,
  ENVELOPE_IV_BYTES,
  envelopeAad,
  MAX_KID,
  parseEnvelope,
  SENDER_KEY_BYTES,
  serializeEnvelope,
} from './envelope.js';
import {
  derivePairwiseSecret,
  generateIdentity,
  type IdentityKeyPair,
  safetyNumber,
} from './keys.js';
import { asArrayBufferView, copyBytes, subtle } from './sframe-keys.js';

export interface KeyManagerEvents {
  [k: string]: unknown[];
  /** Our sender key changed: re-key local SFrame senders, then distribute it to {@link E2eeKeyManager.peerIds}. */
  'sender-key': [kid: number, key: Uint8Array];
  /** A peer's key arrived: install on that peer's SFrame receiver. */
  'receiver-key': [peerId: string, kid: number, key: Uint8Array];
  /**
   * A known peer presented a different identity key. It is NOT used: compare safety numbers
   * out of band, then call `acceptIdentityChange` (or `rejectIdentityChange`).
   * Keys are base64 X25519 public keys.
   */
  'identity-changed': [peerId: string, previousPublicKey: string, newPublicKey: string];
  /** A scheduled rotation failed (for example `ERR_LIMIT`); key distribution fails closed. */
  'rotation-error': [error: RtcError];
}

export interface KeyManagerOptions {
  /** First kid (default: random below 2^31). Mainly for tests of the kid space. */
  initialKid?: number;
  /** Refuse to wrap our key for peers not marked with {@link E2eeKeyManager.markVerified}. */
  requireVerified?: boolean;
  /**
   * Wait this long to coalesce rotations caused by joins and leaves into one (default 250 ms;
   * 0 rotates at once). A key request (`envelopeFor`) never waits: it rotates first.
   */
  rotationDebounceMs?: number;
}

export interface AddPeerOptions {
  /** Rotate our sender key before it is shared with this peer (default true: backward secrecy). */
  rekey?: boolean;
}

/** `added`: new peer; `unchanged`: same identity as before; `identity-changed`: refused, see the event. */
export type AddPeerResult = 'added' | 'unchanged' | 'identity-changed';

interface PeerEntry {
  publicKey: Uint8Array;
  wrapKey: CryptoKey;
  verified: boolean;
}

/** Starting kids are drawn below this, leaving ~2^31 rotations before {@link MAX_KID}. */
const INITIAL_KID_MASK = 0x7fff_ffff;
const DEFAULT_ROTATION_DEBOUNCE_MS = 250;

export class E2eeKeyManager extends TypedEmitter<KeyManagerEvents> {
  readonly #peers = new Map<string, PeerEntry>();
  /** Identity keys offered for a known peer and not yet accepted (latest wins). */
  readonly #pendingIdentity = new Map<string, Uint8Array>();
  readonly #requireVerified: boolean;
  readonly #debounceMs: number;
  #kid = 0;
  #key: Uint8Array = new Uint8Array(0);
  /** A join or leave asked for a rotation that has not happened yet. */
  #rotationPending = false;
  #rotationTimer: ReturnType<typeof setTimeout> | undefined;
  #closed = false;

  private constructor(
    readonly peerId: string,
    private readonly identity: IdentityKeyPair,
    options: KeyManagerOptions,
  ) {
    super();
    this.#requireVerified = options.requireVerified ?? false;
    this.#debounceMs = options.rotationDebounceMs ?? DEFAULT_ROTATION_DEBOUNCE_MS;
  }

  /**
   * Starts with a random kid (or `options.initialKid`) and a fresh random 16-byte sender key.
   *
   * @throws {RtcError} `ERR_MALFORMED` for an invalid peer id, kid or debounce.
   */
  static async create(
    peerId: string,
    identity?: IdentityKeyPair,
    options: KeyManagerOptions = {},
  ): Promise<E2eeKeyManager> {
    assertPeerId(peerId);
    const { initialKid, rotationDebounceMs } = options;
    if (
      initialKid !== undefined &&
      (!Number.isInteger(initialKid) || initialKid < 0 || initialKid > MAX_KID)
    )
      throw new RtcError(
        'ERR_MALFORMED',
        'initialKid must be an integer in 0 ..= 2^32 - 1',
      );
    if (
      rotationDebounceMs !== undefined &&
      (!Number.isFinite(rotationDebounceMs) || rotationDebounceMs < 0)
    )
      throw new RtcError('ERR_MALFORMED', 'rotationDebounceMs must be >= 0');
    const m = new E2eeKeyManager(peerId, identity ?? (await generateIdentity()), options);
    m.#kid =
      initialKid ?? new DataView(randomBytes(4).buffer).getUint32(0) & INITIAL_KID_MASK;
    m.#key = randomBytes(SENDER_KEY_BYTES);
    return m;
  }

  /** Base64 X25519 public key to announce in `join`. */
  get publicKey(): string {
    return toBase64(this.identity.publicKey);
  }

  get currentKid(): number {
    return this.#kid;
  }

  /** A copy of the current sender key; the caller owns it and should zero it when done. */
  get currentKey(): Uint8Array {
    return this.#key.slice();
  }

  /** Every peer we hold an identity for, including subscribe-only ones. */
  peerIds(): string[] {
    return [...this.#peers.keys()];
  }

  /**
   * Pin `peerId`'s identity key (trust on first use; verify with {@link safetyNumber}).
   *
   * A different key for a peer we already know is refused: the old key stays in use, an
   * `identity-changed` event fires and `identity-changed` is returned. Re-announcing the same
   * key is a no-op. A new peer triggers a (coalesced) rotation unless `options.rekey` is false.
   *
   * @throws {RtcError} `ERR_MALFORMED` for a bad id or a public key that is not 32 base64 bytes;
   *   `ERR_AUTH` for a low-order key; `ERR_CLOSED` after {@link dispose}.
   */
  async addPeer(
    peerId: string,
    publicKeyB64: string,
    options: AddPeerOptions = {},
  ): Promise<AddPeerResult> {
    this.#assertOpen();
    assertPeerId(peerId);
    const publicKey = decodePublicKey(publicKeyB64);
    const known = this.#peers.get(peerId);
    if (known) return this.#checkPinned(peerId, known, publicKey);
    const wrapKey = await this.#wrapKeyFor(publicKey);
    // A concurrent addPeer for the same id may have won while the secret was derived.
    const raced = this.#peers.get(peerId);
    if (raced) return this.#checkPinned(peerId, raced, publicKey);
    this.#peers.set(peerId, { publicKey, wrapKey, verified: false });
    if (options.rekey ?? true) this.#scheduleRotation();
    return 'added';
  }

  /**
   * Start using the identity key a known peer presented (see the `identity-changed` event). The
   * peer is unverified again and, like a new member, gets a fresh key unless `rekey` is false.
   *
   * @throws {RtcError} `ERR_NOT_FOUND` without a pending change; `ERR_AUTH` for a low-order key
   *   (the offered key is discarded); `ERR_STATE` if the peer left meanwhile.
   */
  async acceptIdentityChange(
    peerId: string,
    options: AddPeerOptions = {},
  ): Promise<void> {
    this.#assertOpen();
    const offered = this.#pendingIdentity.get(peerId);
    if (!offered)
      throw new RtcError('ERR_NOT_FOUND', `no pending identity change for ${peerId}`);
    this.#pendingIdentity.delete(peerId);
    const wrapKey = await this.#wrapKeyFor(offered);
    if (!this.#peers.has(peerId))
      throw new RtcError('ERR_STATE', `${peerId} left before the change was accepted`);
    this.#peers.set(peerId, { publicKey: offered, wrapKey, verified: false });
    if (options.rekey ?? true) this.#scheduleRotation();
  }

  /** Discard the identity key offered for `peerId`; the pinned key stays. */
  rejectIdentityChange(peerId: string): void {
    this.#pendingIdentity.delete(peerId);
  }

  /**
   * Record that the user compared the safety number with `peerId` out of band.
   *
   * @throws {RtcError} `ERR_NOT_FOUND` for an unknown peer; `ERR_STATE` while an identity change
   *   is pending (the number you compared may belong to the other key).
   */
  markVerified(peerId: string): void {
    const peer = this.#requirePeer(peerId);
    if (this.#pendingIdentity.has(peerId))
      throw new RtcError(
        'ERR_STATE',
        `resolve the pending identity change of ${peerId} first`,
      );
    peer.verified = true;
  }

  isVerified(peerId: string): boolean {
    return this.#peers.get(peerId)?.verified ?? false;
  }

  /**
   * Forget the peer (its pin and verification included) and rotate our key, coalesced with other
   * joins and leaves, so it cannot read future frames. Resolves once the rotation is scheduled.
   */
  removePeer(peerId: string): Promise<void> {
    this.#pendingIdentity.delete(peerId);
    if (this.#peers.delete(peerId)) this.#scheduleRotation();
    return Promise.resolve();
  }

  /**
   * Switch to a fresh random 16-byte sender key under the next kid now (any scheduled rotation is
   * satisfied by it). Kids only ever increase, so no `(kid, key)` pair is handed to a second
   * SFrame sender.
   *
   * Listeners get their own copy of the new key. The previous key is wiped at once: internal
   * uses (`envelopeFor`) copy the key synchronously, so none is still pending.
   *
   * @throws {RtcError} `ERR_LIMIT` once the kid space is exhausted (it never wraps back to 0);
   *   create a new manager in that case.
   */
  rotate(): Promise<void> {
    return new Promise<void>((resolve) => {
      this.#rotateNow();
      resolve();
    });
  }

  /** Stop timers, wipe the sender key and forget every peer. The manager is unusable afterwards. */
  dispose(): void {
    clearTimeout(this.#rotationTimer);
    this.#rotationTimer = undefined;
    this.#rotationPending = false;
    this.#key.fill(0);
    this.#peers.clear();
    this.#pendingIdentity.clear();
    this.#closed = true;
    this.removeAllListeners();
  }

  /**
   * Wrap our current sender key for `peerId` (payload for an `e2ee-key` message). A rotation
   * that is still scheduled happens first: a key slated for replacement is never handed out.
   *
   * @throws {RtcError} `ERR_NOT_FOUND` for an unknown peer; `ERR_PERMISSION` for an unverified
   *   peer when `requireVerified` is set; `ERR_LIMIT` if the due rotation is impossible.
   */
  async envelopeFor(peerId: string): Promise<string> {
    this.#assertOpen();
    const peer = this.#requirePeer(peerId);
    if (this.#requireVerified && !peer.verified)
      throw new RtcError('ERR_PERMISSION', `${peerId} is not verified`);
    if (this.#rotationPending) this.#rotateNow();
    const kid = this.#kid;
    const plaintext = copyBytes(this.#key);
    const iv = randomBytes(ENVELOPE_IV_BYTES);
    try {
      const ct = await subtle().encrypt(
        { name: 'AES-GCM', iv, additionalData: envelopeAad(this.peerId, peerId, kid) },
        peer.wrapKey,
        plaintext,
      );
      return serializeEnvelope({
        kid,
        iv: toBase64(iv),
        ct: toBase64(new Uint8Array(ct)),
      });
    } finally {
      plaintext.fill(0);
    }
  }

  /**
   * Unwrap a peer's sender key; authenticated against sender, recipient and kid. Emits
   * `receiver-key` with its own copy of the key.
   *
   * @throws {RtcError} `ERR_NOT_FOUND` for an unknown peer; `ERR_MALFORMED` for a bad envelope
   *   (JSON, base64, field sizes, key length); `ERR_AUTH` when authentication fails.
   */
  async openEnvelope(
    fromPeerId: string,
    payload: string,
  ): Promise<{ kid: number; key: Uint8Array }> {
    this.#assertOpen();
    const peer = this.#requirePeer(fromPeerId);
    const { kid, iv, ct } = parseEnvelope(payload);
    let key: Uint8Array;
    try {
      key = new Uint8Array(
        await subtle().decrypt(
          {
            name: 'AES-GCM',
            iv: asArrayBufferView(iv),
            additionalData: envelopeAad(fromPeerId, this.peerId, kid),
          },
          peer.wrapKey,
          asArrayBufferView(ct),
        ),
      );
    } catch {
      throw new RtcError(
        'ERR_AUTH',
        `key envelope from ${fromPeerId} failed authentication`,
      );
    }
    if (key.length !== SENDER_KEY_BYTES) {
      key.fill(0);
      throw new RtcError('ERR_MALFORMED', 'bad key length');
    }
    this.emit('receiver-key', fromPeerId, kid, key.slice());
    return { kid, key };
  }

  /** Safety number for out-of-band verification with `peerId`. */
  safetyNumber(peerId: string): Promise<string> {
    const peer = this.#peers.get(peerId);
    if (!peer)
      return Promise.reject(
        new RtcError('ERR_NOT_FOUND', `no E2EE identity for ${peerId}`),
      );
    return safetyNumber(this.identity.publicKey, peer.publicKey);
  }

  #checkPinned(peerId: string, known: PeerEntry, offered: Uint8Array): AddPeerResult {
    if (constantTimeEqual(known.publicKey, offered)) return 'unchanged';
    this.#pendingIdentity.set(peerId, offered);
    this.emit('identity-changed', peerId, toBase64(known.publicKey), toBase64(offered));
    return 'identity-changed';
  }

  async #wrapKeyFor(publicKey: Uint8Array): Promise<CryptoKey> {
    const secret = await derivePairwiseSecret(this.identity, publicKey);
    try {
      return await subtle().importKey(
        'raw',
        asArrayBufferView(secret),
        'AES-GCM',
        false,
        ['encrypt', 'decrypt'],
      );
    } finally {
      secret.fill(0);
    }
  }

  #requirePeer(peerId: string): PeerEntry {
    const peer = this.#peers.get(peerId);
    if (!peer) throw new RtcError('ERR_NOT_FOUND', `no E2EE identity for ${peerId}`);
    return peer;
  }

  #assertOpen(): void {
    if (this.#closed) throw new RtcError('ERR_CLOSED', 'key manager was disposed');
  }

  /** Ask for a rotation; calls within the debounce window share one. */
  #scheduleRotation(): void {
    this.#rotationPending = true;
    if (this.#debounceMs === 0) {
      this.#rotateReportingErrors();
      return;
    }
    this.#rotationTimer ??= setTimeout(() => {
      this.#rotateReportingErrors();
    }, this.#debounceMs);
  }

  /** Timer and join/leave path: nobody awaits it, so failures become an event. */
  #rotateReportingErrors(): void {
    try {
      this.#rotateNow();
    } catch (err) {
      this.#rotationTimer = undefined;
      this.emit('rotation-error', RtcError.from(err));
    }
  }

  #rotateNow(): void {
    this.#assertOpen();
    if (this.#kid >= MAX_KID)
      throw new RtcError(
        'ERR_LIMIT',
        'E2EE kid space exhausted; create a new key manager',
      );
    clearTimeout(this.#rotationTimer);
    this.#rotationTimer = undefined;
    const previous = this.#key;
    this.#kid += 1;
    this.#key = randomBytes(SENDER_KEY_BYTES);
    previous.fill(0);
    this.#rotationPending = false;
    this.emit('sender-key', this.#kid, this.#key.slice());
  }
}
