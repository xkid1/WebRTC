/**
 * Loads the Rust core compiled with napi-rs. Prebuilt binaries ship inside
 * the package as `native/webrtc.<platform>-<arch>[-abi].node` (`napi.binaryName`
 * in package.json).
 *
 * `RTCSTACK_NATIVE_PATH=/abs/path/to/webrtc.node` overrides the search. It is trusted
 * operator configuration: the addon runs with the process's full privileges, so only
 * the deployer (never request data, a tenant or a config file an attacker can write)
 * may set it. It must be an absolute path ending in `.node`; anything else, or an
 * override that fails to load, is an error and never falls back to the bundled binary.
 */
import { existsSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import type { SframeRegistryUsage } from '../../types/index.js';
import { RtcError } from '../../utils/helpers/errors.js';

export interface NativeRtcServer {
  fingerprint(): string;
  localAddresses(): string[];
  createSession(room: string, peerId: string): string;
  negotiate(sessionId: string, offer: string, subscriptionsJson: string): string;
  roomTracks(room: string): string;
  sessionStats(sessionId: string): string;
  serverStats(): string;
  closeSession(sessionId: string): Promise<void>;
  nextEvent(): Promise<string | null>;
  shutdown(): Promise<void>;
}

/**
 * Native SFrame encryptor. Every sender needs a fresh `kid` and a key of at least 16 bytes; the
 * addon refuses a `(kid, key)` already used in this process. Re-key with {@link rotate}.
 */
export interface NativeSframeSender {
  /** `kid` must be greater than the current one and `(kid, key)` new to this process; counter restarts at 0. */
  rotate(kid: number, key: Uint8Array): void;
  encrypt(frame: Uint8Array, clearPrefix: number): Uint8Array;
}

export interface NativeSframeReceiver {
  setKey(kid: number, key: Uint8Array): void;
  removeKey(kid: number): void;
  decrypt(data: Uint8Array, clearPrefix: number): Uint8Array;
}

export interface NativeBinding {
  startServer(configJson: string): Promise<NativeRtcServer>;
  parseSdp(sdp: string): string;
  serializeSdp(json: string): string;
  qualityScore(lossPct: number, jitterMs: number, rttMs: number): number;
  safetyNumber(a: Uint8Array, b: Uint8Array): string;
  NativeSframeSender: new (kid: number, key: Uint8Array) => NativeSframeSender;
  NativeSframeReceiver: new () => NativeSframeReceiver;
  sframeRegistryUsage(): SframeRegistryUsage;
  /** Set the registry cap; it cannot go below the pairs already recorded. Entries are never evicted. */
  configureSframeRegistry(maxSenders: number): void;
}

/** Environment variable that points at an addon to load instead of the bundled ones. */
export const NATIVE_PATH_ENV = 'RTCSTACK_NATIVE_PATH';

/** Every function the TypeScript wrapper calls on the addon (classes included). */
const REQUIRED_EXPORTS = [
  'startServer',
  'parseSdp',
  'serializeSdp',
  'qualityScore',
  'safetyNumber',
  'NativeSframeSender',
  'NativeSframeReceiver',
  'sframeRegistryUsage',
  'configureSframeRegistry',
] as const;

let muslCache: boolean | undefined;

function detectMusl(): boolean {
  const report = (
    process.report as
      { getReport?: () => { header?: { glibcVersionRuntime?: string } } } | undefined
  )?.getReport?.();
  return !report?.header?.glibcVersionRuntime;
}

/** Cached: `process.report.getReport()` walks the whole process and costs milliseconds. */
function isMusl(): boolean {
  if (process.platform !== 'linux') return false;
  muslCache ??= detectMusl();
  return muslCache;
}

/** napi-rs triple suffixes on Linux: 32-bit ARM uses the hard-float EABI names. */
function linuxSuffixes(arch: string): string[] {
  const [gnu, musl] =
    arch === 'arm' ? (['gnueabihf', 'musleabihf'] as const) : (['gnu', 'musl'] as const);
  const preferred = isMusl() ? [musl, gnu] : [gnu, musl];
  return preferred.map((abi) => `linux-${arch}-${abi}`);
}

/** napi-rs platform suffixes, most specific first. */
export function platformSuffixes(): string[] {
  const { platform, arch } = process;
  if (platform === 'linux') return linuxSuffixes(arch);
  if (platform === 'win32') return [`win32-${arch}-msvc`];
  if (platform === 'darwin') return [`darwin-${arch}`, 'darwin-universal'];
  return [`${platform}-${arch}`];
}

/** Package root: works from both `src/apps/node` (tests) and `dist/apps/node`. */
function packageRoot(): string {
  return join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
}

/** Must equal `napi.binaryName` in package.json: `yarn build:native` names the addon after it. */
export const NATIVE_BINARY_NAME = 'webrtc';

/**
 * The validated `RTCSTACK_NATIVE_PATH` override, or `undefined` when unset/empty.
 *
 * @throws {RtcError} `ERR_NATIVE_UNAVAILABLE` if it is not an absolute path to a `.node` file.
 */
export function nativeOverridePath(): string | undefined {
  const path = process.env[NATIVE_PATH_ENV];
  if (path === undefined || path === '') return undefined;
  if (!isAbsolute(path) || !path.endsWith('.node')) {
    throw new RtcError(
      'ERR_NATIVE_UNAVAILABLE',
      `${NATIVE_PATH_ENV} must be an absolute path to a ".node" file`,
    );
  }
  return path;
}

/** Paths tried in order: the `RTCSTACK_NATIVE_PATH` override, then the platform-specific names. */
export function nativeCandidates(dir: string): string[] {
  const override = nativeOverridePath();
  return [
    ...(override === undefined ? [] : [override]),
    ...platformSuffixes().map((s) => join(dir, `${NATIVE_BINARY_NAME}.${s}.node`)),
    join(dir, `${NATIVE_BINARY_NAME}.node`),
  ];
}

/** Narrow `value` to {@link NativeBinding}, naming the first missing export. */
function assertBindingShape(
  value: unknown,
  path: string,
): asserts value is NativeBinding {
  const binding = value as Record<string, unknown> | null | undefined;
  const missing = REQUIRED_EXPORTS.filter(
    (name) => typeof binding?.[name] !== 'function',
  );
  if (missing.length > 0) {
    throw new RtcError(
      'ERR_NATIVE_UNAVAILABLE',
      `${path} is not a ${NATIVE_BINARY_NAME} addon: missing export(s) ${missing.join(', ')}. ` +
        'It was probably built from a different version; rebuild it with "yarn build:native".',
    );
  }
}

// The addon is loaded once, synchronously, at startup: `require` is the only way to load a
// `.node` file and the first `RtcServer.start()` needs the binding before it can return, so
// async I/O would only move the wait. Every path comes from the fixed candidate list above
// (package directory + known file names) or the validated operator override, never from
// request data.
/* eslint-disable n/no-sync, security/detect-non-literal-fs-filename, security/detect-non-literal-require -- startup-time sync load of fixed candidate paths (see comment above) */

function loadFrom(path: string): NativeBinding {
  const require = createRequire(import.meta.url);
  const binding: unknown = require(path);
  assertBindingShape(binding, path);
  return binding;
}

function describeLoadError(path: string, e: unknown): string {
  return `${path}: ${e instanceof Error ? e.message : String(e)}`;
}

function listShipped(dir: string): string[] {
  return existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.node')) : [];
}

let cached: NativeBinding | undefined;

/**
 * Load (once) and return the addon.
 *
 * @throws {RtcError} `ERR_NATIVE_UNAVAILABLE` when no usable binary exists, the binding has
 *   the wrong shape, or `RTCSTACK_NATIVE_PATH` is invalid or fails to load.
 */
export function loadNative(): NativeBinding {
  if (cached) return cached;
  const override = nativeOverridePath();
  if (override !== undefined) {
    // An explicit operator choice that cannot be honoured is a deployment error:
    // silently using a different binary would hide it.
    try {
      cached = loadFrom(override);
    } catch (e) {
      throw RtcError.from(e, 'ERR_NATIVE_UNAVAILABLE');
    }
    return cached;
  }
  const dir = join(packageRoot(), 'native');
  const errors: string[] = [];
  for (const path of nativeCandidates(dir)) {
    if (!existsSync(path)) continue;
    try {
      cached = loadFrom(path);
      return cached;
    } catch (e) {
      errors.push(describeLoadError(path, e));
    }
  }
  throw new RtcError(
    'ERR_NATIVE_UNAVAILABLE',
    `no ${NATIVE_BINARY_NAME} native binary for ${platformSuffixes()[0] ?? process.platform}. ` +
      `Shipped: [${listShipped(dir).join(', ')}]. Build one with "yarn build:native" or set ${NATIVE_PATH_ENV}.` +
      (errors.length > 0 ? ` Load errors: ${errors.join('; ')}` : ''),
  );
}

/* eslint-enable n/no-sync, security/detect-non-literal-fs-filename, security/detect-non-literal-require */

let available: boolean | undefined;

/**
 * Whether the addon loads. The answer (including "no") is cached for the life of the
 * process: probing scans the disk and a missing binary does not appear on its own.
 */
export function isNativeAvailable(): boolean {
  available ??= probeNative();
  return available;
}

function probeNative(): boolean {
  try {
    loadNative();
    return true;
  } catch {
    return false;
  }
}
