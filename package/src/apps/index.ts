/**
 * Platform-specific implementations live in `./browser` and `./node` and are
 * selected by the package's conditional exports (`"browser"` / `"node"`),
 * so a bundle never contains the other platform's code. This module only
 * offers runtime detection for isomorphic callers.
 */
export type Platform = 'node' | 'browser' | 'worker' | 'unknown';

export function detectPlatform(): Platform {
  const g = globalThis as {
    process?: { versions?: { node?: string } };
    window?: unknown;
    importScripts?: unknown;
  };
  if (typeof g.process?.versions?.node === 'string') return 'node';
  if (typeof g.window === 'object') return 'browser';
  if (typeof g.importScripts === 'function') return 'worker';
  return 'unknown';
}
