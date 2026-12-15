/**
 * @rtcstack/rtc — platform-neutral entry.
 *
 * Importing the package root resolves to the Node or browser build through
 * conditional exports; this module holds what both share. Import it
 * explicitly as `@rtcstack/rtc/core` from isomorphic code.
 */
export * from './libs/index.js';
export type * from './types/index.js';
export * from './utils/index.js';
export { detectPlatform, type Platform } from './apps/index.js';

export const VERSION = '0.1.0';
