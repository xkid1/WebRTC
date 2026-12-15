// Copies the wasm build artefact into package/wasm/ for publishing.
import { copyFileSync, mkdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const src = join(
  root,
  '..',
  'rust',
  'target',
  'wasm32-unknown-unknown',
  'release-wasm',
  'rtcstack_core.wasm',
);
const outDir = join(root, 'wasm');
mkdirSync(outDir, { recursive: true });
copyFileSync(src, join(outDir, 'rtcstack.wasm'));
process.stdout.write(
  `wasm/rtcstack.wasm (${(statSync(src).size / 1024).toFixed(1)} KiB)\n`,
);
