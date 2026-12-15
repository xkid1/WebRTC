// Sanity checks for the published build (run after `yarn build`):
//  1. no unresolved layer aliases remain in dist/
//  2. no bare package imports (only `node:` built-ins) => zero runtime dependencies
//  3. every relative import in dist/ points at an existing file (not a directory)
//  4. every package.json "exports" target (all conditions, string targets included)
//     exists, and every Node-loadable JS entry point imports cleanly
//
// Usage: node scripts/verify-dist.mjs [--strict]
// Artefacts from separate builds (wasm/ from `yarn build:wasm`, native/*.node from
// `yarn build:native`) only warn when missing; --strict turns those warnings into
// failures (use it right before publishing).
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import ts from 'typescript';

const root = fileURLToPath(new URL('..', import.meta.url));
const distDir = join(root, 'dist');
const isStrict = process.argv.includes('--strict');

const LAYER_ALIAS = /^@(?:apps|libs|types|utils)(?:\/|$)/;
const JS_ENTRY = /\.(?:js|mjs|cjs)$/;
const TYPES_ENTRY = /\.d\.(?:ts|mts|cts)$/;
/** Conditions that resolve straight to JS; a sibling "types" must precede them. */
const JS_CONDITIONS = ['import', 'require', 'default'];
/** Built by a separate step, so a fresh `yarn build` may legitimately lack them. */
const OPTIONAL_ARTEFACTS = [{ pattern: /\.wasm$/, producedBy: 'yarn build:wasm' }];
const NATIVE_DIR = join(root, 'native');

/** @type {string[]} */
const problems = [];
/** @type {string[]} */
const warnings = [];

/**
 * @typedef {object} ExportTarget
 * @property {string} subpath    Public subpath, e.g. "./browser".
 * @property {string[]} conditions Condition chain leading to the target, e.g. ["node", "types"].
 * @property {string} target     Package-relative file path, e.g. "./dist/index.js".
 */

/** @param {string} dir @returns {string[]} */
function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    return statSync(full).isDirectory() ? walk(full) : [full];
  });
}

/** @param {string} path */
function isFile(path) {
  return existsSync(path) && statSync(path).isFile();
}

/**
 * Module specifiers of a JS or declaration file: static imports, re-exports, `import()`
 * and `require()`. TypeScript's scanner skips comments, strings and regex literals,
 * which a plain regex over the source cannot do reliably.
 * @param {string} code @returns {string[]}
 */
function moduleSpecifiers(code) {
  const { importedFiles, referencedFiles } = ts.preProcessFile(code, true, true);
  return [...importedFiles, ...referencedFiles].map(({ fileName }) => fileName);
}

/** @param {string} file @param {string} spec @returns {string | undefined} */
function checkSpecifier(file, spec) {
  if (LAYER_ALIAS.test(spec)) return `unresolved alias "${spec}"`;
  if (spec.startsWith('node:')) return undefined;
  if (!spec.startsWith('.')) {
    return `bare import "${spec}" (package must stay zero-dependency; use "node:" built-ins)`;
  }
  const target = resolve(dirname(file), spec);
  // A directory exists but Node ESM cannot import it, so require a file.
  if (!isFile(target)) return `missing target file "${spec}"`;
  // Declarations import './x.js' but TypeScript reads the sibling './x.d.ts'.
  const declaration = target.replace(/\.(m|c)?js$/, '.d.$1ts');
  if (TYPES_ENTRY.test(file) && !isFile(declaration)) {
    return `missing declaration for "${spec}"`;
  }
  return undefined;
}

function checkDistImports() {
  if (!existsSync(distDir)) {
    problems.push('dist/ does not exist: run `yarn build` first');
    return;
  }
  for (const file of walk(distDir)) {
    if (!JS_ENTRY.test(file) && !TYPES_ENTRY.test(file)) continue;
    for (const spec of moduleSpecifiers(readFileSync(file, 'utf8'))) {
      const problem = checkSpecifier(file, spec);
      if (problem !== undefined) problems.push(`${file}: ${problem}`);
    }
  }
}

/**
 * Flattens an "exports" value into its leaf file targets, following nested condition
 * objects and fallback arrays. `null` leaves (explicitly blocked subpaths) are skipped.
 * Every fallback-array entry must exist: stricter than Node, which stops at the first.
 * @param {unknown} value @param {string} subpath @param {string[]} conditions
 * @returns {ExportTarget[]}
 */
function flattenTargets(value, subpath, conditions) {
  if (typeof value === 'string') return [{ subpath, conditions, target: value }];
  if (Array.isArray(value))
    return value.flatMap((v) => flattenTargets(v, subpath, conditions));
  if (value === null || typeof value !== 'object') return [];
  checkConditionOrder(subpath, conditions, Object.keys(value));
  return Object.entries(value).flatMap(([condition, v]) =>
    flattenTargets(v, subpath, [...conditions, condition]),
  );
}

/**
 * Node and TypeScript take the first matching condition in object order, so a "types"
 * listed after "import"/"require"/"default" is never seen, and keys after "default"
 * are unreachable. Nested objects such as "node" may precede a fallback "types".
 * @param {string} subpath @param {string[]} conditions @param {string[]} keys
 */
function checkConditionOrder(subpath, conditions, keys) {
  const where = [`exports["${subpath}"]`, ...conditions].join('.');
  const typesIndex = keys.indexOf('types');
  const shadowsTypes = keys.some((k, i) => JS_CONDITIONS.includes(k) && i < typesIndex);
  if (shadowsTypes) {
    problems.push(`${where}: "types" must come before ${JS_CONDITIONS.join('/')}`);
  }
  if (keys.includes('default') && keys.at(-1) !== 'default') {
    problems.push(`${where}: "default" must be the last condition`);
  }
}

/**
 * Normalises the "exports" field to a subpath map: a bare string or a top-level
 * condition object both describe the "." entry.
 * @param {unknown} exportsField @returns {[string, unknown][]}
 */
function exportEntries(exportsField) {
  if (
    exportsField === null ||
    typeof exportsField !== 'object' ||
    Array.isArray(exportsField)
  ) {
    return [['.', exportsField]];
  }
  const entries = Object.entries(exportsField);
  return entries.every(([key]) => key.startsWith('.')) ? entries : [['.', exportsField]];
}

/**
 * Browser-only modules may touch DOM/worker globals at load time, so they are only
 * checked for existence, never imported in Node.
 * @param {ExportTarget} entry
 */
function isNodeLoadable({ subpath, conditions, target }) {
  const isBrowserOnly = subpath.startsWith('./browser') || conditions.includes('browser');
  return target.startsWith('./') && JS_ENTRY.test(target) && !isBrowserOnly;
}

/** @param {ExportTarget} entry */
function checkTargetExists({ subpath, conditions, target }) {
  const where = [`exports["${subpath}"]`, ...conditions].join('.');
  if (!target.startsWith('./')) {
    problems.push(`${where}: target "${target}" must start with "./"`);
    return;
  }
  if (isFile(join(root, target))) return;
  const optional = OPTIONAL_ARTEFACTS.find(({ pattern }) => pattern.test(target));
  if (optional === undefined) {
    problems.push(`${where}: missing file ${target}`);
  } else {
    warnings.push(`${where}: ${target} not built (run \`${optional.producedBy}\`)`);
  }
}

/** @param {string} target */
async function checkLoads(target) {
  try {
    await import(pathToFileURL(join(root, target)).href);
  } catch (error) {
    problems.push(`${target} failed to load in Node: ${String(error)}`);
  }
}

/** @param {Record<string, unknown>} pkg */
function checkManifestFields(pkg) {
  const { dependencies } = pkg;
  if (
    typeof dependencies === 'object' &&
    dependencies !== null &&
    Object.keys(dependencies).length > 0
  ) {
    problems.push('package.json declares runtime dependencies');
  }
  for (const field of ['main', 'types']) {
    const value = pkg[field];
    if (typeof value === 'string' && !isFile(join(root, value))) {
      problems.push(`package.json "${field}": missing file ${value}`);
    }
  }
}

/** The Node media server needs at least one prebuilt N-API binary in the tarball. */
function checkNativeBinaries() {
  const binaries = existsSync(NATIVE_DIR)
    ? readdirSync(NATIVE_DIR).filter((name) => name.endsWith('.node'))
    : [];
  if (binaries.length === 0) {
    warnings.push('native/*.node: no N-API binary built (run `yarn build:native`)');
  }
}

async function main() {
  /** @type {Record<string, unknown>} */
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  checkDistImports();
  checkManifestFields(pkg);
  checkNativeBinaries();

  const targets = exportEntries(pkg.exports).flatMap(([subpath, value]) =>
    flattenTargets(value, subpath, []),
  );
  targets.forEach(checkTargetExists);
  const loadable = new Set(
    targets
      .filter(isNodeLoadable)
      .map(({ target }) => target)
      .filter((t) => isFile(join(root, t))),
  );
  for (const target of loadable) await checkLoads(target);

  for (const warning of warnings) console.warn(`verify-dist: warning: ${warning}`);
  if (isStrict && warnings.length > 0)
    problems.push('--strict: warnings are treated as errors');

  if (problems.length > 0) {
    console.error(problems.map((p) => `verify-dist: ${p}`).join('\n'));
    process.exitCode = 1;
    return;
  }
  console.log(
    `verify-dist: OK (${targets.length} export targets, ${loadable.size} loaded in Node` +
      `${warnings.length > 0 ? `, ${warnings.length} warning(s)` : ''})`,
  );
}

await main();
