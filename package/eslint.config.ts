import eslint from '@eslint/js';
import vitest from '@vitest/eslint-plugin';
import { defineConfig } from 'eslint/config';
import prettier from 'eslint-config-prettier';
import { createTypeScriptImportResolver } from 'eslint-import-resolver-typescript';
import { createNodeResolver, importX } from 'eslint-plugin-import-x';
import nodePlugin from 'eslint-plugin-n';
import security from 'eslint-plugin-security';
import globals from 'globals';
import tseslint from 'typescript-eslint';

const TS_FILES = ['**/*.{ts,mts,cts}'];
const TEST_FILES = ['**/*.{test,spec}.ts', 'test/**/*.ts'];
const TOOLING_FILES = ['scripts/**/*.{js,mjs,cjs}', ...TEST_FILES];
const CONFIG_FILES = [
  '*.config.{ts,mts,js,mjs,cjs}',
  'eslint.config.ts',
  '.prettierrc.ts',
];

export default defineConfig(
  // ───────────── Ignores (was "ignorePatterns") ─────────────
  {
    ignores: [
      'dist/**',
      'build/**',
      'node_modules/**',
      'coverage/**',
      '.yarn/**',
      '.pnp.*',
      '**/*.min.js',
      '**/*.d.ts',
    ],
  },

  // ───────────── Base: JS + TS recommended (type-aware) ─────────────
  eslint.configs.recommended,
  {
    files: TS_FILES,
    extends: [
      tseslint.configs.recommendedTypeChecked,
      tseslint.configs.stylisticTypeChecked,
    ],
  },

  // ───────────── Language options (was "env", "parser", "parserOptions") ─────────────
  {
    linterOptions: { reportUnusedDisableDirectives: 'error' },
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: { ...globals.node, ...globals.es2025 },
      parserOptions: {
        // Finds the nearest tsconfig.json automatically
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },

  // ───────────── Import plugin (flat) ─────────────
  importX.flatConfigs.recommended,
  importX.flatConfigs.typescript,
  {
    settings: {
      'import-x/resolver-next': [
        // Resolves "./x.js" → "./x.ts" and the tsconfig "paths" aliases (@apps, @libs, @types, @utils).
        createTypeScriptImportResolver({
          project: './tsconfig.json',
          alwaysTryTypes: true,
        }),
        createNodeResolver({
          extensions: ['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts'],
        }),
      ],
    },
  },

  // ───────────── Node / security plugins (cherry-picked rules) ─────────────
  security.configs.recommended,
  {
    plugins: { n: nodePlugin },
    rules: {
      'n/prefer-node-protocol': 'error', // import fs from "node:fs"
      'n/no-process-exit': 'error',
      'n/handle-callback-err': 'error',
      'n/no-sync': ['warn', { allowAtRootLevel: true }],
      'n/no-new-require': 'error',
    },
  },

  // ───────────── Project rules (with architecture boundaries) ─────────────
  {
    rules: {
      // General (no-console is enabled for src/ below; scripts and tests may print)
      'no-console': 'off',
      'eqeqeq': ['error', 'always'],
      'no-var': 'error',
      'prefer-const': 'error',
      'object-shorthand': ['error', 'always'],
      'prefer-arrow-callback': 'error',
      'arrow-body-style': ['error', 'as-needed'],
      'no-param-reassign': ['error', { props: true }],
      'consistent-return': 'error',
      // "no-duplicate-imports" is replaced by import-x/no-duplicates (understands `import type`)
      'no-duplicate-imports': 'off',

      // Imports & Architecture Boundaries
      'import-x/no-unresolved': 'error',
      'import-x/no-restricted-paths': [
        'error',
        {
          // Layers mirror the tsconfig.json "paths" aliases (@apps, @libs, @utils, @types).
          // Dependency direction: apps → libs → utils → types. Never import upward.
          // The TypeScript resolver maps the aliases to src/<layer>/index.ts, so both
          // alias and relative imports are checked.
          zones: [
            {
              target: './src/types',
              from: ['./src/apps', './src/libs', './src/utils'],
              message:
                'Architecture Violation: @types holds shared types only and cannot depend on @apps, @libs or @utils.',
            },
            {
              target: './src/utils',
              from: ['./src/apps', './src/libs'],
              message:
                'Architecture Violation: @utils may only depend on @types (dependency direction: apps → libs → utils → types).',
            },
            {
              target: './src/libs',
              from: './src/apps',
              message:
                'Architecture Violation: @libs are protocol building blocks and cannot depend on @apps.',
            },
          ],
        },
      ],
      // std → third-party → internal, one blank line between groups. Relative imports
      // (parent, sibling, index) form one block sorted by path, and `import type` sorts
      // in place rather than in a trailing group, matching the existing source.
      'import-x/order': [
        'error',
        {
          'groups': ['builtin', 'external', 'internal', ['parent', 'sibling', 'index']],
          'newlines-between': 'always',
          'alphabetize': { order: 'asc', caseInsensitive: true },
        },
      ],
      // Relative imports are fully specified with the emitted extension ('./emitter.js',
      // '../types/index.js'): Node ESM resolves neither extensionless nor directory
      // specifiers, and dist/ is published as written. import-x/extensions forbids
      // './x.ts'; it cannot require '.js' because it judges by the resolved '.ts' file,
      // so no-restricted-imports rejects any other relative specifier.
      'import-x/extensions': [
        'error',
        'ignorePackages',
        { js: 'always', mjs: 'always', cjs: 'always', json: 'always', ts: 'never' },
      ],
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            {
              regex: String.raw`^(?!.*\.(?:js|mjs|cjs|json)$)\.{1,2}(?:/.*)?$`,
              message:
                "Use a fully specified relative import ('./x.js', './dir/index.js'): Node ESM resolves neither extensionless nor directory specifiers.",
            },
          ],
        },
      ],
      // Added
      'import-x/no-duplicates': 'error',
      'import-x/first': 'error',
      'import-x/newline-after-import': 'error',
      'import-x/no-self-import': 'error',
      // Default noUselessIndex: false, so '../types/index.js' stays (Node ESM needs it).
      'import-x/no-useless-path-segments': 'error',
      'import-x/no-cycle': ['warn', { maxDepth: 10 }], // WARN: cycles cause subtle ESM init bugs

      // Safety / code quality (added)
      'no-eval': 'error',
      'no-new-func': 'error',
      'no-throw-literal': 'off', // replaced by @typescript-eslint/only-throw-error
      'no-else-return': 'warn',
      'no-lonely-if': 'warn',
      'no-nested-ternary': 'warn',
      'no-promise-executor-return': 'error',
      'require-atomic-updates': 'off', // very noisy, many false positives
      'complexity': ['warn', 15],
      'max-depth': ['warn', 4],
      'max-params': ['warn', 5],
      'security/detect-object-injection': 'off', // too many false positives with typed code
    },
  },

  // ───────────── TypeScript rules ─────────────
  {
    files: TS_FILES,
    rules: {
      // Was: "no-unused-vars": off + TS version with ^_ ignore patterns
      'no-unused-vars': 'off',
      '@typescript-eslint/no-unused-vars': [
        'warn',
        {
          argsIgnorePattern: '^(_|$)',
          varsIgnorePattern: '^_',
          caughtErrorsIgnorePattern: '^_',
          destructuredArrayIgnorePattern: '^_',
        },
      ],
      // WARN while migrating; switch to "error" when clean (project policy: no `any`).
      '@typescript-eslint/no-explicit-any': 'warn',
      '@typescript-eslint/no-require-imports': 'error', // ESM-only package

      // Type imports (required by verbatimModuleSyntax; import-x/order sorts them in place)
      '@typescript-eslint/consistent-type-imports': [
        'error',
        { prefer: 'type-imports', fixStyle: 'separate-type-imports' },
      ],
      '@typescript-eslint/consistent-type-exports': 'error',
      '@typescript-eslint/no-import-type-side-effects': 'error',

      // Promises and async: the most valuable bug-catchers for networking code
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': [
        'error',
        // Async callbacks passed to event APIs (EventTarget, node:events / node:http
        // listeners) are allowed; each must catch its own errors, since the caller
        // ignores the returned promise.
        { checksVoidReturn: { arguments: false, attributes: false } },
      ],
      '@typescript-eslint/await-thenable': 'error',
      '@typescript-eslint/return-await': ['error', 'in-try-catch'],
      '@typescript-eslint/only-throw-error': 'error',
      '@typescript-eslint/prefer-promise-reject-errors': 'error',
      '@typescript-eslint/require-await': 'warn',

      // Correctness
      '@typescript-eslint/switch-exhaustiveness-check': 'error',
      '@typescript-eslint/no-unnecessary-condition': 'warn',
      '@typescript-eslint/no-unnecessary-type-assertion': 'error',
      '@typescript-eslint/no-non-null-assertion': 'warn',
      '@typescript-eslint/no-unsafe-type-assertion': 'off',
      '@typescript-eslint/prefer-readonly': 'warn',
      '@typescript-eslint/restrict-template-expressions': [
        'error',
        { allowNumber: true },
      ],
      '@typescript-eslint/ban-ts-comment': [
        'error',
        { 'ts-expect-error': 'allow-with-description', 'minimumDescriptionLength': 10 },
      ],

      // Naming (light)
      '@typescript-eslint/naming-convention': [
        'warn',
        { selector: 'typeLike', format: ['PascalCase'] },
        {
          selector: 'variable',
          modifiers: ['const'],
          format: ['camelCase', 'UPPER_CASE', 'PascalCase'],
          leadingUnderscore: 'allow',
        },
      ],

      // Redundant with TypeScript itself (and slower)
      'import-x/no-unresolved': 'off', // tsc reports unresolved imports; the resolver still powers import-x/order
      'import-x/named': 'off',
      'import-x/namespace': 'off',
      'import-x/default': 'off',
      'import-x/no-named-as-default-member': 'off',
      'consistent-return': 'off', // replaced by tsc `noImplicitReturns`
    },
  },

  // ───────────── Plain JS / config files: no type-aware linting ─────────────
  {
    files: ['**/*.{js,mjs,cjs}', ...CONFIG_FILES],
    extends: [tseslint.configs.disableTypeChecked],
    rules: { 'import-x/no-unresolved': 'off' },
  },

  // ───────────── src/: library code ─────────────
  // A library must not write to the console on its own: output goes through the
  // injectable Logger (src/utils/helpers/logger.ts holds the one sanctioned sink).
  {
    files: ['src/**/*.ts'],
    rules: { 'no-console': 'error' },
  },

  // ───────────── Build scripts and tests: trusted, repo-local file access ─────────────
  // scripts/*.mjs are one-shot CLIs and tests do fixture setup: synchronous fs calls are
  // simpler and block nothing, and every path comes from import.meta.url, the dist/ walk
  // or the repo's own package.json, never from external input. src/ keeps both rules.
  {
    files: TOOLING_FILES,
    rules: {
      'n/no-sync': 'off',
      'security/detect-non-literal-fs-filename': 'off',
    },
  },

  // ───────────── Tests ─────────────
  {
    files: TEST_FILES,
    extends: [vitest.configs.recommended],
    languageOptions: { globals: { ...globals.node } },
    rules: {
      '@typescript-eslint/no-non-null-assertion': 'off',
      '@typescript-eslint/no-explicit-any': 'off',
      '@typescript-eslint/no-unsafe-assignment': 'off',
      '@typescript-eslint/no-unsafe-member-access': 'off',
      '@typescript-eslint/no-unsafe-call': 'off',
      '@typescript-eslint/no-unsafe-argument': 'off',
      '@typescript-eslint/unbound-method': 'off',
      '@typescript-eslint/require-await': 'off',
      '@typescript-eslint/no-floating-promises': 'error',
      'max-params': 'off',
      'complexity': 'off',
      'import-x/no-cycle': 'off',
      'vitest/expect-expect': 'error',
      'vitest/no-focused-tests': 'error',
      'vitest/no-disabled-tests': 'warn',
      'vitest/no-identical-title': 'error',
      'vitest/valid-title': 'error',
      'vitest/consistent-test-it': ['error', { fn: 'it' }],
    },
  },

  // ───────────── Prettier must be last (turns off stylistic rules that clash) ─────────────
  prettier,
);
