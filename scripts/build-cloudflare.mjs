import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const outDir = path.join(rootDir, 'dist-cf');
mkdirSync(outDir, { recursive: true });

const stubPlugin = {
  name: 'cf-node-stubs',
  setup(build) {
    build.onResolve({ filter: /^node:sqlite$/ }, () => ({
      path: path.join(rootDir, 'src/cloudflare/stubs/node-sqlite.ts'),
    }));
    build.onResolve({ filter: /^node:fs$/ }, () => ({
      path: path.join(rootDir, 'src/cloudflare/stubs/node-fs.ts'),
    }));
  },
};

await esbuild.build({
  entryPoints: [path.join(rootDir, 'src/cloudflare/worker.ts')],
  bundle: true,
  format: 'esm',
  target: 'es2022',
  platform: 'neutral',
  mainFields: ['module', 'main'],
  conditions: ['workerd', 'worker', 'browser', 'import', 'default'],
  outfile: path.join(outDir, 'worker.js'),
  external: [
    'cloudflare:workers',
    'node:crypto',
    'node:path',
    'node:os',
    'node:buffer',
    'node:stream',
    'node:events',
    'node:util',
    'node:url',
    'node:assert',
    'node:async_hooks',
    'node:process',
  ],
  plugins: [stubPlugin],
  sourcemap: false,
  minify: false,
  logLevel: 'info',
});
