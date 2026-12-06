// SPDX-License-Identifier: AGPL-3.0-only
// Bundles web modules for node tests: `await load('lib/bytes.ts', …)` returns their exports.
import { after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as esbuild from 'esbuild';

export async function load(...paths) {
  const dir = mkdtempSync(join(tmpdir(), 'saymore-mod-'));
  after(() => rmSync(dir, { recursive: true, force: true }));
  const out = [];
  for (const [i, p] of paths.entries()) {
    const file = join(dir, `m${i}.mjs`);
    await esbuild.build({ entryPoints: [`web/src/${p}`], bundle: true, format: 'esm', outfile: file, logLevel: 'error' });
    out.push(await import(file));
  }
  return out.length === 1 ? out[0] : out;
}
