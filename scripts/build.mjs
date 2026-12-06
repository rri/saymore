// SPDX-License-Identifier: AGPL-3.0-only
// Builds the web app into dist/ (D23): the WASM core, the bundled app and service worker,
// styles and static files, then writes the release manifest (signed when the release key is
// available, D19) and enforces the size budget (D18: 120 KB gzip for the first load).
//
//   node scripts/build.mjs            build dist/
//   SAYMORE_RELEASE_KEY=path             sign with this key (default ~/.config/saymore/release-key.pem)
//   SAYMORE_HUB_DIR=dir                  include hub binaries from dir (saymore-hub-<arch>) in the release

import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import * as esbuild from 'esbuild';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DIST = join(ROOT, 'dist');
const BUDGET = 120 * 1024;
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
const version = pkg.version;
const releasePub = readFileSync(join(ROOT, 'release.pub'), 'utf8').trim();

execFileSync('python3', [join(ROOT, 'scripts/gen-frames.py'), '--check'], { stdio: 'inherit' });
// In the browser-test container there's no Rust toolchain: reuse the WASM from the web job.
const skipWasm = process.env.SAYMORE_SKIP_WASM_BUILD === '1' && existsSync(join(DIST, 'saymore.wasm'));
const wasm = skipWasm ? readFileSync(join(DIST, 'saymore.wasm')) : null;
if (!skipWasm) execFileSync('cargo', ['build', '--release', '--locked', '--target', 'wasm32-unknown-unknown', '-p', 'saymore-wasm'], { cwd: ROOT, stdio: 'inherit' });

rmSync(DIST, { recursive: true, force: true });
mkdirSync(DIST, { recursive: true });
if (wasm) writeFileSync(join(DIST, 'saymore.wasm'), wasm);
else copyFileSync(join(ROOT, 'target/wasm32-unknown-unknown/release/saymore_wasm.wasm'), join(DIST, 'saymore.wasm'));

const common = { bundle: true, minify: true, target: 'es2022', legalComments: 'none', charset: 'utf8', logLevel: 'warning' };
await esbuild.build({ ...common, entryPoints: [join(ROOT, 'web/src/main.ts')], outfile: join(DIST, 'app.js'), format: 'esm', define: { 'globalThis.SAYMORE_VERSION': JSON.stringify(version) } });
await esbuild.build({ ...common, entryPoints: [join(ROOT, 'web/src/styles.css')], outfile: join(DIST, 'app.css') });
await esbuild.build({ ...common, entryPoints: [join(ROOT, 'web/src/crypto/callworker.ts')], outfile: join(DIST, 'callworker.js'), format: 'iife' });
// Folders too (splash/: iOS launch images, which iOS fetches itself; the service worker caches
// only the top-level files, those the release manifest lists).
cpSync(join(ROOT, 'web/public'), DIST, { recursive: true });
// The service worker carries a digest of every other file, so it changes whenever the app does:
// browsers notice an update only when sw.js itself changes. (Deterministic: no timestamps.)
const appDigest = createHash('sha256');
for (const f of readdirSync(DIST).filter((f) => statSync(join(DIST, f)).isFile()).sort()) appDigest.update(f).update(readFileSync(join(DIST, f)));
await esbuild.build({ ...common, entryPoints: [join(ROOT, 'web/src/sw.ts')], outfile: join(DIST, 'sw.js'), format: 'iife', define: { RELEASE_PUB: JSON.stringify(releasePub), RELEASE_ID: JSON.stringify(appDigest.digest('hex').slice(0, 16)) } });

// ---- release manifest -----------------------------------------------------------------------

const blake3 = await (async () => {
  const { instance } = await WebAssembly.instantiate(readFileSync(join(DIST, 'saymore.wasm')));
  const ex = instance.exports;
  return (data) => {
    ex.saymore_reset();
    const p = ex.saymore_alloc(data.length);
    new Uint8Array(ex.memory.buffer, p, data.length).set(data);
    if (ex.saymore_blake3(p, data.length) !== 0) throw new Error('blake3');
    return Buffer.from(new Uint8Array(ex.memory.buffer, ex.saymore_result_ptr(), 32)).toString('hex');
  };
})();

const webFiles = readdirSync(DIST).filter((f) => statSync(join(DIST, f)).isFile() && !f.startsWith('.')).sort();
const lines = ['saymore-release 1', `version ${version}`];
let commit = '';
try {
  commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT }).toString().trim();
} catch {
  /* not a git checkout */
}
if (commit) lines.push(`commit ${commit}`);
for (const f of webFiles) {
  const data = readFileSync(join(DIST, f));
  lines.push(`sha256 web/${f} ${createHash('sha256').update(data).digest('hex')}`);
  lines.push(`file web/${f} ${blake3(data)} ${data.length}`);
}
const hubDir = process.env.SAYMORE_HUB_DIR;
if (hubDir && existsSync(hubDir)) {
  mkdirSync(join(DIST, 'releases', version, 'hub'), { recursive: true });
  mkdirSync(join(DIST, 'releases', 'latest'), { recursive: true });
  for (const f of readdirSync(hubDir).sort()) {
    const data = readFileSync(join(hubDir, f));
    copyFileSync(join(hubDir, f), join(DIST, 'releases', version, 'hub', f));
    if (f.endsWith('.tar.gz')) copyFileSync(join(hubDir, f), join(DIST, 'releases', 'latest', f));
    lines.push(`file hub/${f} ${blake3(data)} ${data.length}`);
    lines.push(`sha256 hub/${f} ${createHash('sha256').update(data).digest('hex')}`);
  }
}
const body = lines.join('\n') + '\n';
const keyPath = process.env.SAYMORE_RELEASE_KEY ?? join(homedir(), '.config/saymore/release-key.pem');
let manifest = body;
if (existsSync(keyPath)) {
  const tag = Buffer.from('saymore/release/1');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(tag.length);
  const sig = sign(null, Buffer.concat([len, tag, Buffer.from(body)]), createPrivateKey(readFileSync(keyPath)));
  manifest += `sig ${sig.toString('hex')}\n`;
} else {
  console.warn(`warning: ${keyPath} not found; the release manifest is unsigned and the service worker will refuse it`);
}
mkdirSync(join(DIST, 'releases'), { recursive: true });
writeFileSync(join(DIST, 'releases', 'manifest'), manifest);

// ---- size budget ---------------------------------------------------------------------------

const firstLoad = ['index.html', 'app.js', 'app.css', 'saymore.wasm', 'manifest.webmanifest', 'icon.svg', 'icon-app.svg'];
let total = 0;
for (const f of firstLoad) {
  const gz = gzipSync(readFileSync(join(DIST, f)), { level: 9 }).length;
  total += gz;
  console.log(`  ${f.padEnd(22)} ${(gz / 1024).toFixed(1).padStart(6)} KB gzip`);
}
console.log(`  ${'first load'.padEnd(22)} ${(total / 1024).toFixed(1).padStart(6)} KB gzip (budget ${BUDGET / 1024} KB)`);
if (total > BUDGET) {
  console.error('the first load is over the size budget');
  process.exit(1);
}
console.log(`built ${relative(ROOT, DIST)}/ (version ${version}${existsSync(keyPath) ? ', signed' : ''})`);
