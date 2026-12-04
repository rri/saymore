// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { stripTypeScriptTypes } from 'node:module';
import { gzipSync } from 'node:zlib';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

// 1. Build saymore-wasm release binary & extract Core WASM module (Section ID = 1)
execFileSync(
  'cargo',
  ['build', '--release', '--target', 'wasm32-wasip2', '-p', 'saymore-wasm', '--offline'],
  { cwd: ROOT, stdio: 'inherit' }
);

function extractCoreWasm(componentBytes) {
  // If already a core wasm module (\0asm\x01\x00\x00\x00), return directly
  if (
    componentBytes[0] === 0x00 &&
    componentBytes[4] === 0x01 &&
    componentBytes[5] === 0x00
  ) {
    return componentBytes;
  }
  let pos = 8;
  while (pos < componentBytes.length) {
    const secId = componentBytes[pos++];
    let len = 0;
    let shift = 0;
    while (true) {
      const b = componentBytes[pos++];
      len |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    if (secId === 1) {
      return componentBytes.subarray(pos, pos + len);
    }
    pos += len;
  }
  throw new Error('Core WASM section not found in component output');
}

const compBytes = readFileSync(
  join(ROOT, 'target/wasm32-wasip2/release/saymore_wasm.wasm')
);
const coreWasmBytes = extractCoreWasm(compBytes);
const wasmBase64 = Buffer.from(coreWasmBytes).toString('base64');

// 2. Compile and bundle TypeScript modules in dependency order
const MODULES = [
  'web/src/types.ts',
  'web/src/wasm.ts',
  'web/src/sigil.ts',
  'web/src/qr.ts',
  'web/src/storage.ts',
  'web/src/media.ts',
  'web/src/state.ts',
  'web/src/webrtc.ts',
  'web/src/ui.ts',
  'web/src/main.ts',
];

function stripLocalImportsAndExports(jsCode) {
  return jsCode
    .replace(/^\s*import\s+[\s\S]*?\s+from\s+['"]\.\/[^'"]+['"]\s*;?/gm, '')
    .replace(/^\s*export\s+(?=(async\s+function|function|const|let|class)\b)/gm, '');
}

function minifyWhitespace(code) {
  return code
    .split('\n')
    .filter((line) => !/^\s*\/\//.test(line))
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .join('\n');
}

function minifyCss(css) {
  return css
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\s+/g, ' ')
    .replace(/\s*([{:;,>~+])\s*/g, '$1')
    .replace(/;}/g, '}')
    .trim();
}

const compiledChunks = [];
for (const relPath of MODULES) {
  const fullPath = join(ROOT, relPath);
  const tsSource = readFileSync(fullPath, 'utf8');
  const stripped = stripTypeScriptTypes(tsSource, { mode: 'strip', sourceUrl: relPath });
  const bundledPart = stripLocalImportsAndExports(stripped);
  compiledChunks.push(`// --- ${relPath} ---\n${minifyWhitespace(bundledPart)}`);
}

const bundleJs = `(() => {\n"use strict";\nconst __SAYMORE_WASM_B64__ = "${wasmBase64}";\n${compiledChunks.join('\n\n')}\n})();`;
const rawCss = readFileSync(join(ROOT, 'web/src/styles.css'), 'utf8');
const compactCss = minifyCss(rawCss);
const templateHtml = readFileSync(join(ROOT, 'web/index.html'), 'utf8');

const finalHtml = templateHtml
  .replace('/* __SAYMORE_INLINE_CSS__ */', () => compactCss)
  .replace('// __SAYMORE_INLINE_JS__', () => bundleJs);

const distDir = join(ROOT, 'dist');
mkdirSync(distDir, { recursive: true });
const outPath = join(distDir, 'index.html');
writeFileSync(outPath, finalHtml, 'utf8');

// Syntax check generated JS
new Function(bundleJs);

const rawBytes = Buffer.byteLength(finalHtml, 'utf8');
const gzBytes = gzipSync(Buffer.from(finalHtml, 'utf8'), { level: 9 }).length;

console.log(`Built ${outPath}`);
console.log(`  Core WASM:   ${(coreWasmBytes.length / 1024).toFixed(2)} KB raw`);
console.log(`  Web bundle:  ${(rawBytes / 1024).toFixed(2)} KB raw (${rawBytes} bytes)`);
console.log(`  Compressed:  ${(gzBytes / 1024).toFixed(2)} KB gzip (${gzBytes} bytes) [Budget: <= 55.00 KB]`);
if (gzBytes > 55 * 1024) {
  throw new Error(`Compressed bundle (${gzBytes} bytes) exceeded 55 KB budget!`);
}
