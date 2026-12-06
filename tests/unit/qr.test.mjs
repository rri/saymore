// SPDX-License-Identifier: AGPL-3.0-only
// The QR encoder (web/src/media/qr.ts) and the WASM reader (crates/saymore-wasm/src/qr.rs) agree, including
// through the distortions a camera adds: scale, rotation, perspective, blur, noise, uneven light
// and mirroring.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as esbuild from 'esbuild';

const dir = mkdtempSync(join(tmpdir(), 'saymore-qr-'));
after(() => rmSync(dir, { recursive: true, force: true }));
await esbuild.build({ entryPoints: ['web/src/media/qr.ts', 'web/src/core/wasm.ts'], bundle: true, format: 'esm', outdir: dir, logLevel: 'error' });
const Q = await import(join(dir, 'media', 'qr.js'));
const C = await import(join(dir, 'core', 'wasm.js'));
await C.initCore(readFileSync('dist/saymore.wasm'));

let seed = 12345;
const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);

/// Renders a module matrix into a w×h grayscale image. `map(x, y)` takes an image pixel to
/// module coordinates (quiet zone included).
function render({ modules, size }, w, h, map, { blur = 0, noise = 0, light = 0 } = {}) {
  const img = new Uint8Array(w * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let acc = 0;
      const ss = blur ? 4 : 1;
      for (let k = 0; k < ss; k++) {
        const [mx, my] = map(x + (blur ? (rnd() - 0.5) * blur : 0), y + (blur ? (rnd() - 0.5) * blur : 0));
        const c = Math.floor(mx) - 4;
        const r = Math.floor(my) - 4;
        const dark = r >= 0 && c >= 0 && r < size && c < size && modules[r * size + c];
        acc += dark ? 30 : 220;
      }
      let v = acc / ss;
      v = v * (1 - light * (x / w)) + (rnd() - 0.5) * noise;
      img[y * w + x] = Math.max(0, Math.min(255, Math.round(v)));
    }
  }
  return img;
}

function placed(m, w, h, { scale, angle = 0, persp = 0, mirror = false }) {
  const n = m.size + 8;
  const cx = w / 2;
  const cy = h / 2;
  const cos = Math.cos(angle);
  const sin = Math.sin(angle);
  return (x, y) => {
    const dx = x - cx;
    const dy = y - cy;
    // A projective tilt (what a camera sees): the denominator varies linearly across the image.
    const k = 1 + persp * (dy / h);
    const u = (cos * dx + sin * dy) / (scale * k) + n / 2;
    const v = (-sin * dx + cos * dy) / (scale * k) + n / 2;
    return mirror ? [v, u] : [u, v];
  };
}

const bytes = (n) => Uint8Array.from({ length: n }, () => Math.floor(rnd() * 256));
const read = (img, w, h) => C.decodeQr(img, w, h);

test('every version reads back from a clean image', () => {
  for (const v of [1, 2, 6, 7, 10, 14, 15, 20]) {
    const data = bytes(Q.capacity(v));
    const m = Q.encodeQrBytes(data, v);
    assert.equal(m.size, 17 + 4 * v);
    const scale = 4;
    const w = (m.size + 8) * scale;
    const img = render(m, w, w, (x, y) => [x / scale, y / scale]);
    const got = read(img, w, w);
    assert.ok(got, `version ${v} not read`);
    assert.deepEqual([...got], [...data], `version ${v} differs`);
  }
});

test('text invites read back as their UTF-8 bytes', () => {
  const text = 'https://saymore.fyi/#i=' + 'A'.repeat(300);
  const m = Q.encodeQrMatrix(text);
  const w = (m.size + 8) * 3;
  const got = read(render(m, w, w, (x, y) => [x / 3, y / 3]), w, w);
  assert.equal(new TextDecoder().decode(got), text);
});

test('camera-like distortions', () => {
  const data = bytes(Q.capacity(15));
  const m = Q.encodeQrBytes(data, 15);
  const cases = [
    { scale: 5, angle: 0.3 },
    { scale: 4.2, angle: -0.9, persp: 0.15 },
    { scale: 5, angle: 2.5, persp: -0.12, blur: 1.5, noise: 30 },
    { scale: 4.5, angle: 0.1, light: 0.5, noise: 20 },
    { scale: 5, angle: 0.4, mirror: true },
  ];
  for (const c of cases) {
    const w = 640;
    const h = 600;
    const img = render(m, w, h, placed(m, w, h, c), c);
    const got = read(img, w, h);
    if (!got && process.env.QRDUMP) {
      writeFileSync(process.env.QRDUMP, Buffer.concat([Buffer.from(Uint32Array.of(w, h).buffer), Buffer.from(img)]));
      writeFileSync(`${process.env.QRDUMP}.m`, Buffer.from(m.modules));
    }
    assert.ok(got, `not read: ${JSON.stringify(c)}`);
    assert.deepEqual([...got], [...data], `differs: ${JSON.stringify(c)}`);
  }
});

test('nothing is read from noise or a blank frame', () => {
  const w = 320;
  const h = 240;
  assert.equal(read(new Uint8Array(w * h).fill(200), w, h), null);
  assert.equal(read(Uint8Array.from({ length: w * h }, () => Math.floor(rnd() * 256)), w, h), null);
});

test('a camera frame decodes fast enough for live scanning', () => {
  const data = bytes(Q.capacity(15));
  const m = Q.encodeQrBytes(data, 15);
  const w = 960;
  const h = 720;
  const img = render(m, w, h, placed(m, w, h, { scale: 6, angle: 0.2, persp: 0.1 }), { noise: 10 });
  const empty = new Uint8Array(w * h).fill(128);
  read(img, w, h);
  let t = performance.now();
  for (let i = 0; i < 5; i++) assert.ok(read(img, w, h));
  const hit = (performance.now() - t) / 5;
  t = performance.now();
  for (let i = 0; i < 5; i++) read(empty, w, h);
  const miss = (performance.now() - t) / 5;
  assert.ok(hit < 60 && miss < 60, `decode ${hit.toFixed(1)} ms, empty ${miss.toFixed(1)} ms`);
});

test('a code shown light on dark (a hub’s, in a dark terminal) reads from the inverted frame', () => {
  const link = new TextEncoder().encode('https://saymore.fyi/#h=' + 'A'.repeat(300));
  const v = [...Array(20).keys()].map((i) => i + 1).find((v) => Q.capacity(v) >= link.length);
  const m = Q.encodeQrBytes(link, v);
  const scale = 4, w = (m.size + 8) * scale;
  const img = render(m, w, w, (x, y) => [x / scale, y / scale]);
  const rgba = new Uint8Array(w * w * 4);
  for (let i = 0; i < img.length; i++) rgba.fill(255 - img[i], i * 4, i * 4 + 3), (rgba[i * 4 + 3] = 255);
  assert.equal(read(Q.grayFrame(rgba), w, w), null, 'the inverted code shouldn’t read as it is');
  assert.deepEqual([...read(Q.grayFrame(rgba, true), w, w)], [...link]);
});
