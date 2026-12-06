// SPDX-License-Identifier: AGPL-3.0-only
// Home-screen icons (the manifest's and the apple-touch-icon): each PNG exists, has the size it
// claims, and actually shows the icon, rather than nothing or a placeholder. Full-bleed icons
// (iOS, maskable) must be opaque to the corners, or the home screen shows black or white corners.
// The loader in index.html is the icon too, and the iOS launch images show it in the same place.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { inflateSync } from 'node:zlib';

const PUB = join(import.meta.dirname, '../../web/public');

/// Decodes an 8-bit RGB or RGBA, non-interlaced PNG to { w, h, px(x, y) → [r, g, b, a] }.
function decode(buf) {
  assert.equal(buf.subarray(1, 4).toString(), 'PNG');
  let off = 8, w = 0, h = 0, n = 4;
  const idat = [];
  while (off < buf.length) {
    const len = buf.readUInt32BE(off), type = buf.subarray(off + 4, off + 8).toString(), data = buf.subarray(off + 8, off + 8 + len);
    if (type === 'IHDR') {
      w = data.readUInt32BE(0); h = data.readUInt32BE(4);
      assert.ok(data[8] === 8 && (data[9] === 6 || data[9] === 2) && data[12] === 0, 'expected 8-bit RGB or RGBA, not interlaced');
      n = data[9] === 6 ? 4 : 3;
    }
    if (type === 'IDAT') idat.push(data);
    off += 12 + len;
  }
  const raw = inflateSync(Buffer.concat(idat)), stride = w * n, out = new Uint8Array(h * stride);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (stride + 1)], line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    for (let i = 0; i < stride; i++) {
      const a = i >= n ? out[y * stride + i - n] : 0, b = y ? out[(y - 1) * stride + i] : 0, c = i >= n && y ? out[(y - 1) * stride + i - n] : 0;
      const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
      const pred = [0, a, b, (a + b) >> 1, pa <= pb && pa <= pc ? a : pb <= pc ? b : c][f];
      out[y * stride + i] = (line[i] + pred) & 255;
    }
  }
  return { w, h, px: (x, y) => { const p = [...out.subarray(y * stride + x * n, y * stride + x * n + n)]; return n === 4 ? p : [...p, 255]; } };
}

function checkIcon(src, size, fullBleed) {
  const img = decode(readFileSync(join(PUB, src)));
  assert.deepEqual([img.w, img.h], [size, size], `${src}: size`);
  const colours = new Set();
  for (let y = 0; y < size; y += size >> 4) for (let x = 0; x < size; x += size >> 4) colours.add(img.px(x, y).join());
  assert.ok(colours.size > 12, `${src}: looks blank (${colours.size} colours)`);
  assert.equal(img.px(size >> 1, size >> 1)[3], 255, `${src}: the centre is transparent`);
  if (fullBleed) for (const [x, y] of [[0, 0], [size - 1, 0], [0, size - 1], [size - 1, size - 1]]) assert.equal(img.px(x, y)[3], 255, `${src}: corner ${x},${y} is transparent`);
}

test('the manifest icons show the icon at their stated sizes', () => {
  const m = JSON.parse(readFileSync(join(PUB, 'manifest.webmanifest'), 'utf8'));
  const pngs = m.icons.filter((i) => i.type === 'image/png');
  assert.ok(pngs.some((i) => i.sizes === '192x192') && pngs.some((i) => i.sizes === '512x512'), 'Android needs 192 and 512 PNGs');
  assert.ok(pngs.some((i) => i.purpose === 'maskable'), 'a maskable icon');
  for (const i of pngs) checkIcon(i.src, Number(i.sizes.split('x')[0]), i.purpose === 'maskable');
});

test('the apple-touch-icon is a full-bleed 180px icon', () => {
  const html = readFileSync(join(PUB, 'index.html'), 'utf8');
  const href = html.match(/<link rel="apple-touch-icon" href="([^"]+)"/)?.[1];
  assert.equal(href, 'icon-180.png');
  checkIcon(href, 180, true);
});

test('the page shows the loader, drawn from the icon, before any script runs', () => {
  const html = readFileSync(join(PUB, 'index.html'), 'utf8');
  const loader = html.match(/<div id="app"><div class="boot"[^>]*>(<svg[\s\S]*?<\/svg>)<\/div>/)?.[1];
  assert.ok(loader, 'index.html: #app starts with the loader');
  // The same constellation as the icon (and as ui/frame.ts LOADER, which takes over from it).
  const shapes = (svg) => [...svg.matchAll(/<(path|circle) ([^>]*?)\/?>/g)].map((m) => m[2].replace(/(fill|stroke)="url\(#\w+\)"/g, '$1="grad"'));
  assert.deepEqual(shapes(loader), shapes(readFileSync(join(PUB, 'icon.svg'), 'utf8')));
});

test('iOS launch images: every screen in both orientations and schemes, the icon where the loader shows it', () => {
  const html = readFileSync(join(PUB, 'index.html'), 'utf8');
  const [light, dark] = [...readFileSync(join(import.meta.dirname, '../../web/src/styles.css'), 'utf8').matchAll(/--canvas: #([0-9a-f]{6});/g)].map((m) => m[1].match(/../g).map((h) => parseInt(h, 16)));
  const canvas = { light, dark };
  const links = [...html.matchAll(/<link rel="apple-touch-startup-image" href="([^"]+)" media="\(device-width: (\d+)px\) and \(device-height: (\d+)px\) and \(-webkit-device-pixel-ratio: (\d)\) and \(orientation: (\w+)\) and \(prefers-color-scheme: (\w+)\)">/g)];
  assert.ok(links.length >= 40, `launch images linked: ${links.length}`);
  assert.equal(links.length, (html.match(/apple-touch-startup-image/g) ?? []).length, 'every launch image link has the expected form');
  const seen = new Set(links.map((m) => m.slice(2).join(' ')));
  for (const m of links) {
    const [, src, w, h, dpr, orientation, scheme] = m;
    for (const o of ['portrait', 'landscape']) for (const s of ['light', 'dark']) assert.ok(seen.has([w, h, dpr, o, s].join(' ')), `${w}x${h}@${dpr}: no ${o} ${s} image`);
    const img = decode(readFileSync(join(PUB, src)));
    const [vw, vh] = orientation === 'portrait' ? [+w, +h] : [+h, +w];
    assert.deepEqual([img.w, img.h], [vw * dpr, vh * dpr], `${src}: size`);
    const bg = canvas[scheme];
    const isBg = (x, y) => img.px(x, y).slice(0, 3).every((v, i) => Math.abs(v - bg[i]) <= 2);
    for (const [x, y] of [[0, 0], [img.w - 1, img.h - 1]]) assert.ok(isBg(x, y), `${src}: the background isn't the ${scheme} canvas`);
    // The icon: 72 CSS px across (the art spans 57), centred, as the loader draws it.
    let [x0, x1, y0, y1] = [Infinity, -1, Infinity, -1];
    const r = 48 * dpr, cx = img.w >> 1, cy = img.h >> 1;
    for (let y = cy - r; y <= cy + r; y += 1) for (let x = cx - r; x <= cx + r; x += 1) if (!isBg(x, y)) [x0, x1, y0, y1] = [Math.min(x0, x), Math.max(x1, x), Math.min(y0, y), Math.max(y1, y)];
    assert.ok(Math.abs((x1 - x0) / dpr - 57) <= 2, `${src}: icon ${((x1 - x0) / dpr).toFixed(1)} CSS px wide`);
    assert.ok(Math.abs((x0 + x1) / 2 - cx) / dpr <= 6 && Math.abs((y0 + y1) / 2 - cy) / dpr <= 6, `${src}: the icon isn't centred`);
  }
});
