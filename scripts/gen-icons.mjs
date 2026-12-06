// SPDX-License-Identifier: AGPL-3.0-only
// Home-screen icons from web/public/icon-app.svg (the rounded tile). Run after changing the icon:
//   node scripts/gen-icons.mjs
// Writes to web/public:
//   icon-180.png           iOS (apple-touch-icon): full-bleed and opaque; iOS rounds the corners
//   icon-192.png, -512     Android and desktop installs ("any"): the rounded tile
//   icon-maskable-512.png  Android adaptive icons: full-bleed, the art inside the central safe circle
// The SVG is put inline in the page, so nothing has to load: a PNG can't come out blank.
import { chromium } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const PUB = join(import.meta.dirname, '../web/public');
const tile = readFileSync(join(PUB, 'icon-app.svg'), 'utf8').trim();
if (!tile.includes('rx="14"')) throw new Error('icon-app.svg: expected the tile rect with rx="14"');

const fullBleed = tile.replace('rx="14"', 'rx="0"');
// Maskable: the safe zone is a circle of 40% of the size; the art spans about 46%, so scale it
// to 80% around the centre and keep the background full-bleed.
const maskable = fullBleed
  .replace(/(<rect [^>]*\/>)/, '$1<g transform="translate(32 32) scale(0.8) translate(-32 -32)">')
  .replace('</svg>', '</g></svg>');

const out = [
  ['icon-180.png', fullBleed, 180],
  ['icon-192.png', tile, 192],
  ['icon-512.png', tile, 512],
  ['icon-maskable-512.png', maskable, 512],
];

const browser = await chromium.launch();
for (const [name, svg, px] of out) {
  const page = await browser.newPage({ viewport: { width: px, height: px } });
  await page.setContent(`<!doctype html><body style="margin:0">${svg.replace('<svg ', `<svg width="${px}" height="${px}" `)}</body>`);
  await page.screenshot({ path: join(PUB, name), omitBackground: true, clip: { x: 0, y: 0, width: px, height: px } });
  await page.close();
  console.log(`wrote web/public/${name}`);
}
await browser.close();
