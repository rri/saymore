// SPDX-License-Identifier: AGPL-3.0-only
// Home-screen icons from web/public/icon-app.svg (the rounded tile). Run after changing the icon:
//   node scripts/gen-icons.mjs
// Writes to web/public:
//   icon-180.png           iOS (apple-touch-icon): full-bleed and opaque; iOS rounds the corners
//   icon-192.png, -512     Android and desktop installs ("any"): the rounded tile
//   icon-maskable-512.png  Android adaptive icons: full-bleed, the art inside the central safe circle
//   splash/*.png           iOS launch images: one per screen size, orientation and colour scheme,
//                          the canvas with the icon where the loader (ui/frame.ts LOADER) shows it;
//                          their <link> tags are written into index.html between the markers
// The SVG is put inline in the page, so nothing has to load: a PNG can't come out blank.
import { chromium } from '@playwright/test';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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

// ---- iOS launch images ----------------------------------------------------------------------

// Screens in CSS pixels (portrait) and their pixel ratio. iOS shows a launch image only when its
// size matches the screen exactly.
const SCREENS = [
  // iPhones
  [440, 956, 3], // 16 Pro Max, 17 Pro Max
  [420, 912, 3], // Air
  [402, 874, 3], // 16 Pro, 17, 17 Pro
  [430, 932, 3], // 14 Pro Max, 15 Plus, 15 Pro Max, 16 Plus
  [393, 852, 3], // 14 Pro, 15, 15 Pro, 16
  [428, 926, 3], // 12 Pro Max, 13 Pro Max, 14 Plus
  [390, 844, 3], // 12, 12 Pro, 13, 13 Pro, 14, 16e
  [375, 812, 3], // X, XS, 11 Pro, 12 mini, 13 mini
  [414, 896, 3], // XS Max, 11 Pro Max
  [414, 896, 2], // XR, 11
  [414, 736, 3], // 6s Plus, 7 Plus, 8 Plus
  [375, 667, 2], // 6s, 7, 8, SE (2nd and 3rd)
  [320, 568, 2], // SE (1st)
  // iPads
  [1032, 1376, 2], // Pro 13" (M4)
  [1024, 1366, 2], // Pro 12.9", Air 13"
  [834, 1210, 2], // Pro 11" (M4)
  [834, 1194, 2], // Pro 11"
  [820, 1180, 2], // Air 10.9" and 11", 10th gen
  [834, 1112, 2], // Pro 10.5", Air (3rd)
  [810, 1080, 2], // 10.2"
  [768, 1024, 2], // 9.7", mini (5th)
  [744, 1133, 2], // mini (6th and 7th)
];
// The canvas colours of styles.css (--canvas), light and dark.
const CANVAS = { light: '#ebe9e4', dark: '#0e1013' };
const LOADER_PX = 72;
const mark = readFileSync(join(PUB, 'icon.svg'), 'utf8').trim().replace('<svg ', `<svg width="${LOADER_PX}" height="${LOADER_PX}" `);

const SPLASH = join(PUB, 'splash');
rmSync(SPLASH, { recursive: true, force: true });
mkdirSync(SPLASH);
const links = [];
for (const [w, h, dpr] of SCREENS) {
  for (const orientation of ['portrait', 'landscape']) {
    const [vw, vh] = orientation === 'portrait' ? [w, h] : [h, w];
    for (const [scheme, bg] of Object.entries(CANVAS)) {
      const name = `splash/launch-${vw * dpr}x${vh * dpr}-${scheme}.png`;
      const page = await browser.newPage({ viewport: { width: vw, height: vh }, deviceScaleFactor: dpr });
      await page.setContent(`<!doctype html><body style="margin:0;height:100vh;display:grid;place-items:center;background:${bg}">${mark}</body>`);
      await page.screenshot({ path: join(PUB, name) });
      await page.close();
      links.push(`<link rel="apple-touch-startup-image" href="${name}" media="(device-width: ${w}px) and (device-height: ${h}px) and (-webkit-device-pixel-ratio: ${dpr}) and (orientation: ${orientation}) and (prefers-color-scheme: ${scheme})">`);
    }
  }
}
const INDEX = join(PUB, 'index.html');
const BEGIN = '<!-- iOS launch images: scripts/gen-icons.mjs -->';
const END = '<!-- /iOS launch images -->';
const html = readFileSync(INDEX, 'utf8');
const [head, rest] = html.split(BEGIN);
if (rest === undefined || !rest.includes(END)) throw new Error('index.html: the launch image markers are missing');
writeFileSync(INDEX, `${head}${BEGIN}\n${links.join('\n')}\n${END}${rest.slice(rest.indexOf(END) + END.length)}`);
console.log(`wrote ${links.length} launch images and their links in index.html`);

await browser.close();
