// SPDX-License-Identifier: AGPL-3.0-only
// Browsers with a camera the test controls, for linking and syncing by code (D32, D33).
//
// Each browser's camera is Chromium's fake capture device reading a Y4M file. `film` fills that
// file with frames copied from another browser's animated code, so the real path runs end to
// end: the fountain stream on a canvas, the camera, the WASM QR reader and the payload.
import { expect, chromium } from '@playwright/test';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

const SIDE = 360;

/// A Y4M video (4:2:0) of grayscale frames.
function writeY4m(path, frames) {
  const parts = [Buffer.from(`YUV4MPEG2 W${SIDE} H${SIDE} F10:1 Ip A1:1 C420jpeg\n`)];
  const chroma = Buffer.alloc((SIDE / 2) * (SIDE / 2) * 2, 128);
  for (const f of frames) parts.push(Buffer.from('FRAME\n'), Buffer.from(f), chroma);
  writeFileSync(path, Buffer.concat(parts));
}

/// Camera browsers whose videos live in `dir`: `user(name)` → { page, cam }, `film(page, cam)`,
/// `close()`.
export function cameras(dir) {
  const browsers = [];
  /// A browser whose camera plays `cam` (a white frame until the test writes one).
  /// `notify`: { origin } to allow notifications there, in the full browser (the headless shell
  /// has none), with a stand-in for the push service (headless browsers can't reach one).
  async function user(name, notify) {
    const cam = join(dir, `${name}.y4m`);
    writeY4m(cam, [new Uint8Array(SIDE * SIDE).fill(255)]);
    const b = await chromium.launch({
      ...(notify ? { channel: 'chromium' } : {}),
      args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream', `--use-file-for-fake-video-capture=${cam}`, '--disable-features=WebRtcHideLocalIpsWithMdns'],
    });
    browsers.push(b);
    const ctx = await b.newContext({ viewport: { width: 420, height: 860 } });
    if (notify) {
      await ctx.grantPermissions(['notifications'], { origin: notify.origin });
      await ctx.addInitScript(() => {
        const b64 = (n, first) => btoa(String.fromCharCode(first, ...Array.from({ length: n - 1 }, (_, i) => (i * 7 + 3) & 0xff))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        PushManager.prototype.getSubscription = async () => null;
        PushManager.prototype.subscribe = async (o) => ({ endpoint: 'http://127.0.0.1:9/stand-in', options: o, toJSON: () => ({ keys: { p256dh: b64(65, 4), auth: b64(16, 1) } }), unsubscribe: async () => true });
      });
    }
    const page = await ctx.newPage();
    page.on('pageerror', (e) => console.log(`[${name}] page error:`, e.message));
    return { page, cam };
  }

  /// Copies the animated code on `page` into `cam`: about two passes of its frame stream, each
  /// frame held for three camera frames.
  async function film(page, cam) {
    await expect(page.locator('canvas.code')).toBeVisible();
    await page.waitForTimeout(500);
    const frames = await page.evaluate(async (side) => {
      const src = document.querySelector('canvas.code');
      const c = document.createElement('canvas');
      c.width = side;
      c.height = side;
      const g = c.getContext('2d', { willReadFrequently: true });
      const out = [];
      let last = '';
      const until = Date.now() + 9000;
      while (Date.now() < until && out.length < 60) {
        g.fillStyle = '#fff';
        g.fillRect(0, 0, side, side);
        g.drawImage(src, 20, 20, side - 40, side - 40);
        const rgba = g.getImageData(0, 0, side, side).data;
        // Luma bytes, handed back as base64: plain arrays of numbers took most of the test's time.
        const y = new Uint8Array(side * side);
        for (let i = 0; i < y.length; i++) y[i] = rgba[i * 4];
        let bin = '';
        for (let i = 0; i < y.length; i += 0x8000) bin += String.fromCharCode(...y.subarray(i, i + 0x8000));
        const b64 = btoa(bin);
        const key = b64;
        if (key !== last) {
          out.push(b64);
          last = key;
        }
        await new Promise((r) => setTimeout(r, 40));
      }
      return out;
    }, SIDE);
    expect(frames.length).toBeGreaterThan(1);
    const raw = frames.map((f) => Buffer.from(f, 'base64'));
    writeY4m(cam, raw.flatMap((f) => [f, f, f]));
  }
  /// Links a new device `name` to the identity on `old` (whose camera is `oldCam`), which is
  /// showing its link code (Options → Devices → Link a new device), then Done. With an own hub
  /// online one scan suffices; otherwise the old device scans back. `scans`: how many it took.
  async function link(old, oldCam, name, url, notify) {
    const { page, cam } = await user(name, notify);
    await film(old, cam);
    await page.goto(url);
    await page.click('[data-action=join]');
    const outcome = (p, item) => p.locator(`.results li[data-item=${item}]`);
    await expect(outcome(page, 'identity')).toHaveAttribute('data-outcome', 'ok', { timeout: 60_000 });
    const done = (p) => p.locator('.steps li.now', { hasText: 'Done' });
    let scans = 1;
    const fast = await expect(done(old)).toBeVisible({ timeout: 20_000 }).then(() => true, () => false);
    if (!fast) {
      scans = 2;
      await film(page, oldCam);
      if (await old.locator('[data-sx=flip]').isVisible()) await old.click('[data-sx=flip]');
    }
    for (const p of [old, page]) await expect(done(p)).toBeVisible({ timeout: 60_000 });
    await old.click('[data-sx=done]');
    await page.click('[data-sx=done]');
    return { page, cam, scans };
  }
  return {
    user,
    film,
    link,
    close: async () => {
      for (const b of browsers) await b.close();
    },
  };
}
