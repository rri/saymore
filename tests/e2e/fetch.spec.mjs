// SPDX-License-Identifier: AGPL-3.0-only
// Linking and fetching between devices by camera, with no hub of their own (D32, D33).
//
// Each browser's camera is Chromium's fake capture device reading a Y4M file. The test fills that
// file with frames copied from the other browser's animated code, so the real path runs end to
// end: the fountain stream on a canvas, the camera, the WASM QR reader, the payload, the join and
// the direct WebRTC connection that follows the second fetch.
import { test, expect, chromium } from '@playwright/test';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { serveDist, startHub, tempDir } from './harness.mjs';
import { accept, createIdentity, home, invite, openConv, paste, sendText, settings } from './steps.mjs';

const SIDE = 360;
let site, hub, dir, browsers = [];

test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'bob');
  dir = tempDir('cam');
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  hub?.stop();
  site?.close();
});

/// A Y4M video (4:2:0) of grayscale frames.
function writeY4m(path, frames) {
  const parts = [Buffer.from(`YUV4MPEG2 W${SIDE} H${SIDE} F10:1 Ip A1:1 C420jpeg\n`)];
  const chroma = Buffer.alloc((SIDE / 2) * (SIDE / 2) * 2, 128);
  for (const f of frames) parts.push(Buffer.from('FRAME\n'), Buffer.from(f), chroma);
  writeFileSync(path, Buffer.concat(parts));
}

/// A browser whose camera plays `cam` (a white frame until the test writes one).
async function user(name) {
  const cam = join(dir, `${name}.y4m`);
  writeY4m(cam, [new Uint8Array(SIDE * SIDE).fill(255)]);
  const b = await chromium.launch({
    args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream', `--use-file-for-fake-video-capture=${cam}`, '--disable-features=WebRtcHideLocalIpsWithMdns'],
  });
  browsers.push(b);
  const page = await (await b.newContext({ viewport: { width: 420, height: 860 } })).newPage();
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

test('link a device by camera, fetch back, connect directly, suspend', async () => {
  test.setTimeout(420_000);
  // Bob has a hub; Alice has none, and accepts Bob's invite.
  const { page: bob } = await user('bob');
  await createIdentity(bob, site.url, 'Bob');
  await paste(bob, hub.pair());
  await bob.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
  const link = await invite(bob, 'Alice');

  const { page: alice, cam: aliceCam } = await user('alice');
  await createIdentity(alice, link, 'Alice');
  await accept(alice, 'Bob');
  await openConv(alice, 'Bob');
  await sendText(alice, 'before the second device');
  await expect(bob.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();

  // Alice links a second device: a recovery code first (D14), then the link code.
  await settings(alice, 'devices');
  await alice.click('[data-action=link-device]');
  const code = (await alice.locator('.code').textContent()).trim();
  await alice.fill('#rconfirm', code);
  await alice.click('[data-action=confirm-recovery]');
  await expect(alice.locator('h1')).toHaveText('Link a new device');
  // SY1: step 1 names what each side does first: the old device shows its code...
  await expect(alice.locator('.steps li.now')).toHaveText('Scan this code using the app');

  // The new device asks nothing: it goes straight to its camera (step 1).
  const { page: alice2, cam: alice2Cam } = await user('alice2');
  await film(alice, alice2Cam);
  await alice2.goto(site.url);
  await alice2.click('[data-action=join]');
  // ...and the new one, on its camera, scans it.
  await expect(alice2.locator('.steps li').first()).toHaveText('Scan the code on your other device');
  const outcome = (page, item) => page.locator(`.results li[data-item=${item}]`);
  await expect(outcome(alice2, 'identity')).toHaveAttribute('data-outcome', 'ok', { timeout: 60_000 });
  for (const item of ['contacts', 'recent']) await expect(outcome(alice2, item)).toHaveAttribute('data-outcome', 'ok');
  // Step 2: the new device now shows its own code; the old one flips to its camera.
  await expect(alice2.locator('.steps li.now')).toContainText('Flip the card');
  await film(alice2, aliceCam);
  await alice.click('[data-sx=flip]');
  // Both have fetched; the direct connection carries the rest, both ways.
  for (const page of [alice, alice2]) {
    await expect(page.locator('.steps li.now')).toHaveText('Done', { timeout: 60_000 });
    for (const item of ['identity', 'contacts', 'recent', 'older', 'attachments']) await expect(outcome(page, item)).toHaveAttribute('data-outcome', 'ok', { timeout: 60_000 });
  }
  await alice.click('[data-sx=done]');
  await alice2.click('[data-sx=done]');
  // The new device took the display name from the old one.
  await settings(alice2, 'profile');
  await expect(alice2.locator('#dname')).toHaveValue('Alice');

  // The new device has the conversation, and Bob's hub serves it.
  await openConv(alice2, 'Bob');
  await expect(alice2.locator('.msg', { hasText: 'before the second device' })).toBeVisible();
  await sendText(alice2, 'from the second device');
  await openConv(bob, 'Alice');
  await expect(bob.locator('.msg', { hasText: 'from the second device' })).toBeVisible({ timeout: 60_000 });
  await openConv(alice, 'Bob');
  await expect(alice.locator('.msg', { hasText: 'from the second device' })).toBeVisible({ timeout: 60_000 });

  // Both devices are listed by name; Alice suspends the second one, and Bob's hub stops serving it.
  await settings(alice, 'devices');
  await expect(alice.locator('.bullets li')).toHaveCount(2);
  await expect(alice.locator('.bullets li', { hasText: 'this device' })).toContainText('Chrome on Linux');
  alice.once('dialog', (d) => d.accept());
  await alice.locator('[data-action=suspend]').click();
  await expect(alice2.locator('.banner.danger')).toContainText('suspended', { timeout: 60_000 });
  // The suspension gave Alice's identity a new box key (D41): what she sends next is sealed
  // under a key the suspended device never got, and Bob still reads it.
  await openConv(alice, 'Bob');
  await sendText(alice, 'after the suspension');
  await expect(bob.locator('.msg', { hasText: 'after the suspension' })).toBeVisible({ timeout: 60_000 });
});
