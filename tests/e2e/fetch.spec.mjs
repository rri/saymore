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
  const page = await (await b.newContext({ viewport: { width: 1000, height: 860 } })).newPage();
  page.on('pageerror', (e) => console.log(`[${name}] page error:`, e.message));
  return { page, cam };
}

/// Copies the animated code on `page` into `cam`: about two passes of its frame stream, each
/// frame held for three camera frames.
async function film(page, cam) {
  await expect(page.locator('#fx-code')).toBeVisible();
  const frames = await page.evaluate(async (side) => {
    const src = document.getElementById('fx-code');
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
      const y = new Array(side * side);
      for (let i = 0; i < y.length; i++) y[i] = rgba[i * 4];
      const key = y.filter((_, i) => i % 7 === 0).join('');
      if (key !== last) {
        out.push(y);
        last = key;
      }
      await new Promise((r) => setTimeout(r, 40));
    }
    return out;
  }, SIDE);
  expect(frames.length).toBeGreaterThan(1);
  writeY4m(cam, frames.flatMap((f) => [f, f, f]));
}

async function setUp(page, name, how) {
  await page.goto(site.url);
  await page.click(`[data-step=${how}]`);
  await page.fill('#dname', name);
  await page.click(`[data-action=${how}-setup]`);
}

async function openConv(page, title) {
  await page.locator('.conv-item').filter({ has: page.locator('.ci-title', { hasText: new RegExp(`^${title}$`) }) }).click();
}

async function sendText(page, text) {
  await page.fill('#compose', text);
  await page.press('#compose', 'Enter');
}

test('link a device by camera, fetch back, connect directly, suspend', async () => {
  test.setTimeout(420_000);
  // Bob has a hub; Alice has none, and accepts Bob's invite.
  const { page: bob } = await user('bob');
  await setUp(bob, 'Bob', 'create');
  await bob.click('[data-m=paste]');
  await bob.fill('#pasted', hub.pair());
  await bob.click('[data-action=use-pasted]');
  await bob.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
  await bob.click('.side [data-m=invite]');
  await bob.fill('#note', 'Alice');
  await bob.click('[data-action=make-invite]');
  const link = await bob.locator('#invlink').inputValue();
  await bob.click('[data-action=close-modal]');

  const { page: alice, cam: aliceCam } = await user('alice');
  await alice.goto(link);
  await alice.click('[data-step=create]');
  await alice.fill('#dname', 'Alice');
  await alice.click('[data-action=create-setup]');
  await alice.fill('#cname', 'Bob');
  await alice.click('[data-action=accept-invite]');
  await openConv(alice, 'Bob');
  await sendText(alice, 'before the second device');
  await expect(bob.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();

  // Alice links a second device: a recovery code first (D14), then the link code.
  await alice.click('.side [data-m=settings]');
  await alice.click('.modal [data-m=devices]');
  await alice.click('[data-action=link-device]');
  const code = (await alice.locator('.code').textContent()).trim();
  await alice.fill('#rconfirm', code);
  await alice.click('[data-action=confirm-recovery]');
  await expect(alice.locator('.fx h2')).toHaveText('Link a new device');

  const { page: alice2, cam: alice2Cam } = await user('alice2');
  await film(alice, alice2Cam);
  await setUp(alice2, 'Alice', 'join');
  await expect(alice2.locator('.fx h2')).toHaveText('Fetched', { timeout: 60_000 });
  const row = (page, item) => page.locator('.results tr', { hasText: item });
  for (const item of ['Identity', 'Contacts', 'Recent conversations']) await expect(row(alice2, item).locator('td').first()).toContainText('✓');

  // The new device fetches back to the old one; that completes a direct connection, over which
  // both fetch everything.
  await alice2.click('[data-fx=show]');
  await film(alice2, aliceCam);
  await alice.click('[data-fx=scan]');
  await expect(alice.locator('.fx h2')).toHaveText('Fetched', { timeout: 60_000 });
  for (const page of [alice, alice2]) {
    for (const item of ['Identity', 'Contacts', 'Recent conversations', 'Older conversations', 'Attachments']) {
      await expect(row(page, item).locator('td').nth(0)).toContainText('✓', { timeout: 60_000 });
      await expect(row(page, item).locator('td').nth(1)).toContainText('✓');
    }
  }
  await alice.click('[data-fx=close]');
  await alice2.click('[data-fx=close]');

  // The new device has the conversation, and Bob's hub serves it.
  await openConv(alice2, 'Bob');
  await expect(alice2.locator('.msg', { hasText: 'before the second device' })).toBeVisible();
  await sendText(alice2, 'from the second device');
  await openConv(bob, 'Alice');
  await expect(bob.locator('.msg', { hasText: 'from the second device' })).toBeVisible({ timeout: 60_000 });
  await expect(alice.locator('.msg', { hasText: 'from the second device' })).toBeVisible({ timeout: 60_000 });

  // Both devices are listed; Alice suspends the second one, and Bob's hub stops serving it.
  await alice.click('.side [data-m=settings]');
  await alice.click('.modal [data-m=devices]');
  await expect(alice.locator('.modal .members li')).toHaveCount(2);
  alice.once('dialog', (d) => d.accept());
  await alice.locator('[data-action=suspend]').click();
  await expect(alice2.locator('.banner.danger')).toContainText('suspended', { timeout: 60_000 });
});
