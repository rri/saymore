// SPDX-License-Identifier: AGPL-3.0-only
// Linking and fetching between devices by camera, with no hub of their own (D32, D33).
//
// Each browser's camera is Chromium's fake capture device reading a Y4M file. The test fills that
// file with frames copied from the other browser's animated code, so the real path runs end to
// end: the fountain stream on a canvas, the camera, the WASM QR reader, the payload, the join and
// the direct WebRTC connection that follows the second fetch.
import { test, expect, chromium } from '@playwright/test';
import { cameras } from './camera.mjs';
import { serveDist, startHub, tempDir } from './harness.mjs';
import { answer, accept, createIdentity, home, invite, openConv, paste, sendText, settings } from './steps.mjs';

let site, hub, cams;

test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'bob');
  cams = cameras(tempDir('cam'));
});
test.afterAll(async () => {
  await cams?.close();
  hub?.stop();
  site?.close();
});
const user = (name) => cams.user(name);
const film = (page, cam) => cams.film(page, cam);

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
  await alice.locator('input[data-action=recovery-saved]').check();
  await alice.click('[data-action=confirm-recovery]');
  await expect(alice.locator('h1')).toHaveText('Link a new device');
  // SY1: step 1 names what each side does first: the old device shows its code...
  await expect(alice.locator('.steps li.now')).toHaveText('Scan this code using the other app’s camera');
  await expect(alice.locator('.steps li')).toHaveText(['Scan this code using the other app’s camera', 'Flip the card', 'Scan the other app’s code using this camera', 'Done']);

  // The new device asks nothing: it goes straight to its camera (step 1).
  const { page: alice2, cam: alice2Cam } = await user('alice2');
  await film(alice, alice2Cam);
  await alice2.goto(site.url);
  await alice2.click('[data-action=join]');
  // ...and the new one, on its camera, scans it.
  await expect(alice2.locator('.steps li').first()).toHaveText('Scan the other app’s code using this camera');
  const outcome = (page, item) => page.locator(`.results li[data-item=${item}]`);
  await expect(outcome(alice2, 'identity')).toHaveAttribute('data-outcome', 'ok', { timeout: 60_000 });
  for (const item of ['contacts', 'recent']) await expect(outcome(alice2, item)).toHaveAttribute('data-outcome', 'ok');
  // Without an own hub, the new device shows its own code (flipped by itself: steps one and two
  // struck, no Flip button); the old one flips to its camera.
  await expect(alice2.locator('.steps li.past')).toHaveText(['Scan the other app’s code using this camera', 'Flip the card']);
  await expect(alice2.locator('.steps li.now')).toHaveText('Scan this code using the other app’s camera');
  await expect(alice2.locator('[data-sx=flip]')).toHaveCount(0);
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
  await alice.locator('[data-action=suspend]').click();
  await answer(alice, 'Suspend');
  await expect(alice2.locator('.notice.alert')).toContainText('suspended', { timeout: 60_000 });
  // The suspension gave Alice's identity a new box key (D41): what she sends next is sealed
  // under a key the suspended device never got, and Bob still reads it.
  await openConv(alice, 'Bob');
  await sendText(alice, 'after the suspension');
  await expect(bob.locator('.msg', { hasText: 'after the suspension' })).toBeVisible({ timeout: 60_000 });
});
