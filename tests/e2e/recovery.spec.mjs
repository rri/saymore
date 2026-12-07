// SPDX-License-Identifier: AGPL-3.0-only
// Changing the recovery code with two devices (D14, round 7): the change waits for the other
// device's approval (the old code works until then) and every device hears how it ended;
// rejected, the change is dropped and the old code stays.
import { test, expect } from '@playwright/test';
import { cameras } from './camera.mjs';
import { serveDist, startHub, tempDir } from './harness.mjs';
import { createIdentity, paste, settings } from './steps.mjs';

let site, hub, cams;
test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'alice-rec');
  cams = cameras(tempDir('cam'));
});
test.afterAll(async () => {
  await cams?.close();
  hub?.stop();
  site?.close();
});

/// Opens a new recovery code on `page` and confirms it as saved.
async function newCode(page, button) {
  await settings(page, 'security');
  await page.click('[data-action=recovery]');
  await expect(page.locator('[data-action=confirm-recovery]')).toHaveText(button);
  await page.locator('input[data-action=recovery-saved]').check();
  await page.click('[data-action=confirm-recovery]');
}

const status = (page) => page.locator('p.row', { hasText: 'Recovery code' }).locator('b');
const voteNotice = (page) => page.locator('.notice', { hasText: 'A new recovery code was set on another device' });

test('a recovery code change waits for the other device, which approves or rejects it', async () => {
  test.setTimeout(300_000);
  const { page: alice, cam: aliceCam } = await cams.user('alice');
  await createIdentity(alice, site.url, 'Alice');
  await paste(alice, hub.pair());
  await alice.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
  // The device has the hub in its own log before it changes anything else.
  await expect(alice.locator('.notice', { hasText: 'Your hub has been paired with your identity.' })).toBeVisible();

  // The only device: Save, in effect at once; then a second device.
  await settings(alice, 'devices');
  await alice.click('[data-action=link-device]');
  await expect(alice.locator('[data-action=confirm-recovery]')).toHaveText('Save');
  await alice.locator('input[data-action=recovery-saved]').check();
  await alice.click('[data-action=confirm-recovery]');
  const { page: alice2, scans } = await cams.link(alice, aliceCam, 'alice2', site.url, { origin: site.url.replace(/\/$/, '') });
  // SY1: with an own hub online, one scan links the device (the hub carries the rest).
  expect(scans).toBe(1);
  // W1: linking asked for notifications, and once joined they switched on by themselves.
  await settings(alice2, 'notifications');
  await expect(alice2.locator('input[data-action=push-toggle]')).toBeChecked({ timeout: 20_000 });
  for (const [n, p] of [['a1', alice], ['a2', alice2]]) p.on('console', (m) => m.text().startsWith('DBG') && console.log(n, m.text()));

  // Approved: Update, the note, "pending 1 approval", then the other device's notice.
  await settings(alice, 'security');
  await alice.click('[data-action=recovery]');
  await expect(alice.locator('.actions')).toContainText('At least 1 of your other devices must approve this change within 1 hour.');
  await alice.locator('input[data-action=recovery-saved]').check();
  await alice.click('[data-action=confirm-recovery]');
  await expect(status(alice)).toHaveText('pending 1 approval');
  await expect(voteNotice(alice2)).toContainText('“Chrome on Linux”, approve this change?', { timeout: 30_000 });
  await voteNotice(alice2).locator('[data-action=recovery-vote][data-v="1"]').click();
  await expect(alice.locator('.notice', { hasText: 'Your new recovery code is now in effect.' })).toBeVisible({ timeout: 30_000 });
  await expect(status(alice)).toHaveText('set');
  await expect(alice2.locator('.notice', { hasText: 'is now in effect' })).toBeVisible({ timeout: 30_000 });
  await expect(voteNotice(alice2)).toHaveCount(0);

  // Rejected: proposed on the second device, rejected on the first; both hear of it.
  await newCode(alice2, 'Update');
  await expect(voteNotice(alice)).toBeVisible({ timeout: 30_000 });
  await voteNotice(alice).locator('[data-action=recovery-vote][data-v="0"]').click();
  await expect(alice2.locator('.notice.alert', { hasText: 'Your other devices rejected the new recovery code. The old code still works.' })).toBeVisible({ timeout: 30_000 });
  await expect(alice.locator('.notice.alert', { hasText: 'was rejected. The old code still works.' })).toBeVisible({ timeout: 30_000 });
  await settings(alice2, 'security');
  await expect(status(alice2)).toHaveText('set');

  // Once decided, the hub no longer offers the change: a reconnecting device isn't asked again.
  await alice.reload();
  await expect(alice.locator('.home-brand')).toBeVisible();
  await alice.waitForTimeout(3000);
  await expect(voteNotice(alice)).toHaveCount(0);
});
