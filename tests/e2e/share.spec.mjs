// SPDX-License-Identifier: AGPL-3.0-only
// Shared hubs (D42) and end-to-end encryption (D41): Bob has a hub and lets Alice use it.
// Alice, who has none, then invites Carol, who has none either; they talk through Bob's hub,
// which stores only ciphertext. When Bob stops sharing, Alice's identity drops the hub.
import { test, expect, chromium } from '@playwright/test';
import { serveDist, startHub } from './harness.mjs';
import { accept, createIdentity, home, invite, openConv, paste, sendText, settings } from './steps.mjs';

let site, hub, browsers = [];

test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'bob');
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  hub?.stop();
  site?.close();
});

async function newUser(name) {
  const b = await chromium.launch();
  browsers.push(b);
  const page = await (await b.newContext()).newPage();
  page.on('pageerror', (e) => console.log(`[${name}] page error:`, e.message));
  return page;
}

async function contactPage(page, name) {
  await openConv(page, name);
  await page.click('[data-go=info]');
}

test('a contact shares a hub; two people without hubs talk through it', async () => {
  test.setTimeout(300_000);
  const bob = await newUser('bob');
  await createIdentity(bob, site.url, 'Bob');
  await paste(bob, hub.pair());
  await bob.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
  // Shared by hand, later, here (the invite's own sharing is the next test).
  const link = await invite(bob, 'Alice', { share: false });

  const alice = await newUser('alice');
  await createIdentity(alice, link, 'Alice');
  await accept(alice, 'Bob');
  await expect(alice.locator('.conv-item', { hasText: 'Bob' })).toBeVisible();
  await openConv(alice, 'Bob');
  await sendText(alice, 'hello Bob');
  await expect(bob.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();

  // Alice has no hub: her Hubs page says what a hub is.
  await settings(alice, 'hubs');
  await expect(alice.locator('main')).toContainText('You don’t have a hub installed.');

  // Bob lets Alice use his hub; her identity adds it, and it's the hub she uses.
  await contactPage(bob, 'Alice');
  await bob.check('[data-action=share-hub]');
  await expect(bob.locator('[data-action=share-hub]')).toBeChecked();
  await settings(alice, 'hubs');
  await expect(alice.locator('.hub')).toContainText('Shared by Bob', { timeout: 60_000 });
  await expect(alice.locator('.hub')).toContainText('in use', { timeout: 60_000 });

  // Switched off, then on again: the hub returns (a removed hub key may come back, D42).
  await alice.uncheck('[data-action=use-hub]');
  await expect(alice.locator('.hub')).toContainText('not used', { timeout: 30_000 });
  await alice.check('[data-action=use-hub]');
  await expect(alice.locator('.hub')).toContainText('in use', { timeout: 60_000 });
  await expect(alice.locator('.notice.alert')).toHaveCount(0);

  // Alice now invites Carol, who has no hub: the invite carries Bob's hub.
  const carolLink = await invite(alice, 'Carol');
  const carol = await newUser('carol');
  await createIdentity(carol, carolLink, 'Carol');
  await accept(carol, 'Alice');
  await expect(carol.locator('.conv-item', { hasText: 'Alice' })).toBeVisible({ timeout: 60_000 });
  await openConv(carol, 'Alice');
  await sendText(carol, 'hi Alice, through Bob’s hub');
  await openConv(alice, 'Carol');
  await expect(alice.locator('.msg', { hasText: 'through Bob’s hub' })).toBeVisible({ timeout: 60_000 });
  await sendText(alice, 'hi Carol');
  await expect(carol.locator('.msg', { hasText: 'hi Carol' })).toBeVisible({ timeout: 60_000 });

  // Bob stops sharing: Alice's identity drops his hub; it's offered no more.
  await contactPage(bob, 'Alice');
  await bob.uncheck('[data-action=share-hub]');
  await settings(alice, 'hubs');
  await expect(alice.locator('main')).toContainText('You don’t have a hub installed.', { timeout: 60_000 });
  // With no hub between them, sending to Carol shows what's missing.
  await openConv(alice, 'Carol');
  await sendText(alice, 'nobody carries this');
  await expect(alice.locator('h1')).toHaveText('Hubs');
  await home(alice);
});

test('an invite shares the inviter’s hub by default: the new contact can use it at once', async () => {
  test.setTimeout(180_000);
  const owner = await newUser('dora');
  await createIdentity(owner, site.url, 'Dora');
  await paste(owner, hub.pair(true));
  await owner.click('[data-action=pair]');
  await expect(owner.locator('.notice', { hasText: 'Your hub has been paired with your identity.' })).toBeVisible();
  await owner.click('[data-go=invite]');
  await expect(owner.locator('input[data-action=invite-share]')).toBeChecked();
  const link = await invite(owner, 'Erin');
  const erin = await newUser('erin');
  await createIdentity(erin, link, 'Erin');
  await accept(erin, 'Dora');
  await settings(erin, 'hubs');
  await expect(erin.locator('.hub')).toContainText('Shared by Dora', { timeout: 60_000 });
  await expect(erin.locator('.hub')).toContainText('in use', { timeout: 60_000 });
});
