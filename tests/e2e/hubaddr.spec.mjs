// SPDX-License-Identifier: AGPL-3.0-only
// A hub's address changes while every device is offline (D40): the hub hands its updated record
// to its contacts' hubs itself, and a contact's device learns it from its own hub and reaches
// the hub at its new address.
import { test, expect, chromium } from '@playwright/test';
import { globalIpv6, serveDist, startHub } from './harness.mjs';
import { accept, createIdentity, invite, openConv, paste } from './steps.mjs';

const [V6A, V6B] = globalIpv6();
let site, aliceHub, bobHub, browsers = [];

test.beforeAll(async () => {
  if (!V6B) return;
  site = await serveDist();
  aliceHub = await startHub(site.url, 'alice-addr', V6A);
  bobHub = await startHub(site.url, 'bob-addr', V6A);
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  aliceHub?.stop();
  bobHub?.stop();
  site?.close();
});

async function user() {
  const b = await chromium.launch();
  browsers.push(b);
  const ctx = await b.newContext();
  return { ctx, page: await ctx.newPage() };
}

async function withHub(page, hub) {
  await paste(page, hub.pair());
  await page.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
}

test('contacts learn a hub’s new address from their own hub', async () => {
  test.skip(!V6B, 'needs two global IPv6 addresses on this machine');
  const alice = await user();
  await createIdentity(alice.page, site.url, 'Alice');
  await withHub(alice.page, aliceHub);
  const bob = await user();
  await createIdentity(bob.page, site.url, 'Bob');
  await withHub(bob.page, bobHub);
  const link = await invite(alice.page, 'Bob');
  await paste(bob.page, link);
  await accept(bob.page, 'Alice');
  await openConv(bob.page, 'Alice');
  // Bob's device reaches both hubs.
  await expect(bob.page.locator('.bar-text .sub')).toHaveAttribute('title', /your hub, their hub/, { timeout: 60_000 });

  // Everyone goes offline; Alice's hub comes back at another address.
  await alice.page.close();
  await bob.page.close();
  await aliceHub.restart(V6B);
  await expect.poll(() => aliceHub.status()).toContain(V6B);

  // Bob comes back. Only Alice's hub could have told Bob's hub about the new address.
  const page = await bob.ctx.newPage();
  await page.goto(site.url);
  await openConv(page, 'Alice');
  await expect(page.locator('.bar-text .sub')).toHaveAttribute('title', /your hub, their hub/, { timeout: 60_000 });
});
