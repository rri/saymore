// SPDX-License-Identifier: AGPL-3.0-only
// A hub paired with one identity is paired with another (that identity erased, or the hub handed
// over): `saymore-hub pair` unpairs it once confirmed, and the new identity pairs with it.
import { test, expect, chromium } from '@playwright/test';
import { serveDist, startHub } from './harness.mjs';
import { createIdentity, paste } from './steps.mjs';

let site, hub, browser;
test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'repair');
  browser = await chromium.launch();
});
test.afterAll(async () => {
  await browser?.close();
  hub?.stop();
  site?.close();
});

const owner = () => hub.status().match(/owner pool\s+([0-9a-f]{64})/)?.[1];

async function pairWith(link, name) {
  const page = await (await browser.newContext()).newPage();
  await createIdentity(page, site.url, name);
  await paste(page, link);
  await page.click('[data-action=pair]');
  return page;
}

test('a paired hub is unpaired, once confirmed, and paired with a new identity', async () => {
  await pairWith(hub.pair(), 'Alice');
  await expect.poll(owner).toBeTruthy();
  const first = owner();

  // Without a terminal to confirm on, it asks for --yes and changes nothing.
  let err = '';
  try {
    hub.pairRaw();
  } catch (e) {
    err = e.stderr.toString() + e.stdout.toString();
  }
  expect(err).toContain('paired with another identity');
  expect(err).toContain('--yes');
  expect(owner()).toBe(first);

  await pairWith(hub.pair(true), 'Bob');
  await expect.poll(owner).toBeTruthy();
  await expect.poll(owner).not.toBe(first);
});
