// SPDX-License-Identifier: AGPL-3.0-only
// WebKit (Safari's engine): a WebKit user accepts an invite from a Chromium user and they talk.
// Runs where WebKit can (the Playwright container in CI); iOS Safari itself needs a device.
import { test, expect, chromium, webkit } from '@playwright/test';
import { serveDist, startHub } from './harness.mjs';
import { accept, createIdentity, invite, openConv, paste, sendText } from './steps.mjs';

let site, hub, browsers = [];
test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'wk');
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  hub?.stop();
  site?.close();
});

async function user(bt, url) {
  const b = await bt.launch();
  browsers.push(b);
  const page = await (await b.newContext()).newPage();
  page.on('pageerror', (e) => console.log('page error:', e.message));
  await createIdentity(page, url);
  return page;
}

test('WebKit joins and talks', async () => {
  test.skip(!(await webkit.launch().then((b) => (b.close(), true)).catch(() => false)), 'WebKit not runnable here');
  const alice = await user(chromium, site.url);
  await paste(alice, hub.pair());
  await alice.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
  const link = await invite(alice, 'Wes');
  const wes = await user(webkit, link);
  await accept(wes, 'Alice');
  await openConv(wes, 'Alice');
  await sendText(wes, 'hello from webkit');
  await openConv(alice, 'Wes');
  await expect(alice.locator('.msg', { hasText: 'hello from webkit' })).toBeVisible();
  await sendText(alice, 'hello back');
  await expect(wes.locator('.msg', { hasText: 'hello back' })).toBeVisible();
});
