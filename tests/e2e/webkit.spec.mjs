// SPDX-License-Identifier: AGPL-3.0-only
// WebKit (Safari's engine): a WebKit user accepts an invite from a Chromium user and they talk.
// Runs where WebKit can (the Playwright container in CI); iOS Safari itself needs a device.
import { test, expect, chromium, webkit } from '@playwright/test';
import { serveDist, startHub } from './harness.mjs';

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
  await page.goto(url);
  await page.click('[data-step=create]');
  await page.fill('#pin1', '123456');
  await page.fill('#pin2', '123456');
  await page.click('[data-action=create-setup]');
  return page;
}

test('WebKit joins and talks', async () => {
  test.skip(!(await webkit.launch().then((b) => (b.close(), true)).catch(() => false)), 'WebKit not runnable here');
  const alice = await user(chromium, site.url);
  await expect(alice.locator('.side')).toBeVisible();
  await alice.click('[data-m=paste]');
  await alice.fill('#pasted', hub.pair());
  await alice.click('[data-action=use-pasted]');
  await alice.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
  await alice.click('[data-m=invite]');
  await alice.fill('#note', 'Wes');
  await alice.click('[data-action=make-invite]');
  const link = await alice.locator('#invlink').inputValue();
  await alice.click('[data-action=close-modal]');
  const wes = await user(webkit, link);
  await wes.fill('#cname', 'Alice');
  await wes.click('[data-action=accept-invite]');
  await wes.locator('.conv-item', { hasText: 'Alice' }).click();
  await wes.fill('#compose', 'hello from webkit');
  await wes.press('#compose', 'Enter');
  await alice.locator('.conv-item', { hasText: 'Wes' }).click();
  await expect(alice.locator('.msg', { hasText: 'hello from webkit' })).toBeVisible();
  await alice.fill('#compose', 'hello back');
  await alice.press('#compose', 'Enter');
  await expect(wes.locator('.msg', { hasText: 'hello back' })).toBeVisible();
});
