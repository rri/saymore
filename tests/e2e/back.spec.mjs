// SPDX-License-Identifier: AGPL-3.0-only
// The system Back and Forward (the browser's, Android's, iOS's edge swipes) move between the
// app's screens (UX P4): Back does what the screen's own Back does, Forward reopens what Back
// left; through setting up, linking, and the screens of a set-up identity.
import { test, expect, chromium, firefox, webkit } from '@playwright/test';
import { serveDist } from './harness.mjs';

let site;
const browsers = [];
test.beforeAll(async () => {
  site = await serveDist();
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  site?.close();
});

const launch = {
  chromium: () => chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'] }),
  firefox: () => firefox.launch({ firefoxUserPrefs: { 'media.navigator.streams.fake': true, 'media.navigator.permission.disabled': true } }),
  webkit: () => webkit.launch(),
};

const depth = (page) => page.evaluate(() => history.state?.saymoreDepth ?? 0);

for (const [name, start] of Object.entries(launch))
test(`the system Back and Forward move between screens (${name})`, async () => {
  const browser = await start().catch((e) => (name === 'webkit' ? null : Promise.reject(e)));
  test.skip(!browser, 'WebKit not runnable here');
  browsers.push(browser);
  const page = await (await browser.newContext()).newPage();
  await page.goto(site.url);
  const welcome = page.locator('[data-step=create]');
  await expect(welcome).toBeVisible();
  expect(await depth(page)).toBe(0);

  // Setting up: back to the welcome.
  await welcome.click();
  await expect(page.locator('#dname')).toBeVisible();
  await page.goBack();
  await expect(welcome).toBeVisible();
  // Back from the browser's context menu: the right button goes down on the page, but the
  // menu takes its release. The screen must still change.
  await welcome.click();
  await page.mouse.move(100, 400);
  await page.mouse.down({ button: 'right' });
  await page.dispatchEvent('#app', 'contextmenu');
  await page.goBack();
  await expect(welcome).toBeVisible();
  await page.mouse.up({ button: 'right' });
  await welcome.click();
  await expect(page.locator('#dname')).toBeVisible();
  await page.goBack();
  await expect(welcome).toBeVisible();
  // Forward reopens it, and Back leaves it again.
  await page.goForward();
  await expect(page.locator('#dname')).toBeVisible();
  await page.goBack();
  await expect(welcome).toBeVisible();

  // Linking this device: back cancels it.
  await page.click('[data-action=join]');
  await expect(page.locator('h1')).toHaveText('Link this device');
  await page.goBack();
  await expect(welcome).toBeVisible();
  await page.goForward();
  await expect(page.locator('h1')).toHaveText('Link this device');
  await page.goBack();
  await expect(welcome).toBeVisible();
  await expect.poll(() => depth(page)).toBe(0);

  // A set-up identity: Options → Profile, then back twice to the conversations.
  await welcome.click();
  await page.fill('#dname', 'Alice');
  await page.click('[data-action=create-setup]');
  await expect(page.locator('.home-brand')).toBeVisible();
  await page.click('[data-go=settings]');
  await page.click('[data-go=profile]');
  await expect(page.locator('#dname')).toBeVisible();
  await page.goBack();
  await expect(page.locator('h1')).toHaveText('Options');
  await page.goBack();
  await expect(page.locator('.home-brand')).toBeVisible();
  await expect.poll(() => depth(page)).toBe(0);
  // Forward reopens both, one at a time.
  await page.goForward();
  await expect(page.locator('h1')).toHaveText('Options');
  await page.goForward();
  await expect(page.locator('#dname')).toBeVisible();
  await expect.poll(() => depth(page)).toBe(2);
  // Opening another screen forgets what Forward could reopen.
  await page.goBack();
  await expect(page.locator('h1')).toHaveText('Options');
  await page.click('[data-go=security]');
  await expect(page.locator('h1')).toHaveText('Security');
  await page.goForward();
  await page.waitForTimeout(300);
  await expect(page.locator('h1')).toHaveText('Security');
  await page.goBack();
  await page.goBack();
  await expect(page.locator('.home-brand')).toBeVisible();
  await expect.poll(() => depth(page)).toBe(0);

  // The screen's own Back takes its entry too, and Forward reopens what it left.
  await page.click('[data-go=settings]');
  await expect.poll(() => depth(page)).toBe(1);
  await page.click('[data-action=back]');
  await expect(page.locator('.home-brand')).toBeVisible();
  await expect.poll(() => depth(page)).toBe(0);
  await page.goForward();
  await expect(page.locator('h1')).toHaveText('Options');
});
