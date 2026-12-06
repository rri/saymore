// SPDX-License-Identifier: AGPL-3.0-only
// The system Back (the browser's, Android's, iOS's edge swipe) does what the screen's own Back
// does (UX P4): through setting up, linking, and the screens of a set-up identity.
import { test, expect, chromium } from '@playwright/test';
import { serveDist } from './harness.mjs';

let site, browser;
test.beforeAll(async () => {
  site = await serveDist();
  browser = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'] });
});
test.afterAll(async () => {
  await browser?.close();
  site?.close();
});

const hasEntry = (page) => page.evaluate(() => !!history.state?.saymoreBack);

test('the system Back goes back a screen, as the screen’s Back does', async () => {
  const page = await (await browser.newContext()).newPage();
  await page.goto(site.url);
  const welcome = page.locator('[data-step=create]');
  await expect(welcome).toBeVisible();
  expect(await hasEntry(page)).toBe(false);

  // Setting up: back to the welcome.
  await welcome.click();
  await expect(page.locator('#dname')).toBeVisible();
  await page.goBack();
  await expect(welcome).toBeVisible();
  // Forward opens nothing.
  await page.goForward();
  await page.waitForTimeout(300);
  await expect(welcome).toBeVisible();

  // Linking this device: back cancels it.
  await page.click('[data-action=join]');
  await expect(page.locator('h1')).toHaveText('Link this device');
  await page.goBack();
  await expect(welcome).toBeVisible();
  await expect.poll(() => hasEntry(page)).toBe(false);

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
  await expect.poll(() => hasEntry(page)).toBe(false);

  // The screen's own Back leaves no entry behind: the system Back then has nothing in the app.
  await page.click('[data-go=settings]');
  await expect.poll(() => hasEntry(page)).toBe(true);
  await page.click('[data-action=back]');
  await expect(page.locator('.home-brand')).toBeVisible();
  await expect.poll(() => hasEntry(page)).toBe(false);
});
