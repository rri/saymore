// SPDX-License-Identifier: AGPL-3.0-only
// The device lock (D37) closes a running app after a minute out of view, not before, and the
// device's unlock opens it again where it was. Chromium's virtual authenticator stands in for
// Face ID (a platform authenticator with PRF).
import { test, expect, chromium } from '@playwright/test';
import { serveDist } from './harness.mjs';
import { createIdentity } from './steps.mjs';

let site, browser;
test.beforeAll(async () => {
  site = await serveDist();
  browser = await chromium.launch();
});
test.afterAll(async () => {
  await browser?.close();
  site?.close();
});

/// Hides the page for `ms` (as the system does when another app comes forward), then shows it.
async function away(page, ms) {
  await page.evaluate((ms) => {
    let state = 'hidden';
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state });
    document.dispatchEvent(new Event('visibilitychange'));
    // Time passes: the clock moves on by `ms` from here.
    const real = Date.now.bind(Date);
    const ahead = (globalThis.__ahead = (globalThis.__ahead ?? 0) + ms);
    Date.now = () => real() + ahead;
    state = 'visible';
    document.dispatchEvent(new Event('visibilitychange'));
  }, ms);
}

test('the device lock closes the app after a minute in the background', async () => {
  const page = await (await browser.newContext()).newPage();
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  await createIdentity(page, site.url, 'Alice');
  await page.click('[data-go=settings]');
  await page.click('[data-go=security]');
  await page.locator('input[data-action=device-lock]').check();
  await expect(page.locator('input[data-action=device-lock]')).toBeChecked();

  await away(page, 30_000);
  await expect(page.locator('h1')).toHaveText('Security');

  await away(page, 61_000);
  await expect(page.locator('h1')).toHaveText('saymore is locked');
  await expect(page.locator('#app')).not.toContainText('Alice');
  await page.click('[data-action=unlock]');
  await expect(page.locator('h1')).toHaveText('Security');
});
