// SPDX-License-Identifier: AGPL-3.0-only
// The service worker installs only a release whose files match the signed manifest (D19), and
// then serves the app offline.
import { test, expect, chromium } from '@playwright/test';
import { cpSync, mkdtempSync, appendFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { serveDist } from './harness.mjs';

const ROOT = new URL('../../', import.meta.url).pathname;

test('a signed release installs and works offline; a tampered one does not install', async () => {
  const b = await chromium.launch();
  try {
    const site = await serveDist();
    const ctx = await b.newContext();
    const page = await ctx.newPage();
    await page.goto(site.url);
    await expect.poll(() => page.evaluate(async () => (await navigator.serviceWorker.getRegistration())?.active?.state), { timeout: 20_000 }).toBe('activated');
    site.close();
    await ctx.setOffline(true);
    await page.reload();
    await expect(page.locator('h1')).toContainText('Welcome to saymore');
    await ctx.close();

    // The same release with one byte of app.js changed: the manifest no longer matches.
    const bad = mkdtempSync(join(tmpdir(), 'saymore-tampered-'));
    cpSync(join(ROOT, 'dist'), bad, { recursive: true });
    appendFileSync(join(bad, 'app.js'), '\n');
    const site2 = await serveDist(bad);
    const ctx2 = await b.newContext();
    const page2 = await ctx2.newPage();
    const errors = [];
    page2.on('console', (m) => errors.push(m.text()));
    await page2.goto(site2.url);
    await page2.waitForTimeout(4000);
    const state = await page2.evaluate(async () => (await navigator.serviceWorker.getRegistration())?.active?.state ?? 'none');
    expect(state).toBe('none');
    site2.close();
    await ctx2.close();
  } finally {
    await b.close();
  }
});
