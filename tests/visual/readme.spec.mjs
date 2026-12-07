// SPDX-License-Identifier: AGPL-3.0-only
// The README's phone screenshots: a short walk with realistic content, at 2x, in light and dark.
// Skipped unless asked for:
//   README_SHOTS=1 [FAKE_VIDEO=file.y4m] [PHOTO=file.jpg] npx playwright test -c tests/visual readme.spec.mjs
// Writes docs/screenshots/mobile-<screen>-<scheme>.png.
import { test, expect, chromium } from '@playwright/test';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { serveDist, startHub } from '../e2e/harness.mjs';
import { accept, home, openConv, paste, sendText } from '../e2e/steps.mjs';

test.skip(!process.env.README_SHOTS, 'README screenshots are made on request');

const OUT = join(import.meta.dirname, '../../docs/screenshots');
const VIEW = { width: 390, height: 844 };
let site, hub, scheme, browsers = [];

test.beforeAll(async ({}, info) => {
  scheme = info.project.name;
  mkdirSync(OUT, { recursive: true });
  site = await serveDist();
  hub = await startHub(site.url, `readme-${scheme}`);
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  hub?.stop();
  site?.close();
});

async function newUser() {
  const video = process.env.FAKE_VIDEO ? [`--use-file-for-fake-video-capture=${process.env.FAKE_VIDEO}`] : [];
  const b = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream', ...video] });
  browsers.push(b);
  const ctx = await b.newContext({ viewport: VIEW, deviceScaleFactor: 2, colorScheme: scheme, permissions: ['clipboard-read', 'clipboard-write'] });
  return ctx.newPage();
}

/// A screenshot without passing notices.
async function shot(page, name) {
  await page.waitForTimeout(400);
  await page.evaluate(() => {
    for (const t of document.querySelectorAll('.notice[data-transient]')) t.style.display = 'none';
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  });
  await page.screenshot({ path: join(OUT, `mobile-${name}-${scheme}.png`) });
}

async function create(page, name, url = site.url) {
  await page.goto(url);
  await page.click('[data-step=create]');
  await page.fill('#dname', name);
  await page.click('[data-action=create-setup]');
}

async function inviteLink(page, note) {
  await home(page);
  await page.click('[data-go=invite]');
  await page.fill('#note', note);
  await page.click('[data-action=make-invite]');
  await expect(page.locator('#invlink')).toBeVisible();
  return page.locator('#invlink').inputValue();
}

test('README screenshots', async () => {
  test.setTimeout(300_000);
  const alice = await newUser();
  await alice.goto(site.url);
  await expect(alice.locator('[data-step=create]')).toBeVisible();
  await shot(alice, 'welcome');

  await create(alice, 'Alice');
  await expect(alice.locator('.home-brand')).toBeVisible();
  await alice.click('[data-go=camera]');
  await alice.click('[data-go=paste]');
  await alice.fill('#pasted', hub.pair());
  await alice.click('[data-action=use-pasted]');
  await alice.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');

  // Bob and Carol accept Alice's invites.
  const people = {};
  for (const name of ['Bob', 'Carol']) {
    const link = await inviteLink(alice, name);
    const p = await newUser();
    await create(p, name, link);
    await expect(p.locator('h1')).toContainText('invited');
    await accept(p, 'Alice');
    await expect(p.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();
    people[name] = p;
  }
  const { Bob: bob, Carol: carol } = people;
  await home(alice);
  await expect(alice.locator('.conv-item', { hasText: 'Carol' })).toBeVisible();

  // A conversation.
  await openConv(bob, 'Alice');
  await sendText(bob, 'Are we still on for Saturday?');
  await openConv(alice, 'Bob');
  await expect(alice.locator('.msg', { hasText: 'Saturday' })).toBeVisible();
  await sendText(alice, 'Yes! Trailhead at 9?');
  await expect(bob.locator('.msg', { hasText: 'Trailhead' })).toBeVisible();
  await sendText(bob, 'Perfect. I’ll bring coffee ☕');
  await expect(alice.locator('.msg', { hasText: 'coffee' })).toBeVisible();
  if (process.env.PHOTO) {
    await alice.setInputFiles('#file', { name: 'ridge.jpg', mimeType: 'image/jpeg', buffer: readFileSync(process.env.PHOTO) });
    // C2: a photo shows inline once tapped (downloaded, decrypted and verified).
    await alice.locator('.msg button.file', { hasText: 'ridge.jpg' }).click();
    await expect(alice.locator('.msg img.att')).toBeVisible();
  }
  await sendText(alice, 'The view from last time 🏔️');
  await expect(bob.locator('.msg', { hasText: 'view from last time' })).toBeVisible();
  await openConv(alice, 'Bob');
  await expect(alice.locator('.msg', { hasText: 'Read' }).last()).toBeVisible({ timeout: 10_000 }).catch(() => {});
  await shot(alice, 'conversation');

  // A channel.
  await home(alice);
  await alice.click('[data-go=channel]');
  for (const n of ['Bob', 'Carol']) await alice.locator('label.row', { hasText: n }).locator('input').check();
  await alice.fill('#chname', 'Saturday hike');
  await alice.click('[data-action=make-channel]');
  await sendText(alice, 'Meeting at the north trailhead, 9am. Who’s driving?');
  await openConv(carol, 'Saturday hike');
  await expect(carol.locator('.msg', { hasText: 'north trailhead' })).toBeVisible();
  await sendText(carol, 'I can take two more 🚗');
  await openConv(bob, 'Saturday hike');
  await expect(bob.locator('.msg', { hasText: 'two more' })).toBeVisible();
  await sendText(bob, 'Count me in!');
  await expect(alice.locator('.msg', { hasText: 'Count me in' })).toBeVisible();
  await shot(alice, 'channel');

  await home(alice);
  await shot(alice, 'home');

  // A video call.
  await openConv(alice, 'Bob');
  await alice.click('[data-action=call][data-video="1"]');
  await expect(bob.locator('.notice.ring')).toBeVisible();
  await bob.click('[data-action=join-call]');
  await expect(alice.locator('.call-time')).toBeVisible({ timeout: 30_000 });
  await alice.waitForTimeout(3000);
  await shot(alice, 'call');
  // Hanging up ends it for both.
  await alice.click('[data-action=hangup]');
  await expect(bob.locator('.call')).toHaveCount(0, { timeout: 10_000 });

  // An invite, shown with the real address rather than the test server's.
  await inviteLink(alice, 'Dana');
  await alice.locator('#invlink').evaluate((el, url) => { el.value = el.value.replace(url, 'https://saymore.fyi'); }, site.url.replace(/\/$/, ''));
  await shot(alice, 'invite');

  await home(alice);
  await alice.click('[data-go=settings]');
  await shot(alice, 'options');
});
