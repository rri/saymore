// SPDX-License-Identifier: AGPL-3.0-only
// Visual inspection: walks a local instance through its screens and states and saves a
// screenshot of each, at phone size, in light and dark. Run with:
//   SHOTS=dir npx playwright test -c tests/e2e ../visual/states.spec.mjs
// Each shot is also checked for layout faults: nothing wider than the screen, no text cut off
// in buttons, every button at least the touch size, no text field small enough for iOS to zoom.
import { test, expect, chromium } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { serveDist, startHub } from '../e2e/harness.mjs';
import { accept, createIdentity, home, invite, openConv, paste, sendText, settings } from '../e2e/steps.mjs';

const OUT = process.env.SHOTS ?? 'test-results/shots';
let SCHEME = 'light';
const VIEW = { width: 390, height: 844 };
let site, hub, browsers = [];
const faults = [];

test.beforeAll(async ({}, info) => {
  SCHEME = info.project.name;
  mkdirSync(join(OUT, SCHEME), { recursive: true });
  site = await serveDist();
  hub = await startHub(site.url, 'visual');
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  hub?.stop();
  site?.close();
});

async function newUser(name, opts = {}) {
  const b = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'] });
  browsers.push(b);
  const ctx = await b.newContext({ viewport: VIEW, colorScheme: SCHEME, permissions: ['clipboard-read', 'clipboard-write'], ...opts });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => faults.push(`[${name}] page error: ${e.message}`));
  return page;
}

/// Saves a screenshot and checks the layout.
async function shot(page, name) {
  await page.waitForTimeout(250);
  await page.screenshot({ path: join(OUT, SCHEME, `${name}.png`) });
  const found = await page.evaluate(({ w }) => {
    const out = [];
    for (const el of document.querySelectorAll('#app *')) {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const cs = getComputedStyle(el);
      if (cs.visibility === 'hidden') continue;
      if (r.right > w + 1 || r.left < -1) out.push(`overflows the screen: <${el.tagName.toLowerCase()} class="${el.className}"> ${Math.round(r.left)}–${Math.round(r.right)}`);
      if ((el.tagName === 'BUTTON' || el.classList.contains('button')) && !el.closest('.msg')) {
        if (r.height < 44 && !el.classList.contains('icon')) out.push(`small button "${el.textContent.trim().slice(0, 30)}": ${Math.round(r.height)}px tall`);
        if (el.scrollWidth > el.clientWidth + 1) out.push(`text cut off in button "${el.textContent.trim().slice(0, 30)}"`);
      }
    }
    // iOS zooms in on a text field under 16px when it gets focus.
    for (const el of document.querySelectorAll('#app input:not([type=checkbox]), #app textarea, #app select')) {
      if (parseFloat(getComputedStyle(el).fontSize) < 16) out.push(`text field under 16px: #${el.id} ${getComputedStyle(el).fontSize}`);
    }
    // The bar holds at most two lines (a title, a status).
    for (const bar of document.querySelectorAll('#app .bar')) if (bar.getBoundingClientRect().height > 72) out.push(`bar taller than two lines: ${Math.round(bar.getBoundingClientRect().height)}px`);
    if (document.documentElement.scrollWidth > w + 1) out.push(`page scrolls sideways (${document.documentElement.scrollWidth}px)`);
    // P9: every piece of text against its effective background (opaque ancestors).
    const rgb = (c) => (c.match(/[\d.]+/g) || []).map(Number);
    const lum = ([r, g, b]) => {
      const f = (v) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
      return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
    };
    const bgOf = (el) => {
      for (let e = el; e; e = e.parentElement) {
        const c = rgb(getComputedStyle(e).backgroundColor);
        if (c.length === 3 || (c.length === 4 && c[3] > 0.9)) return c.slice(0, 3);
      }
      return rgb(getComputedStyle(document.body).backgroundColor).slice(0, 3);
    };
    for (const el of document.querySelectorAll('#app *')) {
      if (el.closest('svg, video, .call, .face, .viewfinder, .qr, img') || ![...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) continue;
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      if (!r.width || cs.visibility === 'hidden' || Number(cs.opacity) < 1 || el.closest('[disabled], :disabled')) continue;
      const [a, b] = [lum(rgb(cs.color)), lum(bgOf(el))];
      const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      const large = parseFloat(cs.fontSize) >= 24 || (parseFloat(cs.fontSize) >= 18.66 && Number(cs.fontWeight) >= 700);
      if (ratio < (large ? 3 : 4.5)) out.push(`low contrast ${ratio.toFixed(2)}: "${el.textContent.trim().slice(0, 30)}"`);
    }
    return out;
  }, { w: VIEW.width });
  for (const f of found) faults.push(`${name}: ${f}`);
}

test('every screen, in one walk', async () => {
  test.setTimeout(400_000);
  // ---- before an identity ----
  const alice = await newUser('alice');
  await alice.goto(site.url);
  await expect(alice.locator('[data-step=create]')).toBeVisible();
  await shot(alice, '01-welcome');
  await alice.click('[data-step=create]');
  await shot(alice, '02-setup');
  await alice.fill('#dname', 'Alice Example');
  await alice.click('[data-action=create-setup]');
  await expect(alice.locator('.home-brand')).toBeVisible();
  await shot(alice, '03-home-empty');

  // ---- settings, before a hub ----
  await alice.click('[data-go=settings]');
  await shot(alice, '04-settings');
  await alice.click('[data-go=profile]');
  await shot(alice, '05-profile');
  await settings(alice, 'security');
  await shot(alice, '06-security');
  await alice.click('[data-action=recovery]');
  await shot(alice, '07-recovery-code');
  await alice.locator('input[data-action=recovery-saved]').check();
  await alice.click('[data-action=confirm-recovery]');
  await settings(alice, 'devices');
  await shot(alice, '08-devices');
  await settings(alice, 'prefs');
  await shot(alice, '09-sync-prefs');
  await settings(alice, 'notifications');
  await shot(alice, '09b-notifications');
  await settings(alice, 'hubs');
  await shot(alice, '10-hubs-none');
  await home(alice);
  await alice.click('[data-go=invite]');
  await shot(alice, '11-invite-no-hub');
  await home(alice);

  // ---- camera, paste, pairing ----
  await alice.click('[data-go=camera]');
  await shot(alice, '12-camera');
  await alice.click('[data-go=paste]');
  await shot(alice, '13-paste');
  await alice.fill('#pasted', hub.pair());
  await alice.click('[data-action=use-pasted]');
  await expect(alice.locator('h1')).toContainText('Add this hub?');
  await shot(alice, '14-pair');
  await alice.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
  await settings(alice, 'hubs');
  await expect(alice.locator('.hub')).toContainText('in use');
  await shot(alice, '15-hubs-own');
  await alice.click('[data-action=hub-admin]');
  await expect(alice.locator('.hub .sub').nth(1)).toBeVisible();
  await shot(alice, '16-hubs-details');

  // ---- invites ----
  await home(alice);
  await alice.click('[data-go=invite]');
  await alice.fill('#note', 'Bob');
  await alice.click('[data-action=make-invite]');
  await expect(alice.locator('#invlink')).toBeVisible();
  await shot(alice, '17-invite-link');
  const link = await alice.locator('#invlink').inputValue();
  const bob = await newUser('bob');
  await bob.goto(link);
  await shot(bob, '18-welcome-invited');
  await bob.click('[data-step=create]');
  await bob.fill('#dname', 'Bob');
  await bob.click('[data-action=create-setup]');
  await expect(bob.locator('h1')).toContainText('invited');
  await shot(bob, '19-accept');
  await accept(bob, 'Alice');
  await expect(bob.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();
  await shot(bob, '20-home-one-contact');

  // A hubless inviter (Carol) and an invitee with a hub (Alice): the reply.
  const carol = await newUser('carol');
  await createIdentity(carol, site.url, 'Carol');
  const carolLink = await invite(carol, 'Alice');
  await paste(alice, carolLink);
  await accept(alice, 'Carol');
  await expect(alice.locator('h1')).toContainText('Send this reply back');
  await shot(alice, '21-reply');
  const reply = await alice.locator('textarea[readonly]').inputValue();
  await home(alice);
  await paste(carol, reply);
  await expect(carol.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();

  // Two people without hubs.
  const dave = await newUser('dave');
  await createIdentity(dave, site.url, 'Dave');
  const daveLink = await invite(dave, 'Bob');
  await paste(bob, daveLink);
  await expect(bob.locator('h1')).toContainText('invited');
  await shot(bob, '22-accept-no-hubs');
  await home(bob);

  // ---- conversations ----
  await openConv(bob, 'Alice');
  await shot(bob, '23-conversation-empty');
  await sendText(bob, 'Hello Alice! This is a longer message to see how text wraps inside a bubble on a phone-sized screen.');
  await openConv(alice, 'Bob');
  await expect(alice.locator('.msg', { hasText: 'Hello Alice' })).toBeVisible();
  await sendText(alice, 'Hi Bob 👋');
  await alice.setInputFiles('#file', { name: 'notes-with-a-rather-long-file-name.txt', mimeType: 'text/plain', buffer: Buffer.from('hello') });
  await expect(alice.locator('.msg .file')).toBeVisible();
  await expect(bob.locator('.msg', { hasText: 'Hi Bob' })).toBeVisible();
  await shot(alice, '24-conversation');
  await shot(bob, '25-conversation-other-side');
  await alice.click('[data-go=info]');
  await shot(alice, '26-contact-info');
  await home(alice);
  await shot(alice, '27-home-contacts');

  // ---- a channel, a call ----
  await alice.click('[data-go=channel]');
  await shot(alice, '28-new-channel');
  for (const n of ['Bob', 'Carol']) await alice.locator('label.row', { hasText: n }).locator('input').check();
  await alice.fill('#chname', 'Weekend plans');
  await alice.click('[data-action=make-channel]');
  await sendText(alice, 'Who is in?');
  await shot(alice, '29-channel');
  await alice.click('[data-go=info]');
  await shot(alice, '30-channel-info');
  await home(alice);
  await openConv(alice, 'Bob');
  await alice.click('[data-action=call][data-video="1"]');
  await expect(bob.locator('.notice.ring')).toBeVisible();
  await shot(bob, '31-incoming-call');
  await bob.click('[data-action=join-call]');
  await expect(alice.locator('.call-bar')).toBeVisible();
  await alice.waitForTimeout(2000);
  await shot(alice, '32-call');
  await alice.click('[data-action=hangup]');
  await expect(bob.locator('.call')).toHaveCount(0, { timeout: 10_000 });
  // A voice call: who and how long, no video.
  await alice.click('[data-action=call][data-video="0"]');
  await bob.locator('.notice.ring [data-action=join-call]').click();
  await expect(alice.locator('.call.voice .call-time')).toBeVisible({ timeout: 30_000 });
  await shot(alice, '32b-voice-call');
  await bob.click('[data-action=hangup]');
  await expect(alice.locator('.call')).toHaveCount(0, { timeout: 10_000 });

  // ---- photo ----
  await home(alice);
  await alice.click('[data-go=camera]');
  await alice.waitForTimeout(1000);
  await alice.click('[data-action=shutter]');
  await expect(alice.locator('img.photo')).toBeVisible();
  await shot(alice, '33-photo');
  await home(alice);

  // ---- devices and sync ----
  await settings(alice, 'devices');
  await alice.click('[data-action=link-device]');
  await expect(alice.locator('canvas.code')).toBeVisible();
  await shot(alice, '34-link-device');
  // SY1: before any scan, a flip turns the steps around (the camera side first).
  const steps = ['Scan this code using the other app’s camera', 'Flip the card', 'Scan the other app’s code using this camera', 'Done'];
  await expect(alice.locator('.steps li')).toHaveText(steps);
  await expect(alice.locator('[data-sx=flip]')).toHaveText('Flip to the camera');
  await alice.click('[data-sx=flip]');
  await expect(alice.locator('.steps li')).toHaveText([steps[2], steps[1], steps[0], steps[3]]);
  await expect(alice.locator('[data-sx=flip]')).toHaveText('Flip to this device’s code');
  await shot(alice, '34b-link-device-camera');
  await home(alice);
  const alice2 = await newUser('alice2');
  await alice2.goto(site.url);
  await alice2.click('[data-action=join]');
  await alice2.waitForTimeout(1000);
  await shot(alice2, '35-join-camera');

  // ---- special states ----
  const wiped = await newUser('wiped');
  await wiped.goto(site.url);
  await wiped.evaluate(() => localStorage.setItem('saymore-wiped', 'This device was removed from your identity, so its data was erased.'));
  await wiped.reload();
  await shot(wiped, '36-wiped');
  const iphone = await newUser('iphone', { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1' });
  await iphone.goto(site.url);
  await shot(iphone, '37-ios-gate');
  await iphone.goto(await invite(bob, 'Dana'));
  await expect(iphone.locator('[data-action=copy]')).toBeVisible();
  await shot(iphone, '37b-ios-invite');
  // Notices (F4): an error, then a question.
  await home(bob);
  await bob.click('[data-go=camera]');
  await bob.click('[data-go=paste]');
  await bob.fill('#pasted', 'not a link');
  await bob.click('[data-action=use-pasted]');
  await shot(bob, '38-notice-error');
  await bob.locator('.notice button[data-action=notice]', { hasText: 'Dismiss' }).click();
  await home(bob);
  await bob.click('[data-go=settings]');
  await bob.click('[data-action=sign-out]');
  await shot(bob, '39-notice-question');
  await bob.locator('.notice button[data-action=notice]', { hasText: 'Cancel' }).click();

  console.log(`\n${faults.length} layout faults:\n${faults.join('\n')}`);
  expect(faults, faults.join('\n')).toEqual([]);
});
