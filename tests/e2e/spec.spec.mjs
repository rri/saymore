// SPDX-License-Identifier: AGPL-3.0-only
// Conformance with docs/UX_SPEC.md (rule IDs in the test names) and the UI-facing threats in
// docs/THREAT_MODEL.md. One hub; Alice owns it, Bob and Carol use hers.
import { test, expect, chromium } from '@playwright/test';
import { serveDist, startHub } from './harness.mjs';
import { answer, accept, createIdentity, home, invite, openConv, paste, sendText, settings } from './steps.mjs';

const MEDIA = ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'];
let site, hub, browsers = [];
let alice, bob, carol;

test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'spec');
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  hub?.stop();
  site?.close();
});

async function newUser(name, init) {
  const b = await chromium.launch({ args: MEDIA });
  browsers.push(b);
  const ctx = await b.newContext({ viewport: { width: 390, height: 844 } });
  if (init) await ctx.addInitScript(init);
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.log(`[${name}] page error:`, e.message));
  return page;
}

/// Contrast ratio between an element's text colour and its own background colour.
const contrast = (el) => {
  const rgb = (c) => c.match(/[\d.]+/g).slice(0, 3).map(Number);
  const lum = ([r, g, b]) => {
    const f = (v) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const cs = getComputedStyle(el);
  const [a, b] = [lum(rgb(cs.color)), lum(rgb(cs.backgroundColor))];
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
};

const failures = [];
/// Runs one rule's checks; a failure is recorded and the walk goes on.
async function rule(name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    console.log(`ok   ${name} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
  } catch (e) {
    console.log(`FAIL ${name} (${((Date.now() - t0) / 1000).toFixed(1)} s)`);
    failures.push(`${name}: ${e.message.split('\n').slice(0, 4).join(' | ')}`);
  }
}

test('conformance with the UX spec and threat model', async () => {
  test.setTimeout(900_000);
  await rule('setup', async () => {
    alice = await newUser('alice');
    await createIdentity(alice, site.url, 'Alice');
    await paste(alice, hub.pair());
    await alice.click('[data-action=pair]');
    await expect.poll(() => hub.status()).toContain('owner pool');
    bob = await newUser('bob');
    await createIdentity(bob, await invite(alice, 'Bob'), 'Bob');
    await accept(bob, 'Alice');
    carol = await newUser('carol', () => {
      // CA1: a browser without encoded transforms.
      delete globalThis.RTCRtpScriptTransform;
      if (globalThis.RTCRtpSender) delete RTCRtpSender.prototype.createEncodedStreams;
    });
    await createIdentity(carol, await invite(alice, 'Carol'), 'Carol');
    await accept(carol, 'Alice');
    await expect(alice.locator('.conv-item')).toHaveCount(2);
  });

  await rule('W3, W1: on an iPhone an invite opened in Safari is copied to the Home Screen app, which pastes it', async () => {
    const link = await invite(alice, 'Someone on an iPhone');
    const b = await chromium.launch();
    browsers.push(b);
    const safari = await (await b.newContext({ userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1' })).newPage();
    await safari.goto(link);
    await expect(safari.locator('h1')).toHaveText('You’ve been invited to saymore');
    const copy = safari.locator('[data-action=copy]');
    await expect(copy).toHaveText('Copy the link');
    expect(await copy.getAttribute('data-text')).toBe(link);
    // The Home Screen app: from the clipboard...
    const ctx = await b.newContext({ permissions: ['clipboard-read', 'clipboard-write'] });
    const app = await ctx.newPage();
    await app.goto(site.url);
    await app.evaluate((l) => navigator.clipboard.writeText(l), link);
    await app.click('[data-action=paste-invite]');
    await expect(app.locator('.note')).toHaveText('You were invited. First, set up saymore on this device.');
    // ...or pasted by hand when the clipboard can't be read.
    const app2 = await (await b.newContext()).newPage();
    await app2.goto(site.url);
    await app2.click('[data-action=paste-invite]');
    await app2.fill('#pasted-invite', link);
    await app2.click('[data-action=use-invite]');
    await expect(app2.locator('.note')).toContainText('You were invited');
  });

  await rule('T30: an invite link’s secret leaves the address bar at once', async () => {
    const link = await invite(alice, 'Someone');
    const p = await newUser('fresh');
    await p.goto(link);
    await expect(p.locator('[data-step=create]')).toBeVisible();
    expect(new URL(p.url()).hash).toBe('');
  });

  await rule('F5: a hovered primary button keeps its colour and readable text', async () => {
    await home(alice);
    const b = alice.locator('[data-go=invite]');
    await b.hover();
    await alice.waitForTimeout(300);
    expect(await b.evaluate(contrast)).toBeGreaterThanOrEqual(4.5);
    await alice.mouse.move(0, 0);
  });

  await rule('H1: “New channel” spans the footer like the other actions', async () => {
    await home(alice);
    const w1 = await alice.locator('[data-go=invite]').evaluate((e) => e.getBoundingClientRect().width);
    const w2 = await alice.locator('[data-go=channel]').evaluate((e) => e.getBoundingClientRect().width);
    expect(Math.abs(w1 - w2)).toBeLessThan(2);
  });

  await rule('P4: Back returns to the screen beneath, never further', async () => {
    await settings(alice, 'devices');
    await alice.click('[data-action=back]');
    await expect(alice.locator('h1')).toHaveText('Options');
    await alice.click('[data-action=back]');
    await expect(alice.locator('.home-brand')).toBeVisible();
  });

  await rule('T29: hostile names, messages and file names stay text', async () => {
    const evil = '<img src=x onerror="window.__pwned=1">';
    await openConv(alice, 'Bob');
    await alice.click('[data-go=info]');
    await alice.fill('#rename', evil);
    await alice.locator('#rename').blur();
    await openConv(bob, 'Alice');
    await sendText(bob, evil);
    await bob.setInputFiles('#file', { name: `${evil}.txt`, mimeType: 'text/html', buffer: Buffer.from('<script>1</script>') });
    await home(alice);
    await expect(alice.locator('.conv-item', { hasText: '<img' })).toBeVisible();
    await alice.locator('.conv-item', { hasText: '<img' }).click();
    await expect(alice.locator('.msg', { hasText: '<img src=x' }).first()).toBeVisible();
    expect(await alice.evaluate(() => [window.__pwned, document.querySelectorAll('#app img[src="x"]').length])).toEqual([undefined, 0]);
    await alice.click('[data-go=info]');
    await alice.fill('#rename', 'Bob');
    await alice.locator('#rename').blur();
  });

  await rule('C2: small attachments show their size in bytes', async () => {
    await openConv(alice, 'Bob');
    await expect(alice.locator('.msg .file').last()).toContainText('18 B');
  });

  await rule('C1: a channel title shows in full when there is room', async () => {
    await home(alice);
    await alice.click('[data-go=channel]');
    for (const n of ['Bob', 'Carol']) await alice.locator('label.row', { hasText: n }).locator('input').check();
    await alice.fill('#chname', 'Weekend plans');
    await alice.click('[data-action=make-channel]');
    // The title takes all the room the bar leaves it, and isn't cut while it fits.
    await expect.poll(() => alice.evaluate(() => (document.querySelector('.bar-title')?.getBoundingClientRect().width ?? 999) - (document.querySelector('.bar-text')?.getBoundingClientRect().width ?? 0))).toBeLessThan(60);
    await alice.click('[data-go=info]');
    await alice.fill('#rename', 'Plans');
    await alice.locator('#rename').blur();
    await alice.click('[data-action=back]');
    expect(await alice.locator('.bar-text b').evaluate((e) => e.scrollWidth > e.clientWidth + 1)).toBe(false);
    await sendText(alice, 'hi all');
  });

  await rule('C4: channel members list you first', async () => {
    await alice.click('[data-go=info]');
    await expect(alice.locator('.list .row').first()).toContainText('You');
  });

  await rule('CA2, CA3: a 1:1 call banner names the caller only; the call says it is encrypted', async () => {
    await openConv(alice, 'Bob');
    await alice.click('[data-action=call][data-video="0"]');
    const banner = bob.locator('.notice.ring');
    await expect(banner).toContainText('Alice is calling');
    await expect(banner).not.toContainText('calling in');
    const join = banner.locator('[data-action=join-call]');
    // Measured once rendering settles (a notice is redrawn as calls and presence change).
    await expect.poll(() => join.evaluate((e) => e.getBoundingClientRect().height)).toBeGreaterThanOrEqual(44);
    await join.click();
    await expect(alice.locator('.call-status')).toContainText('encrypted');
    await alice.click('[data-action=hangup]');
    await expect(bob.locator('.call')).toHaveCount(0, { timeout: 10_000 });
  });

  await rule('CA1: a browser that can’t encrypt frames doesn’t call', async () => {
    await openConv(carol, 'Alice');
    await carol.click('[data-action=call][data-video="0"]');
    await expect(carol.locator('.notice.alert', { hasText: 'can’t encrypt calls' })).toBeVisible();
    await expect(carol.locator('.call')).toHaveCount(0);
  });

  await rule('F4: every notice is one card under the bar; an error stays until dismissed; a question until answered', async () => {
    await paste(carol, 'not a link');
    const err = carol.locator('.notice.alert', { hasText: 'doesn’t look like a saymore link' });
    await expect(err).toBeVisible();
    // Under the bar, above the screen's body; with its red mark.
    expect(await err.evaluate((e) => e.closest('.screen')?.querySelector('.bar')?.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_FOLLOWING)).toBeTruthy();
    await expect(err.locator('.notice-icon')).toBeVisible();
    await carol.waitForTimeout(6500);
    await expect(err).toBeVisible();
    await answer(carol, 'Dismiss', 'doesn’t look like a saymore link');
    await expect(err).toHaveCount(0);
    // A question: Cancel leaves everything as it was.
    await home(carol);
    await carol.click('[data-go=settings]');
    await carol.click('[data-action=sign-out]');
    await expect(carol.locator('.notice', { hasText: 'Sign out?' })).toBeVisible();
    await answer(carol, 'Cancel', 'Sign out?');
    await expect(carol.locator('.notice', { hasText: 'Sign out?' })).toHaveCount(0);
    await expect(carol.locator('h1')).toHaveText('Options');
    await home(carol);
  });

  await rule('K3, RC1: wrong input gets a clear message; a recovery code is saved only once ticked as saved', async () => {
    await paste(carol, 'not a link');
    await expect(carol.locator('.notice.alert', { hasText: 'doesn’t look like a saymore link' })).toBeVisible();
    await settings(carol, 'security');
    await carol.click('[data-action=recovery]');
    // The only device: Save, copyable in one tap, enabled once "I have saved" is ticked.
    const save = carol.locator('[data-action=confirm-recovery]');
    await expect(save).toHaveText('Save');
    await expect(save).toBeDisabled();
    await carol.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    await carol.click('.code-row [data-action=copy]');
    await expect(carol.locator('.notice', { hasText: 'Copied.' })).toBeVisible();
    expect((await carol.evaluate(() => navigator.clipboard.readText())).trim()).toBe((await carol.locator('.code').textContent()).trim());
    await carol.locator('input[data-action=recovery-saved]').check();
    await expect(save).toBeEnabled();
    await home(carol);
  });

  await rule('J1: a new device can go back from “Link this device”', async () => {
    const p = await newUser('new');
    await p.goto(site.url);
    await p.click('[data-action=join]');
    await expect(p.locator('h1')).toHaveText('Link this device');
    await p.click('button[aria-label=Back]');
    await expect(p.locator('[data-step=create]')).toBeVisible();
  });

  await rule('P8: text being typed survives an incoming message', async () => {
    await openConv(bob, 'Alice');
    await bob.fill('#compose', 'half-written');
    await openConv(alice, 'Bob');
    await sendText(alice, 'interrupting');
    await expect(bob.locator('.msg', { hasText: 'interrupting' })).toBeVisible();
    await expect(bob.locator('#compose')).toHaveValue('half-written');
  });
  await rule('H1: presence: a contact with the app open shows as online', async () => {
    await home(bob);
    await home(alice);
    const row = alice.locator('.conv-item').filter({ has: alice.locator('.ci-title', { hasText: /^Bob$/ }) });
    await expect(row.locator('.sub')).toHaveText('Online', { timeout: 20_000 });
  });

  await rule('N1, C4: a channel with one contact; its name is everyone’s; leaving removes it', async () => {
    await home(alice);
    await alice.click('[data-go=channel]');
    await alice.locator('label.row', { hasText: 'Bob' }).locator('input').check();
    await alice.fill('#chname', 'Two of us');
    await alice.click('[data-action=make-channel]');
    await sendText(alice, 'just us');
    await home(bob);
    await expect(bob.locator('.conv-item', { hasText: 'Two of us' })).toBeVisible({ timeout: 20_000 });
    await bob.locator('.conv-item', { hasText: 'Two of us' }).click();
    await bob.click('[data-go=info]');
    await bob.fill('#rename', 'Us two');
    await bob.locator('#rename').blur();
    await home(alice);
    await expect(alice.locator('.conv-item', { hasText: 'Us two' })).toBeVisible({ timeout: 20_000 });
    await home(bob);
    await bob.locator('.conv-item', { hasText: 'Us two' }).click();
    await bob.click('[data-go=info]');
    await bob.click('[data-action=leave]');
    await answer(bob, 'Leave');
    await expect(bob.locator('.home-brand')).toBeVisible();
    await expect(bob.locator('.conv-item', { hasText: 'Us two' })).toHaveCount(0);
  });

  await rule('C3: deleting a contact asks, then erases them and the conversation', async () => {
    await openConv(carol, 'Alice');
    await carol.click('[data-go=info]');
    await expect(carol.locator('[data-action=delete-contact]')).toBeVisible();
    await carol.click('[data-action=delete-contact]');
    await answer(carol, 'Delete');
    await expect(carol.locator('.home-brand')).toBeVisible();
    await expect(carol.locator('.conv-item', { hasText: 'Alice' })).toHaveCount(0);
  });

  await rule('ST1: Options ends with Sign out, which returns the device to the welcome screen', async () => {
    await home(carol);
    await carol.click('[data-go=settings]');
    await expect(carol.locator('h1')).toHaveText('Options');
    await expect(carol.locator('.list > :last-child')).toContainText('Sign out');
    await carol.click('[data-action=sign-out]');
    await answer(carol, 'Sign out');
    await expect(carol.locator('[data-step=create]')).toBeVisible();
  });

  expect(failures, failures.join('\n\n')).toEqual([]);
});
