// SPDX-License-Identifier: AGPL-3.0-only
// End to end, with real browsers and a real hub: pairing a hub, inviting a contact (Chromium
// and Firefox), messages and receipts, linking a second device with a recovery code,
// suspension, a channel, an attachment, a call, and a contact with no hub of their own.
import { test, expect, chromium, firefox } from '@playwright/test';
import { serveDist, startHub } from './harness.mjs';

const MEDIA_ARGS = ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'];
let site, hub, browsers = [];

test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'alice');
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  hub?.stop();
  site?.close();
});

async function newUser(kind = 'chromium') {
  const b = kind === 'firefox'
    ? await firefox.launch({ firefoxUserPrefs: { 'media.navigator.streams.fake': true, 'media.navigator.permission.disabled': true } })
    : await chromium.launch({ args: MEDIA_ARGS });
  browsers.push(b);
  const ctx = await b.newContext({ permissions: kind === 'chromium' ? ['clipboard-read', 'clipboard-write'] : [] });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.log(`[${kind}] page error:`, e.message));
  return page;
}

async function createIdentity(page, url = site.url) {
  await page.goto(url);
  await page.click('[data-step=create]');
  await page.fill('#pin1', '123456');
  await page.fill('#pin2', '123456');
  await page.click('[data-action=create-pin]');
  await expect(page.locator('.side')).toBeVisible();
}

async function paste(page, link) {
  await page.click('[data-m=paste]');
  await page.fill('#pasted', link);
  await page.click('[data-action=use-pasted]');
}

async function invite(page, note) {
  await page.click('[data-m=invite]');
  await page.fill('#note', note);
  await page.click('[data-action=make-invite]');
  const link = await page.locator('#invlink').inputValue();
  await page.click('[data-action=close-modal]');
  return link;
}

async function openConv(page, title) {
  await page.locator('.conv-item').filter({ has: page.locator('.ci-title', { hasText: new RegExp(`^${title}$`) }) }).click();
}

async function sendText(page, text) {
  await page.fill('#compose', text);
  await page.press('#compose', 'Enter');
}

test('the whole flow', async () => {
  // Alice sets up and pairs her hub.
  const alice = await newUser('chromium');
  await createIdentity(alice);
  await expect(alice.locator('.me')).toContainText('No hub yet');
  await paste(alice, hub.pair());
  await expect(alice.locator('.modal')).toContainText('Add this hub?');
  await alice.click('[data-action=pair]');
  await expect(alice.locator('.me')).toContainText('1 hub');
  expect(hub.status()).toContain('owner pool');

  // Alice invites Bob, who uses Firefox.
  const link = await invite(alice, 'Bob');
  expect(link).toContain('#i=');
  const bob = await newUser('firefox');
  await createIdentity(bob, link);
  await expect(bob.locator('.modal')).toContainText('You’ve been invited');
  await bob.fill('#cname', 'Alice');
  await bob.click('[data-action=accept-invite]');
  await expect(bob.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();
  await expect(alice.locator('.conv-item', { hasText: 'Bob' })).toBeVisible();

  // A second use of the same invite is refused (D9).
  const eve = await newUser('chromium');
  await createIdentity(eve, link);
  await eve.fill('#cname', 'Alice');
  await eve.click('[data-action=accept-invite]');
  await expect(eve.locator('.toast.error', { hasText: 'already used' })).toBeVisible();

  // Messages, delivery receipts.
  await openConv(alice, 'Bob');
  await sendText(alice, 'hello bob');
  await openConv(bob, 'Alice');
  await expect(bob.locator('.msg', { hasText: 'hello bob' })).toBeVisible();
  await sendText(bob, 'hi alice');
  await expect(alice.locator('.msg', { hasText: 'hi alice' })).toBeVisible();
  await expect(alice.locator('.msg.mine', { hasText: 'hello bob' }).locator('.st-delivered, .st-read')).toBeVisible();

  // An attachment goes through the hub and is checked against its hash.
  await alice.setInputFiles('#file', { name: 'note.txt', mimeType: 'text/plain', buffer: Buffer.from('attachment body') });
  await bob.locator('.file', { hasText: 'note.txt' }).click();
  await expect(bob.locator('a.file', { hasText: 'note.txt' })).toBeVisible();

  // Alice links a second device; the recovery code comes first (D14).
  await alice.click('[data-m=settings]');
  await alice.click('[data-m=devices]');
  await alice.click('[data-action=link-device]');
  const code = (await alice.locator('.code').textContent()).trim();
  await alice.fill('#rconfirm', code);
  await alice.click('[data-action=confirm-recovery]');
  const devLink = await alice.locator('.modal textarea').inputValue();
  await alice.click('[data-action=close-modal]');
  const alice2 = await newUser('chromium');
  await alice2.goto(devLink);
  await alice2.fill('#pin1', '654321');
  await alice2.fill('#pin2', '654321');
  await alice2.click('[data-action=join-pin]');
  await expect(alice2.locator('.conv-item', { hasText: 'Bob' })).toBeVisible({ timeout: 60_000 });
  await openConv(alice2, 'Bob');
  await expect(alice2.locator('.msg', { hasText: 'hi alice' })).toBeVisible();

  // Alice invites Carol, then makes a channel with Bob and Carol.
  const carol = await newUser('chromium');
  const link2 = await invite(alice, 'Carol');
  await createIdentity(carol, link2);
  await carol.fill('#cname', 'Alice');
  await carol.click('[data-action=accept-invite]');
  await expect(alice.locator('.conv-item', { hasText: 'Carol' })).toBeVisible();
  await alice.click('[data-m=channel]');
  for (const n of ['Bob', 'Carol']) await alice.locator('label.check', { hasText: n }).locator('input').check();
  await alice.fill('#chname', 'Plans');
  await alice.click('[data-action=make-channel]');
  await sendText(alice, 'welcome to the channel');
  // Channel names are local: Bob sees Alice and an unnamed member (Carol isn't his contact).
  const bobChannel = bob.locator('.conv-item', { hasText: 'Member' });
  await expect(bobChannel).toBeVisible();
  await bobChannel.click();
  await expect(bob.locator('.msg', { hasText: 'welcome to the channel' })).toBeVisible();
  await sendText(bob, 'bob here');
  await carol.locator('.conv-item', { hasText: 'Member' }).click();
  await expect(carol.locator('.msg', { hasText: 'bob here' })).toBeVisible();

  // A 1:1 call goes device to device (D2); the hub only helps them find each other.
  const remoteVideo = (page) =>
    expect.poll(async () => page.evaluate(() => [...document.querySelectorAll('.videos video:not(.self)')].some((v) => v.srcObject && v.srcObject.getVideoTracks().length > 0)), { timeout: 30_000 }).toBe(true);
  await openConv(carol, 'Alice');
  await openConv(alice, 'Carol');
  await alice.click('[data-action=call][data-video="1"]');
  await expect(carol.locator('.banner.ok')).toContainText('calling');
  await carol.click('[data-action=join-call]');
  await expect(alice.locator('.call-bar')).toContainText('direct');
  await remoteVideo(alice);
  await remoteVideo(carol);
  await alice.click('[data-action=hangup]');
  await carol.click('[data-action=hangup]');

  // A channel call goes through the hub's SFU.
  await openConv(alice, 'Plans');
  await alice.click('[data-action=call][data-video="1"]');
  await expect(carol.locator('.banner.ok')).toContainText('calling');
  await carol.click('[data-action=join-call]');
  await expect(alice.locator('.call-bar')).toContainText('2 in call');
  await expect(alice.locator('.call-bar')).toContainText('via hub');
  await remoteVideo(alice);
  await remoteVideo(carol);
  await alice.click('[data-action=hangup]');
  await carol.click('[data-action=hangup]');

  // Dave has no hub. His invite asks Alice to reply with hers (§9.2).
  const dave = await newUser('chromium');
  await createIdentity(dave);
  const daveLink = await invite(dave, 'Alice');
  await paste(alice, daveLink);
  await alice.fill('#cname', 'Dave');
  await alice.click('[data-action=accept-invite]');
  await expect(alice.locator('.modal')).toContainText('Send this reply back');
  const reply = await alice.locator('.modal textarea').inputValue();
  await alice.click('[data-action=close-modal]');
  await paste(dave, reply);
  await expect(dave.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();
  await openConv(dave, 'Alice');
  await sendText(dave, 'no hub, still here');
  await openConv(alice, 'Dave');
  await expect(alice.locator('.msg', { hasText: 'no hub, still here' })).toBeVisible();

  // Alice suspends her second device; it stops being served at once (D13).
  await alice.click('[data-m=settings]');
  await alice.click('[data-m=devices]');
  alice.once('dialog', (d) => d.accept());
  await alice.locator('[data-action=suspend]').click();
  await expect(alice2.locator('.banner.danger')).toContainText('suspended', { timeout: 60_000 });
  await alice.click('[data-action=close-modal]');

  // The hub restarts on the same port with the same key: everyone reconnects with the tickets
  // they already hold, and messages flow again.
  await hub.restart();
  await openConv(bob, 'Alice');
  await sendText(bob, 'after the restart');
  await openConv(alice, 'Bob');
  await expect(alice.locator('.msg', { hasText: 'after the restart' })).toBeVisible({ timeout: 60_000 });
});
