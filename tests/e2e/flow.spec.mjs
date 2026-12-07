// SPDX-License-Identifier: AGPL-3.0-only
// End to end, with real browsers and a real hub: pairing a hub, inviting a contact (Chromium
// and Firefox), messages and receipts, a channel, an attachment, calls, and a contact with no hub
// of their own. Linking devices by camera and suspension are in fetch.spec.mjs.
import { test, expect, chromium, firefox } from '@playwright/test';
import { serveDist, startHub } from './harness.mjs';
import { accept, createIdentity, home, invite, openConv, paste, sendText, settings } from './steps.mjs';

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

test('the whole flow', async () => {
  // Alice sets up and pairs her hub.
  const alice = await newUser('chromium');
  await createIdentity(alice, site.url);
  await paste(alice, hub.pair());
  await expect(alice.locator('h1')).toContainText('Add this hub?');
  await alice.click('[data-action=pair]');
  await expect.poll(() => hub.status()).toContain('owner pool');
  await settings(alice, 'hubs');
  await expect(alice.locator('.hub')).toContainText('in use');
  await home(alice);

  // Alice invites Bob, who uses Firefox.
  const link = await invite(alice, 'Bob');
  expect(link).toContain('#i=');
  const bob = await newUser('firefox');
  await createIdentity(bob, link);
  await expect(bob.locator('h1')).toContainText('You’ve been invited');
  await accept(bob, 'Alice');
  await expect(bob.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();
  await expect(alice.locator('.conv-item', { hasText: 'Bob' })).toBeVisible();

  // A second use of the same invite is refused (D9).
  const eve = await newUser('chromium');
  await createIdentity(eve, link);
  await accept(eve, 'Alice');
  await expect(eve.locator('.notice.alert', { hasText: 'already used' })).toBeVisible();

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

  // Alice invites Carol, then makes a channel with Bob and Carol.
  const carol = await newUser('chromium');
  const link2 = await invite(alice, 'Carol');
  await createIdentity(carol, link2);
  await accept(carol, 'Alice');
  await expect(alice.locator('.conv-item', { hasText: 'Carol' })).toBeVisible();
  await home(alice);
  await alice.click('[data-go=channel]');
  for (const n of ['Bob', 'Carol']) await alice.locator('label.check', { hasText: n }).locator('input').check();
  await alice.fill('#chname', 'Plans');
  await alice.click('[data-action=make-channel]');
  await sendText(alice, 'welcome to the channel');
  // Channel names belong to the channel: Bob sees the name Alice gave it.
  await home(bob);
  const bobChannel = bob.locator('.conv-item', { hasText: 'Plans' });
  await expect(bobChannel).toBeVisible();
  await bobChannel.click();
  await expect(bob.locator('.msg', { hasText: 'welcome to the channel' })).toBeVisible();
  await sendText(bob, 'bob here');
  await carol.locator('.conv-item', { hasText: 'Plans' }).click();
  await expect(carol.locator('.msg', { hasText: 'bob here' })).toBeVisible();

  // Calls go device to device only (D2, round 8); the hub only passes the sealed signals.
  // Remote video actually decodes: every frame was sealed by the sender and opened here (D46).
  const remoteVideos = (page) => page.evaluate(() => [...document.querySelectorAll('.videos video')].filter((v) => v.videoWidth > 0 && v.currentTime > 0).length);
  const opened = async (page) => {
    await expect.poll(async () => page.evaluate(async () => { const s = await globalThis.saymoreCallStats(); return s.sealed > 0 && s.opened > 0; }), { timeout: 30_000 }).toBe(true);
  };
  // Sound arrives: the loudness of what the other side sends (Chromium's fake microphone beeps),
  // measured from the audio element that plays it.
  const audible = (page) =>
    expect
      .poll(
        () =>
          page.evaluate(async () => {
            const el = document.querySelector('.call audio');
            if (!el?.srcObject) return 0;
            const ctx = new AudioContext();
            const an = ctx.createAnalyser();
            ctx.createMediaStreamSource(el.srcObject).connect(an);
            const buf = new Float32Array(an.fftSize);
            let peak = 0;
            for (let i = 0; i < 20; i++) {
              await new Promise((r) => setTimeout(r, 50));
              an.getFloatTimeDomainData(buf);
              for (const v of buf) peak = Math.max(peak, Math.abs(v));
            }
            await ctx.close();
            return peak;
          }),
        { timeout: 30_000 },
      )
      .toBeGreaterThan(0.01);
  await openConv(carol, 'Alice');
  await openConv(alice, 'Carol');
  await alice.click('[data-action=call][data-video="1"]');
  await expect(alice.locator('.call-status')).toContainText('Calling…');
  await expect(carol.locator('.notice.ring')).toContainText('Alice is calling');
  await carol.click('[data-action=join-call]');
  await expect.poll(() => remoteVideos(alice), { timeout: 30_000 }).toBe(1);
  await expect.poll(() => remoteVideos(carol), { timeout: 30_000 }).toBe(1);
  await opened(alice);
  await opened(carol);
  // Two browsers that take it use H.264 (hardware on phones), through the frame encryption.
  for (const page of [alice, carol]) await expect.poll(() => page.evaluate(() => globalThis.saymoreCallCodecs())).toEqual(['video/H264']);
  await audible(alice);
  await audible(carol);
  await expect(alice.locator('.call-time')).toBeVisible();
  // Hanging up ends it on the other side too.
  await alice.click('[data-action=hangup]');
  await expect(carol.locator('.call')).toHaveCount(0, { timeout: 10_000 });
  await expect(carol.locator('.event', { hasText: 'Alice started a video call.' })).toBeVisible();

  // A voice call shows no video at all.
  await alice.click('[data-action=call][data-video="0"]');
  await carol.locator('.notice.ring [data-action=join-call]').click();
  await expect(carol.locator('.call.voice .call-time')).toBeVisible({ timeout: 30_000 });
  await expect(carol.locator('.call video')).toHaveCount(0);
  await expect(alice.locator('.call video')).toHaveCount(0);
  await audible(carol);
  await carol.click('[data-action=hangup]');
  await expect(alice.locator('.call')).toHaveCount(0, { timeout: 10_000 });

  // Hung up while ringing: the ring goes away at once, and it's a missed call.
  await alice.click('[data-action=call][data-video="0"]');
  await expect(carol.locator('.notice.ring')).toBeVisible();
  await alice.click('[data-action=hangup]');
  await expect(carol.locator('.notice.ring')).toHaveCount(0, { timeout: 10_000 });
  await expect(carol.locator('.event.missed', { hasText: 'Missed call from Alice.' })).toBeVisible();
  // Declined: the caller hears so, and the call ends.
  await alice.click('[data-action=call][data-video="0"]');
  await carol.locator('.notice.ring [data-action=decline-call]').click();
  await expect(alice.locator('.notice', { hasText: 'declined the call' })).toBeVisible({ timeout: 10_000 });
  await expect(alice.locator('.call')).toHaveCount(0);

  // A channel call is a mesh: everyone connects to everyone, no hub in between.
  await openConv(alice, 'Plans');
  await openConv(bob, 'Plans');
  await alice.click('[data-action=call][data-video="1"]');
  await carol.locator('.notice.ring [data-action=join-call]').click();
  await bob.locator('.notice.ring [data-action=join-call]').click();
  for (const page of [alice, bob, carol]) await expect.poll(() => remoteVideos(page), { timeout: 30_000 }).toBe(2);
  await alice.click('[data-action=hangup]');
  // The others go on without Alice.
  await expect.poll(() => remoteVideos(bob), { timeout: 15_000 }).toBe(1);
  await bob.click('[data-action=hangup]');
  await expect(carol.locator('.call')).toHaveCount(0, { timeout: 15_000 });

  // Dave has no hub. His invite asks Alice to reply with hers (§9.2).
  const dave = await newUser('chromium');
  await createIdentity(dave, site.url);
  const daveLink = await invite(dave, 'Alice');
  await paste(alice, daveLink);
  await accept(alice, 'Dave');
  await expect(alice.locator('h1')).toContainText('Send this reply back');
  const reply = await alice.locator('textarea[readonly]').inputValue();
  await home(alice);
  await paste(dave, reply);
  await expect(dave.locator('.conv-item', { hasText: 'Alice' })).toBeVisible();
  await openConv(dave, 'Alice');
  await sendText(dave, 'no hub, still here');
  await openConv(alice, 'Dave');
  await expect(alice.locator('.msg', { hasText: 'no hub, still here' })).toBeVisible();

  // The hub restarts on the same port with the same key: everyone reconnects with the tickets
  // they already hold, and messages flow again.
  await hub.restart();
  await openConv(bob, 'Alice');
  await sendText(bob, 'after the restart');
  await openConv(alice, 'Bob');
  await expect(alice.locator('.msg', { hasText: 'after the restart' })).toBeVisible({ timeout: 60_000 });
});
