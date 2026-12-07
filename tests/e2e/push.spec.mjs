// SPDX-License-Identifier: AGPL-3.0-only
// Notifications (round 7): a hub pushes a message to its pool's device that isn't on screen,
// through the device's push service (here a stand-in on this machine), encrypted for the
// subscription (RFC 8291) and signed with the device's VAPID key; the service worker opens the
// still-sealed message and shows who wrote and what. A device on screen gets no push.
import { test, expect, chromium } from '@playwright/test';
import { createServer } from 'node:http';
import { createECDH, createDecipheriv, hkdfSync } from 'node:crypto';
import { serveDist, startHub } from './harness.mjs';
import { accept, createIdentity, invite, openConv, paste, sendText } from './steps.mjs';

let site, hub, push, browsers = [];
const got = [];
test.beforeAll(async () => {
  site = await serveDist();
  hub = await startHub(site.url, 'bob-push');
  push = createServer((req, res) => {
    const parts = [];
    req.on('data', (d) => parts.push(d));
    req.on('end', () => {
      got.push({ path: req.url, headers: req.headers, body: Buffer.concat(parts) });
      res.writeHead(201).end();
    });
  });
  await new Promise((ok) => push.listen(0, '127.0.0.1', ok));
});
test.afterAll(async () => {
  for (const b of browsers) await b.close();
  hub?.stop();
  site?.close();
  push?.close();
});

/// `notify`: the full browser in its new headless mode (the headless shell has no
/// notifications), with permission to show them.
async function user(notify = false) {
  const b = await chromium.launch(notify ? { channel: 'chromium' } : { args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'] });
  browsers.push(b);
  const ctx = await b.newContext();
  if (notify) await ctx.grantPermissions(['notifications'], { origin: site.url.replace(/\/$/, '') });
  ctx.on('serviceworker', (w) => w.on('console', (m) => m.type() === 'error' && console.log('[sw]', m.text())));
  return ctx.newPage();
}

/// RFC 8291: the payload of an aes128gcm body, with the subscription's private key and auth.
function decrypt(body, uaPriv, auth) {
  const salt = body.subarray(0, 16);
  const idlen = body[20];
  const asPub = body.subarray(21, 21 + idlen);
  const ct = body.subarray(21 + idlen);
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(uaPriv);
  const secret = ecdh.computeSecret(asPub);
  const info = (s) => Buffer.from(s + '\0');
  const ikm = Buffer.from(hkdfSync('sha256', secret, auth, Buffer.concat([info('WebPush: info'), ecdh.getPublicKey(), asPub]), 32));
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, info('Content-Encoding: aes128gcm'), 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, info('Content-Encoding: nonce'), 12));
  const d = createDecipheriv('aes-128-gcm', cek, nonce);
  d.setAuthTag(ct.subarray(ct.length - 16));
  const plain = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  return plain.subarray(0, plain.lastIndexOf(2));
}

/// Hides or shows the page, as the system does when another app comes forward.
const screen = (page, on) =>
  page.evaluate((on) => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (on ? 'visible' : 'hidden') });
    document.dispatchEvent(new Event('visibilitychange'));
  }, on);

test('a message wakes a device that isn’t open, and its worker shows who wrote and what', async () => {
  test.setTimeout(180_000);
  const bob = await user(true);
  await createIdentity(bob, site.url, 'Bob');
  await paste(bob, hub.pair());
  await bob.click('[data-action=pair]');
  await expect(bob.locator('.notice', { hasText: 'Your hub has been paired with your identity.' })).toBeVisible();
  await expect.poll(() => bob.evaluate(async () => (await navigator.serviceWorker.getRegistration())?.active?.state)).toBe('activated');
  const alice = await user();
  await createIdentity(alice, await invite(bob, 'Alice'), 'Alice');
  await accept(alice, 'Bob');
  await openConv(alice, 'Bob');
  await sendText(alice, 'first');
  await openConv(bob, 'Alice');
  await expect(bob.locator('.msg', { hasText: 'first' })).toBeVisible();

  // Bob's subscription, with keys the test holds (a stand-in for the browser's push service).
  const ua = createECDH('prime256v1');
  ua.generateKeys();
  const auth = Buffer.from('0123456789abcdef');
  const endpoint = `http://127.0.0.1:${push.address().port}/push/bob`;
  await bob.evaluate(({ endpoint, p256dh, auth }) => globalThis.saymorePush.useSubscription({ endpoint, p256dh: new Uint8Array(p256dh), auth: new Uint8Array(auth) }), { endpoint, p256dh: [...ua.getPublicKey()], auth: [...auth] });

  // On screen: no push.
  await sendText(alice, 'while you look');
  await expect(bob.locator('.msg', { hasText: 'while you look' })).toBeVisible();
  await bob.waitForTimeout(2000);
  expect(got).toHaveLength(0);

  // Away: Alice's message is pushed, sealed twice over.
  await screen(bob, false);
  await bob.waitForTimeout(500);
  await sendText(alice, 'Are you there? 🌙');
  await expect.poll(() => got.length, { timeout: 20_000 }).toBe(1);
  const req = got[0];
  expect(req.path).toBe('/push/bob');
  expect(req.headers['content-encoding']).toBe('aes128gcm');
  expect(req.headers.ttl).toBe('86400');
  expect(req.headers.authorization).toMatch(/^vapid t=[\w-]+\.[\w-]+\.[\w-]+, k=[\w-]+$/);
  const payload = decrypt(req.body, ua.getPrivateKey(), auth);
  expect([payload[0], payload[1]]).toEqual([1, 1]);
  expect(payload.includes(Buffer.from('Are you there?'))).toBe(false);

  // Bob's worker opens it and shows it.
  const shown = () => bob.evaluate(async () => (await (await navigator.serviceWorker.ready).getNotifications()).map((n) => `${n.title}|${n.body}`));
  // Handed to the worker as a push would be (again if a busy machine lost it: same tag, shown once).
  const deliver = async (p, want) => {
    await expect
      .poll(
        async () => {
          await bob.evaluate(async (p) => (await navigator.serviceWorker.ready).active.postMessage({ t: 'push', data: new Uint8Array(p) }), [...p]);
          await bob.waitForTimeout(1000);
          return shown();
        },
        { timeout: 30_000 },
      )
      .toContain(want);
  };
  await deliver(payload, 'Alice|Are you there? 🌙');

  // Receipts and other housekeeping wake nobody.
  await sendText(bob, 'here');
  await bob.waitForTimeout(2000);
  expect(got).toHaveLength(1);

  // A call rings at once (short-lived, urgent), and the worker shows who is calling.
  await alice.click('[data-action=call][data-video="1"]');
  await expect.poll(() => got.length, { timeout: 20_000 }).toBe(2);
  expect(got[1].headers.ttl).toBe('60');
  expect(got[1].headers.urgency).toBe('high');
  const ring = decrypt(got[1].body, ua.getPrivateKey(), auth);
  expect([ring[0], ring[1]]).toEqual([1, 4]);
  await deliver(ring, 'Alice is calling|Video call');
  // The conversation keeps the call.
  await expect(alice.locator('.event', { hasText: 'You started a video call.' })).toBeVisible();
});
