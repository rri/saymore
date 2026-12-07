// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/push — notifications from the system when saymore isn't open (round 7).
//
// Spec:
// - Opt-in per device (Options → Notifications). Turning it on asks the system's permission,
//   makes this device's own VAPID key (P-256), subscribes with it, and hands the subscription
//   and the VAPID private key to every own hub (PUSH_SUB), again whenever one connects: any of
//   them can then push to this device. Turning it off unsubscribes and tells the hubs.
// - Every connected hub hears whether saymore is on screen here (FOREGROUND): hubs push only to
//   devices that aren't. The message itself reaches the push service still sealed; the service
//   worker opens it (sw.ts).
// - Needs a hub of this identity (own or shared) and, on iPhones and iPads, saymore on the home
//   screen. Setup, and linking a device, ask for them by default (round 8): the permission at
//   once, the subscription as soon as an own hub connects; a refusal leaves them off.
// Tests: tests/e2e/push.spec.mjs (a stand-in push service), hub push tests (RFC 8291).

import { type Bytes, eq, unb64url, utf8 } from '../lib/bytes.ts';
import type { HubConn } from '../net/hubconn.ts';
import { ownHubs } from '../net/hubs.ts';
import * as F from '../proto/frames.ts';
import * as db from '../store/db.ts';
import { ownTickets } from './pool.ts';
import { app, changed, on } from './state.ts';

interface PushState {
  on: boolean;
  endpoint: string;
  p256dh: Bytes;
  auth: Bytes;
  /// This device's VAPID key: private scalar and public point.
  vapid: Bytes;
  vapidPub: Bytes;
}

let state: PushState | null = null;

export const pushSupported = (): boolean => 'serviceWorker' in navigator && 'PushManager' in globalThis && 'Notification' in globalThis;
export const pushOn = (): boolean => !!state?.on;

/// Asked for at setup (round 8): switched on once permission is given and an own hub exists.
let wanted = false;

on('load', async () => {
  state = (await db.get<PushState>('kv', 'push')) ?? null;
  wanted = (await db.get<boolean>('kv', 'push-wanted')) ?? false;
});

/// At setup, with the user's tap: asks the system's permission (iOS asks only during a tap). A
/// refusal leaves notifications off until turned on in Options.
export async function askPushAtSetup(): Promise<void> {
  if (!pushSupported()) return;
  wanted = (await Notification.requestPermission()) === 'granted';
  await db.put('kv', 'push-wanted', wanted);
}

/// Finishes what setup asked for, once there's a hub to give the subscription to.
async function completeWanted(): Promise<void> {
  if (!wanted || state?.on || !pushSupported() || Notification.permission !== 'granted' || !ownTickets().length) return;
  try {
    await enablePush();
  } catch {
    /* tried again at the next hub connection */
  }
}

async function vapidKeys(): Promise<{ d: Bytes; pub: Bytes }> {
  if (state?.vapid?.length === 32) return { d: state.vapid, pub: state.vapidPub };
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  return { d: unb64url(jwk.d!), pub: new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)) };
}

/// Turns notifications on for this device.
export async function enablePush(): Promise<void> {
  if (!pushSupported()) throw new Error('This browser can’t show notifications from saymore. On an iPhone or iPad, add saymore to your home screen first, then open it from there.');
  if (!ownTickets().length) throw new Error('Notifications come through your own hub, and you don’t have one yet.');
  if ((await Notification.requestPermission()) !== 'granted') throw new Error('Notifications are blocked for saymore. Allow them in your browser’s or system’s settings, then try again.');
  const reg = await navigator.serviceWorker.ready;
  const v = await vapidKeys();
  let sub = await reg.pushManager.getSubscription();
  if (sub && !(sub.options.applicationServerKey && eq(new Uint8Array(sub.options.applicationServerKey), v.pub))) {
    await sub.unsubscribe();
    sub = null;
  }
  sub ??= await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: v.pub as BufferSource });
  const keys = sub.toJSON().keys ?? {};
  await useSubscription({ endpoint: sub.endpoint, p256dh: unb64url(keys.p256dh ?? ''), auth: unb64url(keys.auth ?? '') }, v);
}

/// Takes a subscription and hands it to the own hubs. Exported for tests (a stand-in push
/// service; headless browsers have no real one).
export async function useSubscription(s: { endpoint: string; p256dh: Bytes; auth: Bytes }, v?: { d: Bytes; pub: Bytes }): Promise<void> {
  const keys = v ?? (await vapidKeys());
  state = { on: true, endpoint: s.endpoint, p256dh: s.p256dh, auth: s.auth, vapid: keys.d, vapidPub: keys.pub };
  await db.put('kv', 'push', state);
  for (const c of ownHubs()) give(c);
  changed();
}

export async function disablePush(): Promise<void> {
  try {
    await (await (await navigator.serviceWorker.ready).pushManager.getSubscription())?.unsubscribe();
  } catch {
    /* already gone */
  }
  if (state) state = { ...state, on: false };
  wanted = false;
  await db.put('kv', 'push-wanted', false);
  await db.put('kv', 'push', state);
  for (const c of ownHubs()) give(c);
  changed();
}

function give(c: HubConn): void {
  const s = state;
  c.send({ t: F.PUSH_SUB, vals: s?.on ? [utf8(s.endpoint), s.p256dh, s.auth, s.vapid] : [new Uint8Array()] });
}

const onScreen = (): boolean => document.visibilityState === 'visible';
/// Members only: a guest session (pairing, redeeming) waits for one answer, and a refusal of
/// this would be taken for it.
const foreground = (c: HubConn): void => {
  if (c.member) c.send({ t: F.FOREGROUND, vals: [onScreen() ? 1 : 0] });
};

// A device that just joined (linked by camera) has its identity's hubs from now on.
on('own-pool', () => void completeWanted());
on('hub-open', (c: HubConn) => {
  foreground(c);
  // An own hub (re)connected: it may have restarted, or be new.
  if (state?.on && ownHubs().includes(c)) give(c);
  else void completeWanted();
});
document.addEventListener('visibilitychange', () => {
  for (const c of app.hubs.values()) if (c.state === 'open') foreground(c);
});

/// Diagnostics and tests: whether this device asked for notifications.
(globalThis as { saymorePush?: unknown }).saymorePush = { useSubscription, on: pushOn };
