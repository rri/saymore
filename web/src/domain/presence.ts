// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/presence — whether a contact is online (UX H1, C1).
//
// Spec:
// - While this device is unlocked and the app is in front, it sends a sealed "here" signal to
//   each contact's active devices about every minute (and at once when it comes to the front or
//   a hub of theirs connects), through every hub of the 1:1 conversation.
// - A contact is online when one of their devices was heard from in the last 2.5 minutes; a
//   channel when any other member is. A device that hears from a contact answers right away, at
//   most every 30 seconds, so both learn quickly.
// - Otherwise they were last seen when last heard from, or when they last wrote (round 8): kept
//   across restarts, shown as "Last seen …" (lib/format `lastSeen`).
// - Hubs see that signals pass and when (THREAT T25), not what they say.
// Tests: tests/e2e/spec.spec.mjs (presence).


import type { HubConn } from '../net/hubconn.ts';
import { convHubs } from '../net/hubs.ts';
import { activeDevices } from '../proto/pool.ts';
import { isLocked, myPool } from './identity.ts';
import { onSignal, sendSignal } from './signals.ts';
import * as db from '../store/db.ts';
import { type Conv, app, changed, on } from './state.ts';

export const ONLINE_MS = 150_000;
const EVERY_MS = 60_000;
let lastSeen = new Map<string, number>();
const lastSent = new Map<string, number>();
let saveTimer: ReturnType<typeof setTimeout> | null = null;

on('load', async () => {
  lastSeen = new Map(Object.entries((await db.get<Record<string, number>>('kv', 'last-seen')) ?? {}));
});

/// They were around at `ts` (heard from, or wrote then).
export function noteSeen(pool: string, ts: number): void {
  if ((lastSeen.get(pool) ?? 0) >= ts) return;
  lastSeen.set(pool, Math.min(ts, Date.now()));
  saveTimer ??= setTimeout(() => {
    saveTimer = null;
    void db.put('kv', 'last-seen', Object.fromEntries(lastSeen));
  }, 2000);
}
/// When they were last seen, if ever.
export const seenAt = (pool: string): number | undefined => lastSeen.get(pool);

export const isOnline = (pool: string, now = Date.now()): boolean => now - (lastSeen.get(pool) ?? 0) < ONLINE_MS;
/// A 1:1's contact, or any other member of a channel.
export const convPresent = (c: Conv): boolean => c.members.some((m) => m !== myPool() && !c.left.includes(m) && isOnline(m));

function announce(c: Conv, only?: HubConn): void {
  const peer = c.members.find((m) => m !== myPool());
  const st = peer && app.pools.get(peer)?.st;
  if (!peer || !st) return;
  lastSent.set(peer, Date.now());
  for (const hub of convHubs(c)) {
    if (only && hub !== only) continue;
    for (const dev of activeDevices(st)) sendSignal(hub, dev, 'here', { conv: c.id });
  }
}

const directs = (): Conv[] => [...app.convs.values()].filter((c) => c.kind === 1 && c.peer && c.peer !== myPool() && app.contacts.has(c.peer));

/// Runs with the hub loop (every 5 s): tells each contact not told in the last 55 s.
function tick(): void {
  if (!app.identity?.pool || isLocked() || typeof document === 'undefined' || document.visibilityState !== 'visible') return;
  const now = Date.now();
  for (const c of directs()) if (now - (lastSent.get(c.peer!) ?? 0) > EVERY_MS - 5_000) announce(c);
}

onSignal('here', (_c, _from, fromPool, conv) => {
  const was = isOnline(fromPool);
  noteSeen(fromPool, Date.now());
  if (!was) changed();
  if (Date.now() - (lastSent.get(fromPool) ?? 0) > 30_000 && document.visibilityState === 'visible') announce(conv);
});
on('hub-open', (c: HubConn) => {
  for (const conv of directs()) if (convHubs(conv).includes(c)) announce(conv, c);
});
on('hubs-tick', () => tick());
// Someone falling silent changes what the list shows.
if (typeof setInterval === 'function') setInterval(() => app.identity?.pool && changed(), 30_000);
if (typeof document !== 'undefined') document.addEventListener('visibilitychange', () => document.visibilityState === 'visible' && tick());
