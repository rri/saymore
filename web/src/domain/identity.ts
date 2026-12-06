// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/identity — this device's identity: loading, creating, joining, unlocking, the
// device lock, names, preferences, and erasing.
//
// Spec:
// - `load()` opens storage (UX W5 on failure), reads the identity, preferences and data, then lets
//   other modules load theirs ('load' event), and sets `app.ready`.
// - `createIdentity(name)` makes the device key and a genesis log; the pool ID is BLAKE3 of the
//   key. Box keys follow ('own-pool' → keyring, R1).
// - `createDeviceKey()` makes a key for a device that will join by camera (J1);
//   `cancelJoin()` discards it (J1 Back).
// - `unlockApp(pin?)` opens the key (device lock or legacy PIN, converted once) and emits
//   'unlocked'.
// - Names: this device names itself ("Chrome on Linux"); names learned from own devices are
//   kept (64 hex key → at most 60 characters). Display name: at most 100 characters.
// - `wipeDevice(reason)` closes hubs, clears storage, remembers the reason (W4) and reloads.
// Tests: tests/unit/domain.test.mjs (names), browser tests.

import { blake3, replayPool } from '../core/wasm.ts';
import { type StoredKey, createKey, relock, signWith, unlock } from '../crypto/keys.ts';
import { type Bytes, ZERO32, hex, unhex } from '../lib/bytes.ts';
import type { Me } from '../net/hubconn.ts';
import { type OpKind, type PoolState, TAG_OP, encodeLog, encodeOp, encodeOpBody } from '../proto/pool.ts';
import * as db from '../store/db.ts';
import { setPoolLog } from './pool.ts';
import { type Contact, type Conv, type FetchSettings, type Identity, type Msg, type Profile, app, changed, emit } from './state.ts';

export const myPool = (): string => app.identity!.pool;

export const myPub = (): Bytes => app.identity!.stored.pub;

export const myState = (): PoolState | undefined => app.pools.get(myPool())?.st;

export async function sign(tag: string, body: Bytes): Promise<Bytes> {
  if (!app.key) throw new Error('locked');
  return signWith(app.key, tag, body);
}

/// This device as hub connections see it.
export const me: Me = {
  get pub() {
    return myPub();
  },
  get pool() {
    return unhex(myPool());
  },
  log: () => app.pools.get(myPool())?.log ?? new Uint8Array(),
  sign: (t, b) => sign(t, b),
};

export async function load(): Promise<void> {
  try {
    await db.openDb();
  } catch (e) {
    app.storageError = (e as Error).message;
    app.ready = true;
    changed();
    return;
  }
  app.identity = (await db.get<Identity>('kv', 'identity')) ?? null;
  app.profile = (await db.get<Profile>('kv', 'profile')) ?? app.profile;
  const fs = await db.get<Partial<FetchSettings>>('kv', 'fetch-settings');
  app.fetchSettings = { weeks: fs?.weeks ?? 2, limit: fs?.limit ?? true };
  app.deviceNames = (await db.get<Record<string, string>>('kv', 'device-names')) ?? {};
  await emit('load');
  for (const k of await db.keys('pools')) {
    const log = await db.get<Bytes>('pools', k);
    if (!log) continue;
    try {
      app.pools.set(k, { log, st: replayPool(log) });
    } catch {
      /* an invalid stored log is ignored; a fresh one arrives from a hub */
    }
  }
  for (const c of await db.all<Contact>('contacts')) app.contacts.set(c.pool, c);
  for (const c of await db.all<Conv>('convs')) {
    app.convs.set(c.id, c);
    const ms = (await db.byIndex<Msg>('msgs', 'conv', c.id)).sort((a, b) => a.ts - b.ts);
    app.msgs.set(c.id, ms);
  }
  app.ready = true;
  changed();
}

export const isLocked = (): boolean => !!app.identity && (!app.key || app.screenLocked);

/// How long saymore may be out of view before the device lock asks again.
export const LOCK_AFTER_MS = 60_000;

/// Closes the app behind the lock screen, if the device lock is on and no call is under way.
export function lockScreen(): void {
  if (lockKind() !== 'device' || !app.key || app.call) return;
  app.screenLocked = true;
  changed();
}

export const lockKind = (): StoredKey['lock'] => app.identity?.stored.lock ?? 'none';

/// Opens this device's key: asks for the device's own unlock when the device lock is on. An
/// older device locked with a PIN gives its PIN once and is then converted to no lock.
export async function unlockApp(pin?: string): Promise<void> {
  const id = app.identity!;
  if (app.key && app.screenLocked) {
    // The lock screen over a running app: the device's unlock opens it again.
    await unlock(id.stored);
    app.screenLocked = false;
    changed();
    return;
  }
  app.key = await unlock(id.stored, pin);
  if (id.stored.lock === 'pin') {
    app.identity = { ...id, stored: await relock(id.stored, 'none', pin) };
    await db.put('kv', 'identity', app.identity);
  }
  changed();
  void db.requestPersistence();
  await emit('unlocked');
}

/// Turns the device lock on (setting it up with the device's unlock) or off (D37).
export async function setDeviceLock(on: boolean): Promise<void> {
  const id = app.identity!;
  app.identity = { ...id, stored: await relock(id.stored, on ? 'device' : 'none') };
  await db.put('kv', 'identity', app.identity);
  changed();
}

/// Asks for the device's unlock, if the device lock is on, before a sensitive change.
export async function confirmPresence(): Promise<void> {
  if (lockKind() === 'device') await unlock(app.identity!.stored);
}

/// This browser and system in words: "Safari on iOS", "Firefox on Linux".
export function thisDeviceName(): string {
  const ua = navigator.userAgent;
  const os = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1) ? 'iOS' : /Android/.test(ua) ? 'Android' : /CrOS/.test(ua) ? 'ChromeOS' : /Mac OS X|Macintosh/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'an unknown system';
  const browser = /Edg\//.test(ua) ? 'Edge' : /SamsungBrowser/.test(ua) ? 'Samsung Internet' : /Firefox|FxiOS/.test(ua) ? 'Firefox' : /OPR\//.test(ua) ? 'Opera' : /Chrome|CriOS/.test(ua) ? 'Chrome' : /Safari/.test(ua) ? 'Safari' : 'A browser';
  return `${browser} on ${os}`;
}

/// Records device names learned from another device (through a hub or a fetch).
export async function addDeviceNames(names: Record<string, string>): Promise<void> {
  let changedAny = false;
  for (const [k, v] of Object.entries(names ?? {})) {
    if (!/^[0-9a-f]{64}$/.test(k) || typeof v !== 'string' || app.deviceNames[k] === v) continue;
    app.deviceNames[k] = v.slice(0, 60);
    changedAny = true;
  }
  if (changedAny) {
    await db.put('kv', 'device-names', app.deviceNames);
    changed();
  }
}

async function nameThisDevice(): Promise<void> {
  app.deviceNames = { ...app.deviceNames, [hex(myPub())]: thisDeviceName() };
  await db.put('kv', 'device-names', app.deviceNames);
}

export async function setDisplayName(name: string): Promise<void> {
  app.profile = { name: name.trim().slice(0, 100), ts: Date.now() };
  await db.put('kv', 'profile', app.profile);
  void emit('own-data');
  changed();
}

export async function setFetchSettings(s: Partial<FetchSettings>): Promise<void> {
  app.fetchSettings = { ...app.fetchSettings, ...s };
  await db.put('kv', 'fetch-settings', app.fetchSettings);
  changed();
}

/// Creates a new identity: a pool whose genesis key is this device.
export async function createIdentity(name: string): Promise<void> {
  const { stored, key } = await createKey();
  app.key = key;
  const pool = blake3(stored.pub);
  const body = { pool, prev: ZERO32, seq: 0, ts: Date.now(), kind: { t: 'genesis', key: stored.pub } as OpKind };
  const sig = await signWith(key, TAG_OP, encodeOpBody(body));
  const log = encodeLog([encodeOp({ body, sigs: [[stored.pub, sig]] })]);
  app.identity = { stored, pool: hex(pool), created: Date.now() };
  await db.put('kv', 'identity', app.identity);
  await setPoolLog(hex(pool), log);
  await nameThisDevice();
  if (name.trim()) await setDisplayName(name);
  void db.requestPersistence();
  changed();
}

/// Creates this device's key before it joins an identity by fetching from another device
/// (D33): the pool, display name and the rest arrive with the link code.
export async function createDeviceKey(): Promise<void> {
  const { stored, key } = await createKey();
  app.key = key;
  app.identity = { stored, pool: '', created: Date.now() };
  await db.put('kv', 'identity', app.identity);
  await nameThisDevice();
  void db.requestPersistence();
  changed();
}

/// J1 Back: a device that hasn't joined yet forgets its key and returns to the welcome screen.
export async function cancelJoin(): Promise<void> {
  if (app.identity?.pool) return;
  app.identity = null;
  app.key = null;
  await db.del('kv', 'identity');
  changed();
}

export async function wipeDevice(reason: string): Promise<void> {
  for (const c of app.hubs.values()) c.close();
  await db.wipe();
  if (reason) localStorage.setItem('saymore-wiped', reason);
  location.reload();
}
