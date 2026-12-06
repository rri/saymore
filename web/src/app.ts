// SPDX-License-Identifier: AGPL-3.0-only
// The app model: this device's identity, its pool and contacts, conversations, and the hubs
// that carry them. The UI (ui.ts) renders `app` and calls the actions exported here.
//
// The hub rule (D1) is enforced on this side too: the app only ever connects to hubs whose
// keys are active hubs of a pool that shares a conversation with this one (or its own pool),
// plus the single hub named in an invite or pairing link while redeeming it.

import { blake3, checkInvite, checkMessage, checkReply, checkRoster, compare, dmId, mergePool, redeemToken, replayPool, replyMac, verify } from './core.ts';
import * as db from './db.ts';
import * as F from './frames.ts';
import { type ConnState, HubConn, type Me } from './hubconn.ts';
import { openFile, seal, sealFile } from './e2e.ts';
import { type FrameKeys, type Stats, frameTransform } from './callcrypt.ts';
import { callKeys, ensureKeys, loadKeyring, onRetry, openBytes, openContent, rotatePoolBox, sealBytes, sealContent } from './keyring.ts';
import { type StoredKey, createKey, importSeed, random, recoveryKey, relock, signWith, unlock } from './keys.ts';
import {
  type Bytes,
  type Content,
  type Frame,
  type Invite,
  type Message,
  type Op,
  type OpKind,
  type PoolState,
  type Reply,
  type Roster,
  type Ticket,
  InviteKind,
  Role,
  TAG_INVITE,
  TAG_JOIN,
  TAG_MSG,
  TAG_OP,
  TAG_REPLY,
  TAG_ROSTER,
  ZERO32,
  b64url,
  concat,
  decodeInvite,
  decodeLog,
  decodeMessage,
  decodeOp,
  decodeReply,
  decodeRoster,
  encodeInvite,
  encodeLog,
  encodeMessage,
  encodeOp,
  encodeOpBody,
  encodeReply,
  encodeRoster,
  eq,
  hex,
  inviteBody,
  isActive,
  isSuspended,
  joinStatement,
  messageBody,
  quorum,
  replyBody,
  replyMacInput,
  rosterBody,
  unb64url,
  unhex,
  votingKeys,
} from './wire.ts';

export const INVITE_TTL_MS = 7 * 24 * 3600 * 1000;
export const GRACE_MS = 3600 * 1000;

export interface Identity {
  stored: StoredKey;
  /// Empty while a new device waits to join an identity (D33).
  pool: string;
  created: number;
}
/// Your display name, shown only on your own devices (D36).
export interface Profile {
  name: string;
  ts: number;
}
/// Sync preferences: what this device sends by camera (D32).
export interface FetchSettings {
  /// Recent conversations: weeks back, or 0 for everything.
  weeks: 0 | 1 | 2 | 4;
  /// Leave attachments out of camera syncs (the direct connection still carries them).
  limit: boolean;
}
export interface Contact {
  pool: string;
  name: string;
  added: number;
  /// This identity lets them use its hubs (D42).
  shareHub?: boolean;
  /// They let this identity use theirs.
  theyShare?: boolean;
}
export interface Conv {
  id: string;
  kind: 1 | 2;
  peer?: string;
  roster?: string; // hex of encoded roster
  members: string[];
  left: string[];
  name?: string; // local name for a channel
  cursors: Record<string, number>;
  unread: number;
  last: number;
  readReceipts?: boolean;
}
export interface Msg {
  id: string;
  conv: string;
  bytes: Bytes;
  ts: number;
  pool: string;
  status: 'pending' | 'hub' | 'delivered' | 'read' | 'received';
  read?: boolean;
  /// Hubs known to hold this message.
  hubs?: string[];
  /// The readable content (D41): opened from the sealed message, or as sent.
  plain?: Content;
  /// Sealed with a key this device doesn't hold yet; opened when it arrives.
  locked?: boolean;
}
export interface Issued {
  secret: string;
  kind: InviteKind;
  note: string;
  created: number;
  expiry: number;
  needsReply: boolean;
  bound: string;
  used?: boolean;
}

type Listener = () => void;

export const app = {
  ready: false,
  storageError: '' as string,
  identity: null as Identity | null,
  profile: { name: '', ts: 0 } as Profile,
  fetchSettings: { weeks: 2, limit: true } as FetchSettings,
  /// Friendly names of this identity's devices ("Safari on iOS"), by public key (hex).
  deviceNames: {} as Record<string, string>,
  /// Pool changes still waiting for other devices' signatures, offered when they fetch.
  outgoing: [] as Op[],
  key: null as CryptoKey | null,
  pools: new Map<string, { log: Bytes; st: PoolState }>(),
  contacts: new Map<string, Contact>(),
  convs: new Map<string, Conv>(),
  msgs: new Map<string, Msg[]>(),
  hubs: new Map<string, HubConn>(),
  issued: [] as Issued[],
  proposals: new Map<string, { op: Op; token: string }>(),
  hubAdmin: new Map<string, Record<string, string>>(),
  notices: [] as { id: number; text: string; kind: 'info' | 'error' }[],
  call: null as null | {
    conv: string;
    hub: string;
    pc: RTCPeerConnection;
    local: MediaStream;
    remote: Map<string, MediaStream>;
    participants: string[];
    /// Direct device-to-device (D2) rather than through the hub's SFU.
    direct?: { peer: Bytes };
    video: boolean;
  },
  incomingCalls: new Map<string, { from: string; ts: number; fromKey?: Bytes; offer?: string; video?: boolean }>(),
  blobUrls: new Map<string, string>(),
  transfers: new Map<string, { done: number; total: number }>(),
  pendingLink: null as null | { kind: 'i' | 'r' | 'h'; data: Bytes },
  /// Each hub's owner pool, from its attestation (hex → hex).
  hubOwners: {} as Record<string, string>,
  /// Hubs shared with this identity that the user switched off (they stay off).
  disabledHubs: [] as string[],
  /// The own hub this device uses (D42): kept while it works.
  primaryHub: '' as string,
};

const listeners: Listener[] = [];
export const subscribe = (l: Listener): void => void listeners.push(l);
let scheduled = false;
export function changed(): void {
  if (scheduled) return;
  scheduled = true;
  queueMicrotask(() => {
    scheduled = false;
    for (const l of listeners) l();
  });
}
let noticeId = 0;
export function notify(text: string, kind: 'info' | 'error' = 'info'): void {
  const id = ++noticeId;
  app.notices.push({ id, text, kind });
  changed();
  setTimeout(() => {
    app.notices = app.notices.filter((n) => n.id !== id);
    changed();
  }, 6000);
}

// ---- identity -------------------------------------------------------------------------------

export const myPool = (): string => app.identity!.pool;
export const myPub = (): Bytes => app.identity!.stored.pub;
export const myState = (): PoolState | undefined => app.pools.get(myPool())?.st;

async function sign(tag: string, body: Bytes): Promise<Bytes> {
  if (!app.key) throw new Error('locked');
  return signWith(app.key, tag, body);
}

const me: Me = {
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
  app.issued = (await db.get<Issued[]>('kv', 'issued')) ?? [];
  await loadKeyring();
  app.hubOwners = (await db.get<Record<string, string>>('kv', 'hub-owners')) ?? {};
  app.disabledHubs = (await db.get<string[]>('kv', 'disabled-hubs')) ?? [];
  app.primaryHub = (await db.get<string>('kv', 'primary-hub')) ?? '';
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

export const isLocked = (): boolean => !!app.identity && !app.key;

export const lockKind = (): StoredKey['lock'] => app.identity?.stored.lock ?? 'none';

/// Opens this device's key: asks for the device's own unlock when the device lock is on. An
/// older device locked with a PIN gives its PIN once and is then converted to no lock.
export async function unlockApp(pin?: string): Promise<void> {
  const id = app.identity!;
  app.key = await unlock(id.stored, pin);
  if (id.stored.lock === 'pin') {
    app.identity = { ...id, stored: await relock(id.stored, 'none', pin) };
    await db.put('kv', 'identity', app.identity);
  }
  changed();
  void db.requestPersistence();
  checkOwnStatus();
  void ensureKeys();
  connectHubs();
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
  scheduleSync();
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

/// Stores a pool log if it's valid, merged with the stored one (fork choice plus joins moved
/// across, D33). Returns whether anything changed.
export async function setPoolLog(pool: string, log: Bytes): Promise<boolean> {
  let st: PoolState;
  try {
    st = replayPool(log);
  } catch {
    return false;
  }
  if (hex(st.pool) !== pool) return false;
  const cur = app.pools.get(pool);
  if (cur) {
    try {
      log = mergePool(cur.log, log);
    } catch {
      return false;
    }
    if (eq(log, cur.log)) return false;
    st = replayPool(log);
  }
  app.pools.set(pool, { log, st });
  await db.put('pools', pool, log);
  if (pool === app.identity?.pool) {
    checkOwnStatus();
    void ensureKeys();
  }
  reconcileShared();
  changed();
  return true;
}

export function ownStatus(): 'ok' | 'joining' | 'suspended' | 'removed' {
  const st = myState();
  if (!st || !app.identity?.pool) return 'joining';
  const pub = myPub();
  if (st.removed.some((r) => eq(r.key, pub))) return 'removed';
  if (isSuspended(st, pub)) return 'suspended';
  if (isActive(st, pub, Role.Device)) return 'ok';
  return 'joining';
}

/// Remote wipe (D13): a device removed from its pool erases its local data.
function checkOwnStatus(): void {
  if (ownStatus() === 'removed') void wipeDevice('This device was removed from your identity, so its data was erased.');
}

export async function wipeDevice(reason: string): Promise<void> {
  for (const c of app.hubs.values()) c.close();
  await db.wipe();
  localStorage.setItem('saymore-wiped', reason);
  location.reload();
}

/// Whether a message author is acceptable at `ts` (PoolState::accepts_author).
export function acceptsAuthor(st: PoolState, key: Bytes, ts: number): boolean {
  const k = st.keys.find((i) => eq(i.key, key));
  if (k) return k.role !== Role.Recovery && !isSuspended(st, key);
  return st.removed.some((r) => eq(r.key, key) && r.role !== Role.Recovery && ts + GRACE_MS > r.ts);
}

// ---- pool operations ------------------------------------------------------------------------

export async function newOp(kind: OpKind, extraSigners: { key: CryptoKey; pub: Bytes }[] = []): Promise<Op> {
  const st = myState()!;
  const body = { pool: st.pool, prev: st.head, seq: st.seq + 1, ts: Math.max(Date.now(), st.headTs), kind };
  const b = encodeOpBody(body);
  const sigs: [Bytes, Bytes][] = [];
  if (!(kind.t === 'contest' || kind.t === 'resolve') || extraSigners.length === 0) sigs.push([myPub(), await sign(TAG_OP, b)]);
  for (const s of extraSigners) sigs.push([s.pub, await signWith(s.key, TAG_OP, b)]);
  return { body, sigs };
}

/// Applies a complete operation locally and pushes the new log to every own hub; an
/// operation still needing signatures goes out as a proposal.
export async function submitOp(op: Op): Promise<void> {
  const cur = app.pools.get(myPool())!;
  const ops = [...decodeLog(cur.log), encodeOp(op)];
  const log = encodeLog(ops);
  let ok = false;
  try {
    replayPool(log);
    ok = true;
  } catch {
    /* needs more signatures */
  }
  if (ok) {
    await setPoolLog(myPool(), log);
    // Every connected hub that carries this pool's conversations needs its current state (to stop
    // serving a suspended key at once), not only its own hubs: a pool may have none.
    for (const c of app.hubs.values()) if (c.state === 'open') c.send({ t: F.OPS, vals: [log] });
  } else {
    for (const c of ownHubs()) c.send({ t: F.PROPOSE, vals: [encodeOp(op)] });
    keepOutgoing(op);
    notify(ownHubs().length ? 'Waiting for approval on your other device.' : 'Waiting for approval on your other device. To send it there, use Sync with another device (Settings → Devices).');
  }
}

/// Keeps a proposal for fetching devices to co-sign (merging signatures on the same change).
function keepOutgoing(op: Op): void {
  const h = hex(blake3(encodeOpBody(op.body)));
  const cur = app.outgoing.find((o) => hex(blake3(encodeOpBody(o.body))) === h);
  if (cur) for (const sg of op.sigs) if (!cur.sigs.some(([k]) => eq(k, sg[0]))) cur.sigs.push(sg);
  if (!cur) app.outgoing.push(op);
}

/// Takes a proposal from another device (fetched or through a hub): applies it if it now has
/// enough signatures, otherwise asks this device's user to approve it.
export async function takeProposal(op: Op): Promise<void> {
  if (hex(op.body.pool) !== myPool()) return;
  const h = hex(blake3(encodeOpBody(op.body)));
  const mine = app.outgoing.find((o) => hex(blake3(encodeOpBody(o.body))) === h);
  const sigs = [...(mine?.sigs ?? []), ...op.sigs].filter((sg, i, all) => all.findIndex((x) => eq(x[0], sg[0])) === i);
  const merged: Op = { body: op.body, sigs };
  const cur = app.pools.get(myPool())!;
  try {
    const log = encodeLog([...decodeLog(cur.log), encodeOp(merged)]);
    replayPool(log);
    await setPoolLog(myPool(), log);
    app.outgoing = app.outgoing.filter((o) => o !== mine);
    app.proposals.delete(h);
    for (const c of app.hubs.values()) if (c.state === 'open') c.send({ t: F.OPS, vals: [log] });
    changed();
    return;
  } catch {
    /* still short of signatures */
  }
  if (!sigs.some(([k]) => eq(k, myPub()))) app.proposals.set(h, { op: merged, token: '' });
  else keepOutgoing(merged);
  changed();
}

export async function setRecovery(code: string): Promise<void> {
  const r = await recoveryKey(code);
  await submitOp(await newOp({ t: 'recovery', key: r.pub }, [r]));
}

/// Lets one new device join by fetching from this one (D33): adds a one-time admit key, valid
/// for 15 minutes, and returns its seed for the link code. Needs a recovery code first (D14).
export async function createAdmit(): Promise<Bytes> {
  const st = myState()!;
  if (!st.recovery) throw new Error('needs-recovery');
  const seed = random(32);
  const ak = await importSeed(seed);
  await submitOp(await newOp({ t: 'admit', key: ak.pub, expiry: Date.now() + 15 * 60_000 }, [ak]));
  if (!myState()!.admits.some((a) => eq(a.key, ak.pub))) throw new Error('Approve the new device on your other device first.');
  return seed;
}

/// Joins this new device to an identity from a fetched pool log and admit seed (D33).
export async function joinWith(log: Bytes, seed: Bytes): Promise<void> {
  const st = replayPool(log);
  const ak = await importSeed(seed);
  if (!st.admits.some((a) => eq(a.key, ak.pub))) throw new Error('This link code was already used or has expired. Show a new one.');
  const t = Math.max(Date.now(), st.headTs);
  const stmt = joinStatement(st.pool, ak.pub, myPub(), t);
  const kind: OpKind = { t: 'join', key: myPub(), admit: ak.pub, at: t, byAdmit: await signWith(ak.key, TAG_JOIN, stmt), byKey: await sign(TAG_JOIN, stmt) };
  const joined = encodeLog([...decodeLog(log), encodeOp({ body: { pool: st.pool, prev: st.head, seq: st.seq + 1, ts: t, kind }, sigs: [] })]);
  replayPool(joined);
  const pool = hex(st.pool);
  app.identity = { ...app.identity!, pool };
  await db.put('kv', 'identity', app.identity);
  await setPoolLog(pool, joined);
  scheduleSync();
  changed();
}

export async function suspendKey(target: Bytes): Promise<void> {
  const device = myState()?.keys.some((k) => eq(k.key, target) && k.role === Role.Device);
  await submitOp(await newOp({ t: 'suspend', target }));
  // A new pool box key the suspended device never gets (D41).
  if (device && myState()?.suspensions.some((x) => eq(x.target, target))) await rotatePoolBox(target);
}

export async function contestSuspension(): Promise<void> {
  const st = myState()!;
  const s = st.suspensions.find((x) => !x.contested && eq(x.target, myPub()));
  if (!s) return;
  await submitOp(await newOp({ t: 'contest', suspension: s.op }));
}

export async function resolveDispute(code: string, remove: Bytes[]): Promise<void> {
  const r = await recoveryKey(code);
  const st = myState()!;
  if (!st.recovery || !eq(st.recovery, r.pub)) throw new Error('That isn’t this identity’s recovery code.');
  const body = { pool: st.pool, prev: st.head, seq: st.seq + 1, ts: Math.max(Date.now(), st.headTs), kind: { t: 'resolve', remove } as OpKind };
  const sig = await signWith(r.key, TAG_OP, encodeOpBody(body));
  await submitOp({ body, sigs: [[r.pub, sig]] });
}

/// Co-signs a proposal from the pool's hub (adding a device or hub, or a recovery change).
export async function approveProposal(h: string): Promise<void> {
  const p = app.proposals.get(h);
  if (!p) return;
  const b = encodeOpBody(p.op.body);
  if (!p.op.sigs.some(([k]) => eq(k, myPub()))) p.op.sigs.push([myPub(), await sign(TAG_OP, b)]);
  app.proposals.delete(h);
  for (const c of ownHubs()) c.send({ t: F.PROPOSE, vals: [encodeOp(p.op)] });
  await takeProposal(p.op);
  changed();
}
export function rejectProposal(h: string): void {
  app.proposals.delete(h);
  changed();
}

export const describeOp = (op: Op): string => {
  const k = op.body.kind;
  if (k.t === 'add') return k.role === Role.Hub ? 'Add a hub to your identity' : 'Link a new device to your identity';
  if (k.t === 'recovery') return 'Set a new recovery code';
  if (k.t === 'admit') return 'Link a new device to your identity';
  if (k.t === 'remove') return 'Remove a device';
  return 'Change your identity';
};

// ---- hubs -----------------------------------------------------------------------------------

const ticketsOf = (st: PoolState | undefined): Ticket[] => (st?.hubs ?? []).filter((h) => isActive(st!, h.key, Role.Hub)).map((h) => ({ hub: h.key, rec: h.rec }));
export const ownTickets = (): Ticket[] => ticketsOf(myState());
export const ownHubs = (): HubConn[] => [...app.hubs.values()].filter((c) => c.state === 'open' && ownTickets().some((t) => hex(t.hub) === c.key));

/// Hubs allowed for a conversation: active hubs of its participant pools (the hub rule).
export function convTickets(c: Conv): Ticket[] {
  const out: Ticket[] = [];
  for (const p of c.members) if (!c.left.includes(p) || p === myPool()) out.push(...ticketsOf(app.pools.get(p)?.st));
  return out;
}
export function convHubs(c: Conv): HubConn[] {
  const allowed = new Set(convTickets(c).map((t) => hex(t.hub)));
  return [...app.hubs.values()].filter((h) => h.state === 'open' && h.member && allowed.has(h.key));
}
export const convOnline = (c: Conv): boolean => convHubs(c).length > 0;

let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
const backoff = new Map<string, number>();

/// Connects to every hub the hub rule allows, and retries the ones that dropped.
export function connectHubs(): void {
  if (!app.key || !app.identity) return;
  const wanted = new Map<string, Ticket>();
  // One own hub at a time (D42): the first that works, in the order they were added, kept
  // while it keeps working. Contacts' hubs are reached as their conversations need.
  const own = new Set(ownTickets().map((t) => hex(t.hub)));
  const primary = choosePrimary();
  for (const t of ownTickets()) if (hex(t.hub) === primary) wanted.set(hex(t.hub), t);
  for (const c of app.convs.values())
    for (const t of convTickets(c)) {
      const k = hex(t.hub);
      if (!own.has(k) || k === primary) wanted.set(k, t);
    }
  for (const [k, c] of app.hubs) if (own.has(k) && k !== primary && c.state !== 'closed' && !wanted.has(k)) c.close();
  for (const [k, t] of wanted) {
    const cur = app.hubs.get(k);
    // A hub that published a new address (D40): drop the attempt at the old one, at once.
    if (cur && !sameTicket(cur.ticket, t)) {
      cur.close();
      backoff.delete(k);
    } else if (cur && cur.state !== 'closed') continue;
    const next = backoff.get(k) ?? 0;
    if (next > Date.now()) continue;
    openHub(t);
  }
  reconcileShared();
  if (reconnectTimer) clearTimeout(reconnectTimer);
  reconnectTimer = setTimeout(connectHubs, 5000);
}

/// The own hub to use: the current one while it works, else the first in order that hasn't
/// just failed.
function choosePrimary(): string | undefined {
  const order = ownHubOrder().map((t) => hex(t.hub));
  if (!order.length) return undefined;
  const failed = (k: string): boolean => {
    const c = app.hubs.get(k);
    return (!c || c.state === 'closed') && (backoff.get(k) ?? 0) > Date.now();
  };
  const cur = app.primaryHub;
  const next = cur && order.includes(cur) && !failed(cur) ? cur : (order.find((k) => !failed(k)) ?? order[0]);
  if (next !== app.primaryHub) {
    app.primaryHub = next;
    void db.put('kv', 'primary-hub', next);
  }
  return next;
}

const sameTicket = (a: Ticket, b: Ticket): boolean => eq(encodeTicketRec(a), encodeTicketRec(b));
const encodeTicketRec = (t: Ticket): Bytes => new TextEncoder().encode(`${t.rec.addrs.join(',')}|${t.rec.port}|${hex(t.rec.fp)}`);

function openHub(t: Ticket): HubConn {
  const c = new HubConn(t, me, onFrame, onConnState);
  app.hubs.set(c.key, c);
  c.connect().catch(() => c.close());
  changed();
  return c;
}

function onConnState(c: HubConn): void {
  if (c.state === 'closed') {
    const n = Math.min(60_000, (backoff.get(c.key) ? (backoff.get(c.key)! - Date.now()) * 2 : 2000) || 2000);
    backoff.set(c.key, Date.now() + Math.max(2000, n));
    if (app.call?.hub === c.key) endCall();
  } else if (c.state === 'open') {
    backoff.delete(c.key);
    if (c.member) subscribeAll(c);
    void flushOutbox();
  }
  changed();
}

/// Asks an own hub to carry this pool's 1:1 conversations too (D8, D40).
function registerDms(c: HubConn): void {
  if (!ownTickets().some((t) => hex(t.hub) === c.key)) return;
  for (const conv of app.convs.values()) {
    const log = conv.kind === 1 && conv.peer && conv.peer !== myPool() ? app.pools.get(conv.peer)?.log : undefined;
    if (log) c.send({ t: F.DM, vals: [log] });
  }
}

function subscribeAll(c: HubConn): void {
  registerDms(c);
  const vals: (number | Bytes)[] = [];
  for (const conv of app.convs.values()) {
    if (!convHubs(conv).includes(c)) continue;
    vals.push(unhex(conv.id), conv.cursors[c.key] ?? 0);
  }
  if (vals.length) c.send({ t: F.SUB, vals });
  // Share the logs of pools this hub's conversations involve, so it can check authors.
  for (const p of app.pools.values()) c.send({ t: F.OPS, vals: [p.log] });
}

export function hubState(key: string): ConnState | 'idle' {
  return app.hubs.get(key)?.state ?? 'idle';
}

// ---- frames from hubs -----------------------------------------------------------------------

type Waiter = { t: number[]; resolve: (f: Frame) => void; reject: (e: Error) => void };
const waiters = new Map<HubConn, Waiter[]>();
function waitFor(c: HubConn, types: number[], ms = 20_000): Promise<Frame> {
  return new Promise((resolve, reject) => {
    const w: Waiter = { t: types, resolve, reject };
    waiters.set(c, [...(waiters.get(c) ?? []), w]);
    setTimeout(() => reject(new Error('The hub didn’t answer in time.')), ms);
  });
}

function onFrame(c: HubConn, f: Frame): void {
  let consumed = false;
  for (const w of waiters.get(c) ?? []) {
    if (w.t.includes(f.t)) {
      consumed = true;
      waiters.set(c, (waiters.get(c) ?? []).filter((x) => x !== w));
      if (f.t === F.ERROR) w.reject(new Error(new TextDecoder().decode(f.vals[1] as Bytes)));
      else w.resolve(f);
    }
  }
  // An error someone was waiting for is reported by them, not again here.
  if (consumed && f.t === F.ERROR) return;
  // Frames from one hub are handled strictly in order (a contact before their pool log, a
  // pool log before messages that need it).
  const prev = queues.get(c) ?? Promise.resolve();
  queues.set(
    c,
    prev.then(() => handleFrame(c, f, consumed)).catch(() => undefined),
  );
}
const queues = new Map<HubConn, Promise<void>>();

async function handleFrame(c: HubConn, f: Frame, consumed = false): Promise<void> {
  switch (f.t) {
    case F.WELCOME: {
      const log = f.vals[1] as Bytes;
      if (c.hubPool && app.hubOwners[c.key] !== hex(c.hubPool)) {
        app.hubOwners = { ...app.hubOwners, [c.key]: hex(c.hubPool) };
        await db.put('kv', 'hub-owners', app.hubOwners);
      }
      if (log.length && c.hubPool) await setPoolLog(hex(c.hubPool), log);
      sendGrants(c);
      reconcileShared();
      break;
    }
    case F.OPS_AT: {
      const log = f.vals[0] as Bytes;
      try {
        const st = replayPool(log);
        const pool = hex(st.pool);
        // Only pools that matter to this device are kept.
        const relevant = pool === myPool() || app.contacts.has(pool) || [...app.convs.values()].some((x) => x.members.includes(pool));
        if (relevant) await setPoolLog(pool, log);
      } catch {
        /* invalid log: ignore */
      }
      if (ownStatus() === 'ok' && !c.member) {
        // This device just joined its pool: reconnect as a member.
        c.close();
        connectHubs();
      }
      break;
    }
    case F.REDEEMED: {
      // Someone redeemed one of this pool's invites: name them from the invite's private note.
      if (consumed || f.vals.length < 2) break;
      try {
        const pool = hex(replayPool(f.vals[0] as Bytes).pool);
        const token = hex(f.vals[1] as Bytes);
        const iss = app.issued.find((i) => hex(redeemToken(unhex(i.secret))) === token);
        if (iss) {
          iss.used = true;
          await saveIssued();
          const ct = app.contacts.get(pool);
          if (iss.note && (!ct || ct.name === 'New contact')) await saveContact({ pool, name: iss.note, added: ct?.added ?? Date.now() });
          notify(`${iss.note || 'Someone'} accepted your invite.`);
        }
      } catch {
        /* ignore */
      }
      break;
    }
    case F.CONV: {
      await onConv(c, f);
      break;
    }
    case F.MSG_AT: {
      await onMessage(c, hex(f.vals[0] as Bytes), f.vals[1] as number, f.vals[2] as Bytes);
      break;
    }
    case F.SYNCED: {
      const conv = app.convs.get(hex(f.vals[0] as Bytes));
      if (conv && (f.vals[1] as number) < (f.vals[2] as number)) c.send({ t: F.SUB, vals: [unhex(conv.id), f.vals[1] as number] });
      break;
    }
    case F.PROPOSAL: {
      try {
        const op = decodeOp(f.vals[0] as Bytes);
        if (hex(op.body.pool) !== myPool() || op.sigs.some(([k]) => eq(k, myPub()))) break;
        const token = hex((f.vals[1] as Bytes) ?? new Uint8Array());
        const h = hex(blake3(encodeOpBody(op.body)));
        // A device invite this device issued is approved automatically when redeemed.
        const mine = app.issued.find((i) => i.kind === InviteKind.Device && hex(redeemToken(unhex(i.secret))) === token);
        app.proposals.set(h, { op, token });
        if (mine) await approveProposal(h);
        changed();
      } catch {
        /* ignore */
      }
      break;
    }
    case F.SIGNAL_FROM: {
      void onSignal(c, f.vals[0] as Bytes, hex(f.vals[1] as Bytes), f.vals[2] as Bytes);
      break;
    }
    case F.BLOB_DATA:
      onBlobData(f);
      break;
    case F.ADMIN_STATE: {
      const r: Record<string, string> = {};
      for (let i = 0; i + 1 < f.vals.length; i += 2) r[new TextDecoder().decode(f.vals[i] as Bytes)] = new TextDecoder().decode(f.vals[i + 1] as Bytes);
      app.hubAdmin.set(c.key, r);
      changed();
      break;
    }
    case F.CALL_SDP:
      await onCallSdp(c, f);
      break;
    case F.CALL_STATE:
      onCallState(f);
      break;
    case F.ERROR: {
      notify(new TextDecoder().decode(f.vals[1] as Bytes), 'error');
      break;
    }
  }
}

async function onConv(c: HubConn, f: Frame): Promise<void> {
  const id = hex(f.vals[0] as Bytes);
  let conv = app.convs.get(id);
  if (f.vals[1] === 1) {
    const peer = hex(f.vals[2] as Bytes);
    if (!conv) {
      conv = { id, kind: 1, peer, members: [myPool(), peer].sort(), left: [], cursors: {}, unread: 0, last: Date.now() };
      if (peer !== myPool() && !app.contacts.has(peer)) await saveContact({ pool: peer, name: 'New contact', added: Date.now() });
    }
  } else {
    const rosterBytes = f.vals[2] as Bytes;
    try {
      checkRoster(rosterBytes);
    } catch {
      return;
    }
    const ro = decodeRoster(rosterBytes);
    const left = f.vals[3] as Bytes | undefined;
    const leftList: string[] = [];
    for (let i = 0; left && i + 32 <= left.length; i += 32) leftList.push(hex(left.subarray(i, i + 32)));
    if (!conv) conv = { id, kind: 2, roster: hex(rosterBytes), members: ro.members.map(hex), left: [], cursors: {}, unread: 0, last: ro.ts };
    conv.left = leftList;
  }
  await saveConv(conv);
  if (c.member) c.send({ t: F.SUB, vals: [unhex(id), conv.cursors[c.key] ?? 0] });
  connectHubs();
}

export async function saveContact(ct: Contact, sync = true): Promise<void> {
  app.contacts.set(ct.pool, ct);
  await db.put('contacts', ct.pool, ct);
  if (sync && ct.name !== 'New contact') scheduleSync();
  changed();
}
export async function renameContact(pool: string, name: string): Promise<void> {
  const ct = app.contacts.get(pool);
  if (ct) await saveContact({ ...ct, name: name.trim() || ct.name });
}

// ---- syncing names between this pool's own devices ---------------------------------------
// Contact and channel names stay on the receiving side, but follow you to your other devices,
// with your display name (D36): they travel as Sync messages in the pool's own conversation,
// which only its own hubs carry. Without a hub, devices fetch them from each other (fetch.ts).

export const selfConvId = (): string => hex(dmId(unhex(myPool()), unhex(myPool())));
let syncTimer: ReturnType<typeof setTimeout> | null = null;
function scheduleSync(): void {
  if (syncTimer) clearTimeout(syncTimer);
  syncTimer = setTimeout(() => {
    syncTimer = null;
    if (!app.convs.has(selfConvId())) return;
    const contacts: Record<string, string> = {};
    for (const c of app.contacts.values()) if (c.name !== 'New contact') contacts[c.pool] = c.name;
    const channels: Record<string, string> = {};
    for (const c of app.convs.values()) if (c.kind === 2 && c.name) channels[c.id] = c.name;
    void send(selfConvId(), { t: 'sync', data: new TextEncoder().encode(JSON.stringify({ contacts, channels, me: app.profile, devices: app.deviceNames, disabledHubs: app.disabledHubs })) });
  }, 500);
}

export async function applySync(data: Bytes): Promise<void> {
  let v: { contacts?: Record<string, string>; channels?: Record<string, string>; me?: Profile; devices?: Record<string, string>; disabledHubs?: string[] };
  try {
    v = JSON.parse(new TextDecoder().decode(data));
  } catch {
    return;
  }
  for (const [pool, name] of Object.entries(v.contacts ?? {})) {
    if (typeof name !== 'string' || !/^[0-9a-f]{64}$/.test(pool)) continue;
    const ct = app.contacts.get(pool);
    if (ct?.name !== name) await saveContact({ pool, name: name.slice(0, 100), added: ct?.added ?? Date.now() }, false);
  }
  for (const [id, name] of Object.entries(v.channels ?? {})) {
    const c = app.convs.get(id);
    if (c && typeof name === 'string' && c.name !== name) await saveConv({ ...c, name: name.slice(0, 100) });
  }
  if (v.devices && typeof v.devices === 'object') await addDeviceNames(v.devices);
  if (Array.isArray(v.disabledHubs)) await takeDisabledHubs(v.disabledHubs);
  if (v.me && typeof v.me.name === 'string' && typeof v.me.ts === 'number' && v.me.ts > app.profile.ts) {
    app.profile = { name: v.me.name.slice(0, 100), ts: v.me.ts };
    await db.put('kv', 'profile', app.profile);
    changed();
  }
}
/// The hubs switched off on another of this identity's devices.
export async function takeDisabledHubs(list: unknown[]): Promise<void> {
  const next = list.filter((h): h is string => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h));
  if (next.join() === app.disabledHubs.join()) return;
  app.disabledHubs = next;
  await db.put('kv', 'disabled-hubs', next);
  reconcileShared();
  changed();
}
export async function saveConv(c: Conv): Promise<void> {
  app.convs.set(c.id, c);
  if (!app.msgs.has(c.id)) app.msgs.set(c.id, []);
  await db.put('convs', c.id, c);
  changed();
}
export async function renameChannel(id: string, name: string): Promise<void> {
  const c = app.convs.get(id);
  if (c) await saveConv({ ...c, name: name.trim() || undefined });
  scheduleSync();
}

// ---- messages -------------------------------------------------------------------------------

async function onMessage(c: HubConn, convId: string, cursor: number, bytes: Bytes): Promise<void> {
  const conv = app.convs.get(convId);
  if (!conv) return;
  conv.cursors[c.key] = Math.max(conv.cursors[c.key] ?? 0, cursor);
  if (!(await ingestMessage(conv, bytes, { hub: c }))) await saveConv(conv);
}

/// Takes in a message that arrived from a hub, or was fetched from another of this pool's
/// devices (`fetched`: its status and read flag there). Returns whether it was valid.
export async function ingestMessage(conv: Conv, bytes: Bytes, from: { hub?: HubConn; fetched?: { status: Msg['status']; read?: boolean } }): Promise<boolean> {
  const convId = conv.id;
  let id: string;
  let m: Message;
  try {
    id = hex(checkMessage(bytes));
    m = decodeMessage(bytes);
  } catch {
    return false;
  }
  const pool = hex(m.pool);
  const st = app.pools.get(pool)?.st;
  if (hex(m.conv) !== convId || !conv.members.includes(pool) || !st || !acceptsAuthor(st, m.author, m.ts)) return false;
  const c = from.hub;
  const list = app.msgs.get(convId) ?? [];
  const existing = list.find((x) => x.id === id);
  if (existing) {
    const hubs = new Set(existing.hubs ?? []);
    const better = from.fetched && rank(from.fetched.status) > rank(existing.status);
    if (existing.status === 'pending' || (c && !hubs.has(c.key)) || better || (from.fetched?.read && !existing.read)) {
      if (existing.status === 'pending' && c) existing.status = 'hub';
      if (better) existing.status = from.fetched!.status;
      if (from.fetched?.read && !existing.read) {
        existing.read = true;
        conv.unread = Math.max(0, conv.unread - 1);
      }
      if (c) hubs.add(c.key);
      existing.hubs = [...hubs];
      await db.put('msgs', id, existing);
    }
    replicate(conv, existing);
  } else {
    const mine = pool === myPool();
    const msg: Msg = { id, conv: convId, bytes, ts: m.ts, pool, status: from.fetched?.status ?? (mine ? 'hub' : 'received'), hubs: c ? [c.key] : [], read: from.fetched?.read };
    const plain = await openContent(conv, m);
    if (plain) msg.plain = plain;
    else msg.locked = true;
    replicate(conv, msg);
    list.push(msg);
    list.sort((a, b) => a.ts - b.ts);
    app.msgs.set(convId, list);
    await db.put('msgs', id, msg);
    if (plain) await takeContent(conv, msg, plain, !!c);
  }
  await saveConv(conv);
  return true;
}

/// Acts on a message's content once it's readable: device sync, receipts, unread counts.
async function takeContent(conv: Conv, msg: Msg, c2: Content, fromHub: boolean): Promise<void> {
  const mine = msg.pool === myPool();
  if (c2.t === 'sync') {
    if (mine && conv.id === selfConvId()) await applySync(c2.data);
  } else if (c2.t === 'delivered' || c2.t === 'read') {
    for (const ref of c2.ids) {
      const target = (app.msgs.get(conv.id) ?? []).find((x) => x.id === hex(ref) && x.pool === myPool());
      if (target && (target.status !== 'read' || c2.t === 'read')) {
        target.status = c2.t === 'read' ? 'read' : target.status === 'read' ? 'read' : 'delivered';
        await db.put('msgs', target.id, target);
      }
    }
  } else if (c2.t === 'leave') {
    if (!conv.left.includes(msg.pool)) conv.left.push(msg.pool);
  } else if (c2.t === 'keys') {
    /* taken in by openContent */
  } else if (c2.t === 'hub-grant') {
    await takeGrant(conv, msg, c2.on);
  } else {
    conv.last = Math.max(conv.last, msg.ts);
    if (!mine) {
      if (!msg.read) conv.unread++;
      if (fromHub) queueReceipt(conv.id, msg.id);
    }
  }
}

/// A message that arrived before its key, opened now that the key is here.
onRetry(async (msg) => {
  const conv = app.convs.get(msg.conv);
  if (!conv || !msg.locked) return;
  const plain = await openContent(conv, decodeMessage(msg.bytes));
  if (!plain) return;
  msg.plain = plain;
  msg.locked = false;
  await db.put('msgs', msg.id, msg);
  await takeContent(conv, msg, plain, msg.status === 'received');
  await saveConv(conv);
  changed();
});

/// A message's readable content (as sealed, while its key is missing).
export const contentOf = (m: Msg): Content => m.plain ?? decodeMessage(m.bytes).content;

const rank = (s: Msg['status']): number => ['pending', 'received', 'hub', 'delivered', 'read'].indexOf(s);

/// Hands a message to the conversation's other hubs that don't have it yet, so every
/// participant hub ends up with the full conversation (D8).
function replicate(conv: Conv, m: Msg): void {
  const have = new Set(m.hubs ?? []);
  for (const h of convHubs(conv)) {
    if (!have.has(h.key)) h.send({ t: F.MSG, vals: [m.bytes] });
  }
}

const receiptQueue = new Map<string, Set<string>>();
let receiptTimer: ReturnType<typeof setTimeout> | null = null;
function queueReceipt(conv: string, id: string): void {
  const s = receiptQueue.get(conv) ?? new Set<string>();
  s.add(id);
  receiptQueue.set(conv, s);
  if (!receiptTimer)
    receiptTimer = setTimeout(async () => {
      receiptTimer = null;
      for (const [cv, ids] of receiptQueue) {
        receiptQueue.delete(cv);
        await send(cv, { t: 'delivered', ids: [...ids].map(unhex) });
      }
    }, 800);
}

/// Marks a conversation read; sends read receipts if enabled for it (D11).
export async function markRead(convId: string): Promise<void> {
  const conv = app.convs.get(convId);
  if (!conv) return;
  const unreadIds = (app.msgs.get(convId) ?? []).filter((m) => m.pool !== myPool() && !m.read && isVisible(m)).map((m) => m);
  if (!conv.unread && !unreadIds.length) return;
  conv.unread = 0;
  for (const m of unreadIds) {
    m.read = true;
    await db.put('msgs', m.id, m);
  }
  await saveConv(conv);
  if (conv.readReceipts && unreadIds.length) await send(convId, { t: 'read', ids: unreadIds.map((m) => unhex(m.id)) });
}
export async function setReadReceipts(convId: string, on: boolean): Promise<void> {
  const c = app.convs.get(convId);
  if (c) await saveConv({ ...c, readReceipts: on });
}

export function isVisible(m: Msg): boolean {
  const t = contentOf(m).t;
  return t === 'text' || t === 'attachment' || t === 'private-invite' || t === 'leave';
}

export async function send(convId: string, content: Content): Promise<Msg> {
  const env = { conv: unhex(convId), pool: unhex(myPool()), author: myPub(), ts: Date.now() };
  // Sealed on this device (D41): hubs store only ciphertext.
  const m: Omit<Message, 'sig'> = { ...env, content: await sealContent(app.convs.get(convId)!, env, content) };
  const sig = await sign(TAG_MSG, messageBody(m));
  const bytes = encodeMessage({ ...m, sig });
  const id = hex(checkMessage(bytes));
  const msg: Msg = { id, conv: convId, bytes, ts: m.ts, pool: myPool(), status: 'pending', plain: content };
  const visible = content.t !== 'delivered' && content.t !== 'read' && content.t !== 'sync' && content.t !== 'keys' && content.t !== 'hub-grant';
  if (visible) {
    const list = app.msgs.get(convId) ?? [];
    list.push(msg);
    app.msgs.set(convId, list);
    const conv = app.convs.get(convId)!;
    conv.last = m.ts;
    await saveConv(conv);
  }
  await db.put('msgs', id, msg);
  if (!visible) app.msgs.get(convId)?.push(msg);
  pushMsg(msg);
  changed();
  return msg;
}

function pushMsg(msg: Msg): void {
  const conv = app.convs.get(msg.conv);
  if (!conv) return;
  for (const h of convHubs(conv)) h.send({ t: F.MSG, vals: [msg.bytes] });
}

/// Resends messages no hub has confirmed (the outbox).
async function flushOutbox(): Promise<void> {
  for (const list of app.msgs.values()) for (const m of list) if (m.status === 'pending' && m.pool === myPool()) pushMsg(m);
}

export function decoded(m: Msg): Message {
  return { ...decodeMessage(m.bytes), content: contentOf(m) };
}

// ---- invites --------------------------------------------------------------------------------

async function saveIssued(): Promise<void> {
  await db.put('kv', 'issued', app.issued);
}

async function signedInvite(kind: InviteKind, secret: Bytes, expiry: number, bound: Bytes, needsReply: boolean): Promise<Invite> {
  const st = myState()!;
  const inv: Invite = { kind, pool: st.pool, head: st.head, secret, expiry, tickets: ownTickets(), bound, needsReply, signer: myPub(), sig: new Uint8Array(64) };
  inv.sig = await sign(TAG_INVITE, inviteBody(inv));
  return inv;
}

/// Waits (briefly) for at least one of this pool's hubs to be connected.
async function ownHubsOnline(ms = 10_000): Promise<HubConn[]> {
  const until = Date.now() + ms;
  connectHubs();
  while (Date.now() < until) {
    const h = ownHubs().filter((c) => c.member);
    if (h.length) return h;
    await new Promise((r) => setTimeout(r, 200));
  }
  return [];
}

async function issueAtHubs(token: Bytes, kind: number, expiry: number, bound: Bytes): Promise<void> {
  const hubs = await ownHubsOnline();
  if (!hubs.length) throw new Error('None of your hubs is online right now.');
  await Promise.all(hubs.map((h) => h.send({ t: F.ISSUE, vals: [token, kind, expiry, bound] })));
}

export const linkBase = (): string => `${location.origin}${location.pathname}`;

/// Makes a contact invite (§9.2). Without a hub, the invite asks for a reply instead.
export async function createContactInvite(note: string): Promise<string> {
  const secret = random(16);
  const expiry = Date.now() + INVITE_TTL_MS;
  const needsReply = ownTickets().length === 0;
  if (!needsReply) await issueAtHubs(redeemToken(secret), InviteKind.Contact, expiry, ZERO32);
  const inv = await signedInvite(InviteKind.Contact, secret, expiry, ZERO32, needsReply);
  app.issued.push({ secret: hex(secret), kind: InviteKind.Contact, note: note.trim(), created: Date.now(), expiry, needsReply, bound: '' });
  await saveIssued();
  changed();
  return `${linkBase()}#i=${b64url(encodeInvite(inv))}`;
}

export function parseLink(text: string): { kind: 'i' | 'r' | 'h'; data: Bytes } | null {
  const m = text.trim().match(/#([irh])=([A-Za-z0-9_-]+)/) ?? text.trim().match(/^([irh])=([A-Za-z0-9_-]+)$/);
  if (!m) return null;
  try {
    return { kind: m[1] as 'i' | 'r' | 'h', data: unb64url(m[2]) };
  } catch {
    return null;
  }
}

export function inspectInvite(data: Bytes): Invite {
  checkInvite(data);
  const inv = decodeInvite(data);
  if (inv.expiry < Date.now()) throw new Error('This invite has expired — ask for a new one.');
  return inv;
}

/// Connects to an invite's hub with its ticket alone, for redeeming or pairing.
async function oneShotHub(t: Ticket): Promise<HubConn> {
  const existing = app.hubs.get(hex(t.hub));
  if (existing?.state === 'open') return existing;
  const c = openHub(t);
  await waitFor(c, [F.WELCOME], 20_000).catch(() => {
    throw new Error('Couldn’t reach the hub in this link. It may be offline; try again later.');
  });
  return c;
}

/// Accepts a contact invite (or a private-chat invite) and names the new contact.
export async function acceptContactInvite(inv: Invite, name: string): Promise<string> {
  const pool = hex(inv.pool);
  if (pool === myPool()) throw new Error('This is your own invite.');
  if (inv.needsReply) {
    // The inviter has no hub: register the same secret at this pool's hubs and reply (§9.2).
    if (!ownTickets().length) throw new Error('needs-hub');
    await issueAtHubs(redeemToken(inv.secret), InviteKind.Contact, inv.expiry, inv.pool);
    await saveContact({ pool, name: name.trim() || 'New contact', added: Date.now() });
    const st = myState()!;
    const tickets = ownTickets();
    const rep: Reply = { pool: st.pool, head: st.head, tickets, mac: replyMac(inv.secret, replyMacInput(st.pool, st.head, tickets)), signer: myPub(), sig: new Uint8Array(64) };
    rep.sig = await sign(TAG_REPLY, replyBody(rep));
    return `${linkBase()}#r=${b64url(encodeReply(rep))}`;
  }
  await redeemAt(inv.tickets, redeemToken(inv.secret), pool, name);
  return '';
}

async function redeemAt(tickets: Ticket[], token: Bytes, pool: string, name: string): Promise<void> {
  let lastErr: Error | null = null;
  for (const t of tickets) {
    try {
      const c = await oneShotHub(t);
      const p = waitFor(c, [F.REDEEMED, F.ERROR]);
      c.send({ t: F.REDEEM, vals: [token, me.log()] });
      const f = await p;
      const log = f.vals[0] as Bytes;
      await setPoolLog(pool, log);
      await saveContact({ pool, name: name.trim() || 'New contact', added: Date.now() });
      c.member = true;
      for (const h of ownHubs()) registerDms(h);
      connectHubs();
      return;
    } catch (e) {
      lastErr = e as Error;
    }
  }
  throw lastErr ?? new Error('This invite has no hub to connect to.');
}

/// Completes an invite this device sent without a hub, from the invitee's reply.
export async function acceptReply(data: Bytes): Promise<void> {
  const rep = decodeReply(data);
  const iss = app.issued.find((i) => i.needsReply && !i.used && checkReply(unhex(i.secret), data));
  if (!iss) throw new Error('This reply doesn’t match any invite you sent.');
  if (!verify(rep.signer, TAG_REPLY, replyBody(rep), rep.sig)) throw new Error('This reply is damaged.');
  await redeemAt(rep.tickets, redeemToken(unhex(iss.secret)), hex(rep.pool), iss.note);
  iss.used = true;
  await saveIssued();
}

/// Pairs a hub with this pool (§9.4): the hub signs its own addition; this device supplies
/// the quorum, collecting other devices' signatures through existing hubs when needed.
export async function pairHub(inv: Invite): Promise<void> {
  if (inv.kind !== InviteKind.HubPairing) throw new Error('This isn’t a hub pairing link.');
  const t = inv.tickets[0];
  const c = await oneShotHub(t);
  let p = waitFor(c, [F.REDEEMED, F.ERROR]);
  c.send({ t: F.PAIR, vals: [redeemToken(inv.secret)] });
  await p;
  const op = await newOp({ t: 'add', key: t.hub, role: Role.Hub });
  p = waitFor(c, [F.OPS_AT, F.PROPOSAL, F.ERROR], 30_000);
  c.send({ t: F.PROPOSE, vals: [encodeOp(op)] });
  const f = await p;
  if (f.t === F.PROPOSAL) {
    for (const h of ownHubs()) h.send({ t: F.PROPOSE, vals: [f.vals[0] as Bytes] });
    notify('The hub is waiting for your other devices to approve it.');
    return;
  }
  await setPoolLog(myPool(), f.vals[0] as Bytes);
  // This identity now owns the hub (it had no owner to attest when the session opened).
  app.hubOwners = { ...app.hubOwners, [c.key]: myPool() };
  await db.put('kv', 'hub-owners', app.hubOwners);
  // The hub now treats this session as a member of its own pool.
  c.member = true;
  sendGrants(c);
  subscribeAll(c);
  connectHubs();
  notify('Hub added. Your contacts can now reach you through it.');
}

// ---- channels -------------------------------------------------------------------------------

export async function createChannel(members: string[], name: string): Promise<string> {
  if (!ownTickets().length && !members.some((m) => ticketsOf(app.pools.get(m)?.st).length)) {
    throw new Error('needs-hub');
  }
  const all = [...new Set([myPool(), ...members])].map(unhex).sort(compare);
  const ro: Omit<Roster, 'sig'> = { creator: unhex(myPool()), members: all, ts: Date.now(), nonce: random(16), signer: myPub() };
  const sig = await sign(TAG_ROSTER, rosterBody(ro));
  const bytes = encodeRoster({ ...ro, sig });
  const id = hex(checkRoster(bytes));
  const conv: Conv = { id, kind: 2, roster: hex(bytes), members: all.map(hex), left: [], name: name.trim() || undefined, cursors: {}, unread: 0, last: ro.ts };
  await saveConv(conv);
  if (conv.name) scheduleSync();
  // Every member pool's hubs may serve it; give them the roster and the members' pool logs.
  for (const h of [...app.hubs.values()].filter((x) => x.state === 'open' && x.member)) {
    if (!convTickets(conv).some((t) => hex(t.hub) === h.key)) continue;
    for (const p of conv.members) {
      const l = app.pools.get(p)?.log;
      if (l) h.send({ t: F.OPS, vals: [l] });
    }
    h.send({ t: F.ROSTER, vals: [bytes] });
    h.send({ t: F.SUB, vals: [unhex(id), 0] });
  }
  connectHubs();
  return id;
}

export async function leaveChannel(id: string): Promise<void> {
  await send(id, { t: 'leave' });
  const c = app.convs.get(id);
  if (c && !c.left.includes(myPool())) {
    c.left.push(myPool());
    await saveConv(c);
  }
}

/// Offers a private chat to one channel member (D12): an invite bound to their pool.
export async function offerPrivateChat(channel: string, member: string): Promise<void> {
  if (!ownTickets().length) throw new Error('A private chat runs on your own hub, and you don’t have one yet.');
  const secret = random(16);
  const expiry = Date.now() + INVITE_TTL_MS;
  await issueAtHubs(redeemToken(secret), InviteKind.PrivateChat, expiry, unhex(member));
  const inv = await signedInvite(InviteKind.PrivateChat, secret, expiry, unhex(member), false);
  app.issued.push({ secret: hex(secret), kind: InviteKind.PrivateChat, note: '', created: Date.now(), expiry, needsReply: false, bound: member });
  await saveIssued();
  await send(channel, { t: 'private-invite', invite: encodeInvite(inv) });
}

export function memberName(pool: string): string {
  if (pool === myPool()) return 'You';
  return app.contacts.get(pool)?.name ?? `Member ${pool.slice(0, 6)}`;
}

export function convTitle(c: Conv): string {
  if (c.kind === 1) return app.contacts.get(c.peer!)?.name ?? 'Contact';
  return c.name ?? c.members.filter((m) => m !== myPool()).map(memberName).join(', ');
}

// ---- attachments ----------------------------------------------------------------------------

export const MAX_ATTACHMENT = 100 * 1024 * 1024;

export async function sendFile(convId: string, file: File): Promise<void> {
  const conv = app.convs.get(convId)!;
  const hubs = convHubs(conv);
  if (!hubs.length) throw new Error('No hub for this conversation is online.');
  if (file.size > MAX_ATTACHMENT) throw new Error('Files can be up to 100 MB.');
  const plain = new Uint8Array(await file.arrayBuffer());
  // Encrypted under its own key (D41); the hub stores and checks the ciphertext's hash.
  const { key: fileKey, ct: data } = await sealFile(plain);
  const hash = blake3(data);
  const key = hex(hash);
  app.transfers.set(key, { done: 0, total: data.length });
  await db.put('blobs', key, new Blob([plain], { type: file.type }));
  for (const h of hubs) {
    for (let off = 0; off < data.length || off === 0; off += F.CHUNK) {
      await h.drain();
      h.send({ t: F.BLOB_PUT, vals: [hash, off, data.length, data.subarray(off, off + F.CHUNK)] });
      app.transfers.set(key, { done: Math.min(off + F.CHUNK, data.length), total: data.length });
      changed();
      if (data.length === 0) break;
    }
  }
  app.transfers.delete(key);
  await send(convId, { t: 'attachment', hash, size: plain.length, mime: file.type || 'application/octet-stream', name: file.name, key: fileKey });
}

/// Whether `data`, a file as the user sees it, is the attachment named by `hash` (the hash of
/// its ciphertext): encrypting it again under its key gives the same bytes.
export async function blobMatches(hash: Bytes, data: Bytes): Promise<boolean> {
  if (hex(blake3(data)) === hex(hash)) return true;
  for (const list of app.msgs.values())
    for (const m of list) {
      const c = m.plain;
      if (c?.t === 'attachment' && c.key && eq(c.hash, hash)) {
        const { ct } = await seal(c.key, data, new TextEncoder().encode('saymore/file/1'), new Uint8Array(12));
        return hex(blake3(ct)) === hex(hash);
      }
    }
  return false;
}

const downloads = new Map<string, { parts: Bytes[]; got: number; total: number; mime: string; fileKey?: Bytes; resolve: (u: string) => void; reject: (e: Error) => void; hub: HubConn }>();

/// Fetches an attachment from a hub, checks its BLAKE3 hash, and returns an object URL.
export async function blobUrl(convId: string, hash: Bytes, mime: string, fileKey?: Bytes): Promise<string> {
  const key = hex(hash);
  const known = app.blobUrls.get(key);
  if (known) return known;
  const local = await db.get<Blob>('blobs', key);
  if (local) {
    const u = URL.createObjectURL(local);
    app.blobUrls.set(key, u);
    return u;
  }
  const conv = app.convs.get(convId)!;
  const hubs = convHubs(conv);
  if (!hubs.length) throw new Error('No hub for this conversation is online.');
  let lastErr: Error | null = null;
  // Try each hub in turn: an attachment may be on only some of them.
  for (const hub of hubs) {
    try {
      return await new Promise<string>((resolve, reject) => {
        downloads.set(key, { parts: [], got: 0, total: 0, mime, fileKey, resolve, reject, hub });
        const err = waitFor(hub, [F.ERROR], 15_000);
        err.then((f) => reject(new Error(new TextDecoder().decode(f.vals[1] as Bytes)))).catch(() => undefined);
        hub.send({ t: F.BLOB_GET, vals: [hash, 0] });
      });
    } catch (e) {
      downloads.delete(key);
      lastErr = e as Error;
    }
  }
  throw lastErr ?? new Error('No hub has this attachment.');
}

function onBlobData(f: Frame): void {
  const key = hex(f.vals[0] as Bytes);
  const d = downloads.get(key);
  const data = f.vals[3] as Bytes;
  if (!d || data.length === 0) return;
  d.parts.push(data);
  d.got += data.length;
  d.total = f.vals[2] as number;
  app.transfers.set(key, { done: d.got, total: d.total });
  changed();
  if (d.got < d.total) {
    d.hub.send({ t: F.BLOB_GET, vals: [unhex(key), d.got] });
    return;
  }
  downloads.delete(key);
  app.transfers.delete(key);
  const all = concat(...d.parts);
  if (hex(blake3(all)) !== key) {
    d.reject(new Error('The attachment doesn’t match its hash.'));
    return;
  }
  void (async () => {
    let plain = all;
    if (d.fileKey) {
      try {
        plain = await openFile(d.fileKey, all);
      } catch {
        d.reject(new Error('The attachment couldn’t be decrypted.'));
        return;
      }
    }
    const blob = new Blob([plain as Uint8Array<ArrayBuffer>], { type: d.mime });
    void db.put('blobs', key, blob);
    const u = URL.createObjectURL(blob);
    app.blobUrls.set(key, u);
    d.resolve(u);
    changed();
  })();
}

// ---- hub administration ---------------------------------------------------------------------

export function refreshHubAdmin(key: string, set: Record<string, string> = {}): void {
  const c = app.hubs.get(key);
  if (!c || c.state !== 'open') return;
  const vals: Bytes[] = [];
  for (const [k, v] of Object.entries(set)) vals.push(new TextEncoder().encode(k), new TextEncoder().encode(v));
  c.send({ t: F.ADMIN, vals });
}

/// Takes a hub out of this identity at once (any one device may, round 4).
export async function removeHub(hubKey: Bytes): Promise<void> {
  await submitOp(await newOp({ t: 'remove', key: hubKey }));
}

// ---- shared hubs (D42) ----------------------------------------------------------------------
// A contact can let this identity use their hub. Their device tells their hubs (GRANT) and
// sends a sealed hub-grant message; this identity's devices then add the hub to the pool, so
// it serves this identity like its own hub, and contacts find it in the pool log. Content stays
// sealed (D41): the hub's owner reads nothing. Switching a shared hub off here, or the contact
// stopping, takes it out of the pool; the hub keeps what it held for 7 days, then erases it.

/// This identity's hubs in the order they were added.
export function ownHubOrder(): Ticket[] {
  const st = myState();
  if (!st) return [];
  const t = ownTickets();
  return st.keys.filter((k) => k.role === Role.Hub).flatMap((k) => t.filter((x) => eq(x.hub, k.key)));
}
/// Hubs this identity paired itself (its own, not shared with it).
export const ownedHubs = (): Ticket[] => ownHubOrder().filter((t) => app.hubOwners[hex(t.hub)] === myPool());
/// Who shared a hub with this identity, if someone did.
export const sharedBy = (hub: string): string | undefined => {
  const o = app.hubOwners[hub];
  return o && o !== myPool() ? o : undefined;
};

/// Hubs contacts offer this identity: theirs, while they share.
export function offeredHubs(): { ticket: Ticket; from: string }[] {
  const out: { ticket: Ticket; from: string }[] = [];
  for (const c of app.contacts.values()) {
    if (!c.theyShare) continue;
    for (const t of ticketsOf(app.pools.get(c.pool)?.st)) if (app.hubOwners[hex(t.hub)] === c.pool) out.push({ ticket: t, from: c.pool });
  }
  return out;
}

export async function setShareHub(pool: string, on: boolean): Promise<void> {
  const ct = app.contacts.get(pool);
  if (!ct) return;
  await saveContact({ ...ct, shareHub: on }, false);
  for (const c of app.hubs.values()) sendGrants(c);
  const conv = app.convs.get(hex(dmId(unhex(myPool()), unhex(pool))));
  if (conv) await send(conv.id, { t: 'hub-grant', on });
}

/// Tells an own hub which contacts may use it.
function sendGrants(c: HubConn): void {
  if (c.state !== 'open' || app.hubOwners[c.key] !== myPool()) return;
  for (const ct of app.contacts.values()) if (ct.shareHub !== undefined) c.send({ t: F.GRANT, vals: [unhex(ct.pool), ct.shareHub ? 1 : 0] });
}

/// A hub-grant message: from the contact (they share or stop), or from another of this
/// identity's devices (it changed what this identity shares).
async function takeGrant(conv: Conv, msg: Msg, on: boolean): Promise<void> {
  if (conv.kind !== 1) return;
  const peer = conv.members.find((m) => m !== myPool());
  const ct = peer && app.contacts.get(peer);
  if (!ct) return;
  if (msg.pool === myPool()) await saveContact({ ...ct, shareHub: on }, false);
  else await saveContact({ ...ct, theyShare: on }, false);
  reconcileShared();
}

export async function setHubUse(hub: string, on: boolean): Promise<void> {
  app.disabledHubs = on ? app.disabledHubs.filter((h) => h !== hub) : [...new Set([...app.disabledHubs, hub])];
  await db.put('kv', 'disabled-hubs', app.disabledHubs);
  scheduleSync();
  reconcileShared();
  changed();
}

const adopting = new Map<string, number>();
let reconciling = false;
/// Adds offered hubs that aren't switched off; takes out shared hubs no longer offered.
export function reconcileShared(): void {
  const st = myState();
  if (reconciling || !st || !app.key || !isActive(st, myPub(), Role.Device)) return;
  reconciling = true;
  void (async () => {
    try {
      for (const { ticket } of offeredHubs()) {
        const k = hex(ticket.hub);
        if (app.disabledHubs.includes(k) || st.keys.some((x) => eq(x.key, ticket.hub))) continue;
        const c = app.hubs.get(k);
        if (!c || c.state !== 'open' || (adopting.get(k) ?? 0) > Date.now()) continue;
        adopting.set(k, Date.now() + 60_000);
        // The hub signs its own addition (proof of possession) and applies it.
        const op = await newOp({ t: 'add', key: ticket.hub, role: Role.Hub });
        c.send({ t: F.PROPOSE, vals: [encodeOp(op)] });
      }
      for (const t of ownHubOrder()) {
        const k = hex(t.hub);
        const from = sharedBy(k);
        if (!from) continue;
        if (app.disabledHubs.includes(k) || !app.contacts.get(from)?.theyShare) await removeHub(t.hub);
      }
    } catch (e) {
      console.warn('shared hubs:', e);
    } finally {
      reconciling = false;
    }
  })();
}

// ---- calls ----------------------------------------------------------------------------------

/// How this browser encrypts call frames (D46), or null if it can't: then there is no call.
type CallMode = 'script' | 'streams';
function callMode(): CallMode | null {
  if (typeof (globalThis as { RTCRtpScriptTransform?: unknown }).RTCRtpScriptTransform === 'function') return 'script';
  if (typeof RTCRtpSender !== 'undefined' && 'createEncodedStreams' in RTCRtpSender.prototype) return 'streams';
  return null;
}
export const callsSupported = (): boolean => callMode() !== null;

export async function startCall(convId: string, video: boolean): Promise<void> {
  const conv = app.convs.get(convId)!;
  if (!callMode()) throw new Error('This browser can’t encrypt calls, so saymore doesn’t make calls in it. Use a current version of Chrome, Firefox or Safari.');
  const hub = callHub(conv);
  if (!hub) throw new Error('No hub for this conversation is online.');
  const incoming = app.incomingCalls.get(convId);
  app.incomingCalls.delete(convId);
  const local = await navigator.mediaDevices.getUserMedia({ audio: true, video });
  // 1:1 calls try a direct path first (D2); the hub only helps the two devices find each other.
  if (conv.kind === 1 && incoming?.offer && incoming.fromKey) return answerDirect(conv, hub, local, video, incoming.fromKey, incoming.offer);
  if (conv.kind === 1 && !incoming) return offerDirect(conv, hub, local, video);
  await joinSfu(conv, hub, local, video);
}

function callHub(conv: Conv): HubConn | undefined {
  const own = new Set(ownTickets().map((t) => hex(t.hub)));
  return convHubs(conv).sort((a, b) => Number(own.has(b.key)) - Number(own.has(a.key)))[0];
}

/// Every member device of a conversation, this one included: the possible senders of a call.
const memberDevices = (conv: Conv): Bytes[] =>
  conv.members.flatMap((p) => {
    const st = app.pools.get(p)?.st;
    return (st?.keys ?? []).filter((k) => k.role === Role.Device && !isSuspended(st!, k.key)).map((k) => k.key);
  });

// The frame transform (D46): in a worker with RTCRtpScriptTransform, else on this thread.
let callWorker: Worker | null = null;
let frameKeys: FrameKeys = { send: null, recv: new Map() };
const mainStats: Stats = { sealed: 0, opened: 0, dropped: 0 };

async function refreshCallKeys(conv: Conv): Promise<void> {
  frameKeys = await callKeys(conv, memberDevices(conv));
  callWorker?.postMessage({ t: 'keys', keys: frameKeys });
}

function encryptMedia(pc: RTCPeerConnection, part: RTCRtpSender | RTCRtpReceiver, dir: 'send' | 'recv', kind: 'audio' | 'video'): void {
  const mode = callMode();
  if (mode === 'script') {
    const T = (globalThis as unknown as { RTCRtpScriptTransform: new (w: Worker, o: unknown) => unknown }).RTCRtpScriptTransform;
    (part as unknown as { transform: unknown }).transform = new T(callWorker!, { dir, kind });
  } else {
    const s = (part as unknown as { createEncodedStreams(): { readable: ReadableStream; writable: WritableStream } }).createEncodedStreams();
    void s.readable.pipeThrough(frameTransform(dir, kind, () => frameKeys, mainStats)).pipeTo(s.writable);
  }
  void pc;
}

/// What the call's frame transform did (for tests and diagnostics).
(globalThis as { saymoreCallStats?: () => Promise<Stats> }).saymoreCallStats = () => callStats();
export function callStats(): Promise<Stats> {
  if (!callWorker) return Promise.resolve({ ...mainStats });
  return new Promise((ok) => {
    const w = callWorker!;
    const on = (e: MessageEvent): void => {
      if (e.data?.t !== 'stats') return;
      w.removeEventListener('message', on);
      ok(e.data.stats as Stats);
    };
    w.addEventListener('message', on);
    w.postMessage({ t: 'stats' });
  });
}

/// Calls use no ICE servers: hubs and devices have public IPv6 addresses, so host candidates are
/// enough (D3, D4). Every frame is sealed before it leaves (D46).
async function newCallPc(conv: Conv, hub: HubConn, local: MediaStream, video: boolean): Promise<RTCPeerConnection> {
  const mode = callMode();
  if (mode === 'script' && !callWorker) callWorker = new Worker('callworker.js');
  await refreshCallKeys(conv);
  const pc = new RTCPeerConnection({ iceServers: [], ...(mode === 'streams' ? { encodedInsertableStreams: true } : {}) } as RTCConfiguration);
  for (const tr of local.getTracks()) encryptMedia(pc, pc.addTrack(tr, local), 'send', tr.kind as 'audio' | 'video');
  app.call = { conv: conv.id, hub: hub.key, pc, local, remote: new Map(), participants: [], video };
  pc.ontrack = (e) => {
    encryptMedia(pc, e.receiver, 'recv', e.track.kind as 'audio' | 'video');
    const s = e.streams[0] ?? new MediaStream([e.track]);
    app.call?.remote.set(s.id, s);
    e.track.onended = () => {
      app.call?.remote.delete(s.id);
      changed();
    };
    changed();
  };
  changed();
  return pc;
}

const peerDeviceKeys = (conv: Conv): Bytes[] =>
  conv.members.filter((m) => m !== myPool()).flatMap((p) => (app.pools.get(p)?.st.keys ?? []).filter((k) => k.role === Role.Device && !isSuspended(app.pools.get(p)!.st, k.key)).map((k) => k.key));

/// A call signal to one device, through a hub: sealed under the conversation key (D46), so the
/// hub can neither read nor change it (a changed SDP fingerprint would let it intercept a
/// direct call). Format: conv[32] ‖ key id[16] ‖ nonce[12] ‖ ciphertext; the associated data is
/// the conversation, sender device and recipient device.
function signal(hub: HubConn, to: Bytes, kind: string, body: { conv: string; sdp?: string; video?: boolean }): void {
  const conv = app.convs.get(body.conv);
  if (!conv) return;
  const cid = unhex(conv.id);
  void sealBytes(conv, new TextEncoder().encode(`${kind}:${JSON.stringify(body)}`), concat(cid, myPub(), to))
    .then(({ kid, nonce, ct }) => hub.send({ t: F.SIGNAL, vals: [to, concat(cid, kid, nonce, ct)] }))
    .catch((e) => console.warn('signal:', e));
}

async function offerDirect(conv: Conv, hub: HubConn, local: MediaStream, video: boolean): Promise<void> {
  const pc = await newCallPc(conv, hub, local, video);
  await pc.setLocalDescription(await pc.createOffer());
  await waitIce(pc);
  for (const k of peerDeviceKeys(conv)) signal(hub, k, 'dcall', { conv: conv.id, sdp: pc.localDescription!.sdp, video });
  // If no direct path comes up, both sides move to the hub's SFU.
  setTimeout(() => {
    const call = app.call;
    if (call && call.pc === pc && pc.connectionState !== 'connected') {
      const peer = call.direct?.peer;
      if (peer) signal(hub, peer, 'dfallback', { conv: conv.id });
      else for (const k of peerDeviceKeys(conv)) signal(hub, k, 'call', { conv: conv.id, video });
      pc.close();
      void joinSfu(conv, hub, local, video);
    }
  }, 12_000);
}

async function answerDirect(conv: Conv, hub: HubConn, local: MediaStream, video: boolean, from: Bytes, offer: string): Promise<void> {
  const pc = await newCallPc(conv, hub, local, video);
  app.call!.direct = { peer: from };
  await pc.setRemoteDescription({ type: 'offer', sdp: offer });
  await pc.setLocalDescription(await pc.createAnswer());
  await waitIce(pc);
  signal(hub, from, 'danswer', { conv: conv.id, sdp: pc.localDescription!.sdp });
  app.call!.participants = [hex(myPub()), hex(from)];
  changed();
}

async function joinSfu(conv: Conv, hub: HubConn, local: MediaStream, video: boolean): Promise<void> {
  const pc = await newCallPc(conv, hub, local, video);
  await pc.setLocalDescription(await pc.createOffer());
  await waitIce(pc);
  hub.send({ t: F.CALL_JOIN, vals: [unhex(conv.id), new TextEncoder().encode(pc.localDescription!.sdp)] });
  if (conv.kind === 2) for (const k of peerDeviceKeys(conv)) signal(hub, k, 'call', { conv: conv.id, video });
}

function waitIce(pc: RTCPeerConnection): Promise<void> {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((r) => {
    const t = setTimeout(r, 2000);
    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === 'complete') {
        clearTimeout(t);
        r();
      }
    };
  });
}

async function onCallSdp(c: HubConn, f: Frame): Promise<void> {
  const call = app.call;
  if (!call || call.direct || call.hub !== c.key || hex(f.vals[0] as Bytes) !== call.conv) return;
  const sdp = new TextDecoder().decode(f.vals[1] as Bytes);
  if (call.pc.signalingState === 'have-local-offer') {
    await call.pc.setRemoteDescription({ type: 'answer', sdp });
  } else {
    // A renegotiation offer from the hub (someone's tracks were added).
    await call.pc.setRemoteDescription({ type: 'offer', sdp });
    await call.pc.setLocalDescription(await call.pc.createAnswer());
    c.send({ t: F.CALL_ANSWER, vals: [unhex(call.conv), new TextEncoder().encode(call.pc.localDescription!.sdp)] });
  }
}

function onCallState(f: Frame): void {
  if (!app.call || app.call.direct || hex(f.vals[0] as Bytes) !== app.call.conv) return;
  app.call.participants = f.vals.slice(1).map((v) => hex(v as Bytes));
  // Someone joined: their devices' keys may be new (a device linked since the call began).
  const conv = app.convs.get(app.call.conv);
  if (conv) void refreshCallKeys(conv);
  changed();
}

async function onSignal(c: HubConn, from: Bytes, fromPool: string, sealed: Bytes): Promise<void> {
  if (sealed.length < 32 + 16 + 12 + 16) return;
  const sconv = app.convs.get(hex(sealed.subarray(0, 32)));
  if (!sconv || !sconv.members.includes(fromPool)) return;
  const data = await openBytes(sconv, sealed.subarray(32, 48), sealed.subarray(48, 60), sealed.subarray(60), concat(sealed.subarray(0, 32), from, myPub()));
  if (!data) return;
  const text = new TextDecoder().decode(data);
  const i = text.indexOf(':');
  const kind = text.slice(0, i);
  let body: { conv: string; sdp?: string; video?: boolean };
  try {
    body = JSON.parse(text.slice(i + 1));
  } catch {
    return;
  }
  const conv = app.convs.get(body.conv);
  if (!conv || conv !== sconv) return;
  if (kind === 'call' || kind === 'dcall') {
    if (app.call?.conv === conv.id) return;
    app.incomingCalls.set(conv.id, { from: fromPool, ts: Date.now(), fromKey: from, offer: kind === 'dcall' ? body.sdp : undefined, video: body.video });
    changed();
  } else if (kind === 'danswer') {
    const call = app.call;
    if (call && call.conv === conv.id && !call.direct && call.pc.signalingState === 'have-local-offer') {
      call.direct = { peer: from };
      call.participants = [hex(myPub()), hex(from)];
      void call.pc.setRemoteDescription({ type: 'answer', sdp: body.sdp! });
      changed();
    }
  } else if (kind === 'dfallback') {
    const call = app.call;
    if (call && call.conv === conv.id && call.direct) {
      const { local, video } = call;
      call.pc.close();
      const hub = app.hubs.get(call.hub) ?? c;
      void joinSfu(conv, hub, local, video);
    }
  }
}

export function endCall(): void {
  const call = app.call;
  if (!call) return;
  for (const t of call.local.getTracks()) t.stop();
  call.pc.close();
  if (!call.direct) app.hubs.get(call.hub)?.send({ t: F.CALL_LEAVE, vals: [unhex(call.conv)] });
  app.call = null;
  changed();
}

export const encodeLogFor = encodeLog;
export { quorum, votingKeys, isSuspended, Role, InviteKind, eq, hex, unhex, decodeInvite };
