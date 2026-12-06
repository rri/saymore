// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/pool — identity pools as this device sees them: storing and merging logs,
// making and submitting operations, proposals, suspension, recovery, linking, hubs and tickets.
//
// Spec:
// - `setPoolLog(pool, log)` accepts only a valid log of that pool (replayed by the core), merges
//   it with the stored one (D33), stores it, and emits 'pool' (and 'own-pool' for this
//   identity); returns whether anything changed.
// - `ownStatus()`: ok | joining | suspended | removed; a removed device wipes itself (R6).
// - `submitOp(op)`: a complete op is applied and sent to every connected hub; one short of
//   signatures goes to own hubs as a proposal, is kept for fetches, and says so (R5).
// - `suspendKey` suspends at once; suspending a device also replaces the pool box key (D41).
// - One device alone may admit a device (link code, 15 minutes) or add/remove a hub (D44).
// - Tickets: a pool's active hubs with records; a conversation may use its members' hubs (the
//   hub rule) — a member who left still counts for this identity's own reading.
// - Frames: OPS_AT (a pool log; relevant pools only), PROPOSAL (a proposal from own hubs).
// Tests: tests/unit/domain.test.mjs (describeOp, acceptsAuthor), core tests, browser tests.

import { blake3, mergePool, replayPool } from '../core/wasm.ts';
import { importSeed, recoveryKey, signWith } from '../crypto/keys.ts';
import { type Bytes, eq, hex, random } from '../lib/bytes.ts';
import { ownHubs, reconnectAsMember } from '../net/hubs.ts';
import { handle } from '../net/router.ts';
import * as F from '../proto/frames.ts';
import type { Ticket } from '../proto/link.ts';
import { type Op, type OpKind, type PoolState, Role, TAG_JOIN, TAG_OP, decodeLog, decodeOp, encodeLog, encodeOp, encodeOpBody, isActive, isSuspended, joinStatement } from '../proto/pool.ts';
import * as db from '../store/db.ts';
import { myPool, myPub, myState, sign, wipeDevice } from './identity.ts';
import { rotatePoolBox } from './keyring.ts';
import { type Conv, GRACE_MS, app, changed, emit, notify, on } from './state.ts';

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
    await emit('own-pool');
  }
  await emit('pool', pool);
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
let signingOut = false;
export function checkOwnStatus(): void {
  if (signingOut) return;
  if (ownStatus() === 'removed') void wipeDevice('This device was removed from your identity, so its data was erased.');
}

/// Whether a message author is acceptable at `ts` (PoolState::accepts_author).
export function acceptsAuthor(st: PoolState, key: Bytes, ts: number): boolean {
  const k = st.keys.find((i) => eq(i.key, key));
  if (k) return k.role !== Role.Recovery && !isSuspended(st, key);
  return st.removed.some((r) => eq(r.key, key) && r.role !== Role.Recovery && ts + GRACE_MS > r.ts);
}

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
  if (!(await appendOwn(op))) {
    for (const c of ownHubs()) c.send({ t: F.PROPOSE, vals: [encodeOp(op)] });
    keepOutgoing(op);
    notify(ownHubs().length ? 'Waiting for approval on your other device.' : 'Waiting for approval on your other device. To send it there, use Sync with another device (Options → Devices).');
  }
}

export const isRecoveryVote = (op: Op): boolean => op.body.kind.t === 'recovery-change' || op.body.kind.t === 'recovery-reject';

/// Appends a complete operation to this identity's log and sends the log to every connected hub;
/// false (and nothing changed) if the core doesn't accept it.
export async function appendOwn(op: Op): Promise<boolean> {
  const cur = app.pools.get(myPool())!;
  const log = encodeLog([...decodeLog(cur.log), encodeOp(op)]);
  try {
    replayPool(log);
  } catch {
    return false;
  }
  await setPoolLog(myPool(), log);
  // Every connected hub that carries this pool's conversations needs its current state (to stop
  // serving a suspended key at once), not only its own hubs: a pool may have none.
  for (const c of app.hubs.values()) if (c.state === 'open') c.send({ t: F.OPS, vals: [log] });
  return true;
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
  // Recovery changes carry votes, not signatures: domain/recovery takes them.
  if (hex(op.body.pool) !== myPool() || isRecoveryVote(op)) return;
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
  void emit('own-data');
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

export const ticketsOf = (st: PoolState | undefined): Ticket[] => (st?.hubs ?? []).filter((h) => isActive(st!, h.key, Role.Hub)).map((h) => ({ hub: h.key, rec: h.rec }));

export const ownTickets = (): Ticket[] => ticketsOf(myState());

/// Hubs allowed for a conversation: active hubs of its participant pools (the hub rule).
export function convTickets(c: Conv): Ticket[] {
  const out: Ticket[] = [];
  for (const p of c.members) if (!c.left.includes(p) || p === myPool()) out.push(...ticketsOf(app.pools.get(p)?.st));
  return out;
}

/// Sign out (UX ST1): this device removes itself from the identity (a device may, alone), tells
/// the hubs, and erases everything here. The last device ends the identity.
export async function signOut(): Promise<void> {
  signingOut = true;
  const st = myState();
  if (st && st.keys.some((k) => eq(k.key, myPub()))) {
    await submitOp(await newOp({ t: 'remove', key: myPub() }));
    // Give the hubs a moment to take the new log before this device goes.
    await new Promise((r) => setTimeout(r, 800));
  }
  await wipeDevice('');
}

/// Takes a hub out of this identity at once (any one device may, round 4).
export async function removeHub(hubKey: Bytes): Promise<void> {
  await submitOp(await newOp({ t: 'remove', key: hubKey }));
}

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

// ---- frames ------------------------------------------------------------------------------

on('unlocked', () => checkOwnStatus());

handle(F.OPS_AT, async (c, f) => {
  const log = f.vals[0] as Bytes;
  try {
    const pool = hex(replayPool(log).pool);
    // Only pools that matter to this device are kept.
    const relevant = pool === myPool() || app.contacts.has(pool) || [...app.convs.values()].some((x) => x.members.includes(pool));
    if (relevant) await setPoolLog(pool, log);
  } catch {
    /* invalid log: ignored */
  }
  // This device just joined its pool: reconnect as a member.
  if (ownStatus() === 'ok' && !c.member) reconnectAsMember(c);
});

handle(F.PROPOSAL, async (_c, f) => {
  try {
    const op = decodeOp(f.vals[0] as Bytes);
    if (hex(op.body.pool) !== myPool() || isRecoveryVote(op) || op.sigs.some(([k]) => eq(k, myPub()))) return;
    app.proposals.set(hex(blake3(encodeOpBody(op.body))), { op, token: hex((f.vals[1] as Bytes) ?? new Uint8Array()) });
    changed();
  } catch {
    /* ignored */
  }
});
