// SPDX-License-Identifier: AGPL-3.0-only
// Module proto/pool — pool operations, logs and the replayed state's encoding (SPECIFICATION §2).
// Validation itself happens in the Rust core (core/wasm.ts `replayPool`); this module encodes,
// decodes and answers questions about a replayed state.
//
// Spec:
// - OpBody = pool[32] prev[32] seq:u64 ts:u64 kind:u8 payload; Op = bytes(OpBody) count
//   (key[32] sig[64])*; Log = count bytes(Op)*.
// - Kinds 0–13: genesis, add, remove, suspend, contest, resolve, recovery, hub record, admit,
//   join, device box, pool box, recovery change, recovery rejected (round 7: votes are
//   `recoveryVote` statements signed on their own, valid for RECOVERY_WINDOW_MS).
// - `isSuspended`: a pending (uncontested) suspension targets the key. `isActive(k, role)`: the
//   key has that role and isn't suspended. `votingKeys`: active devices. `quorum(n)` =
//   min(floor(n/2)+1, 3), ∞ for none.
// Tests: tests/unit/wire.test.mjs.

import { type Bytes, concat, eq } from '../lib/bytes.ts';
import { Reader, WireError, Writer } from '../lib/codec.ts';
import { type HubRecord, readHubRecord, writeHubRecord } from './link.ts';

export const TAG_OP = 'saymore/op/1';
export const TAG_JOIN = 'saymore/join/1';
export const TAG_RECOVERY_VOTE = 'saymore/recovery-vote/1';
/// How long a proposed recovery key can gather approvals (pool::RECOVERY_WINDOW_MS).
export const RECOVERY_WINDOW_MS = 3_600_000;

export const enum Role {
  Device = 0,
  Hub = 1,
  Recovery = 2,
}

export type OpKind =
  | { t: 'genesis'; key: Bytes }
  | { t: 'add'; key: Bytes; role: Role }
  | { t: 'remove'; key: Bytes }
  | { t: 'suspend'; target: Bytes }
  | { t: 'contest'; suspension: Bytes }
  | { t: 'resolve'; remove: Bytes[] }
  | { t: 'recovery'; key: Bytes }
  | { t: 'hub'; rec: HubRecord }
  | { t: 'admit'; key: Bytes; expiry: number }
  | { t: 'join'; key: Bytes; admit: Bytes; at: number; byAdmit: Bytes; byKey: Bytes }
  | { t: 'device-box'; key: Bytes }
  | { t: 'pool-box'; key: Bytes; eph: Bytes; wraps: [Bytes, Bytes][] }
  | { t: 'recovery-change' | 'recovery-reject'; key: Bytes; by: Bytes; proposed: number; votes: [Bytes, Bytes][] };

export interface OpBody {
  pool: Bytes;
  prev: Bytes;
  seq: number;
  ts: number;
  kind: OpKind;
}
export interface Op {
  body: OpBody;
  sigs: [Bytes, Bytes][];
}

export function encodeOpBody(b: OpBody): Bytes {
  const w = new Writer().fixed(b.pool).fixed(b.prev).u64(b.seq).u64(b.ts);
  const k = b.kind;
  switch (k.t) {
    case 'genesis':
      w.u8(0).fixed(k.key);
      break;
    case 'add':
      w.u8(1).fixed(k.key).u8(k.role);
      break;
    case 'remove':
      w.u8(2).fixed(k.key);
      break;
    case 'suspend':
      w.u8(3).fixed(k.target);
      break;
    case 'contest':
      w.u8(4).fixed(k.suspension);
      break;
    case 'resolve':
      w.u8(5).count(k.remove.length);
      for (const x of k.remove) w.fixed(x);
      break;
    case 'recovery':
      w.u8(6).fixed(k.key);
      break;
    case 'hub':
      writeHubRecord(w.u8(7), k.rec);
      break;
    case 'admit':
      w.u8(8).fixed(k.key).u64(k.expiry);
      break;
    case 'join':
      w.u8(9).fixed(k.key).fixed(k.admit).u64(k.at).fixed(k.byAdmit).fixed(k.byKey);
      break;
    case 'device-box':
      w.u8(10).fixed(k.key);
      break;
    case 'pool-box':
      w.u8(11).fixed(k.key).fixed(k.eph).count(k.wraps.length);
      for (const [d, ct] of k.wraps) w.fixed(d).fixed(ct);
      break;
    case 'recovery-change':
    case 'recovery-reject':
      w.u8(k.t === 'recovery-change' ? 12 : 13).fixed(k.key).fixed(k.by).u64(k.proposed).count(k.votes.length);
      for (const [v, s] of k.votes) w.fixed(v).fixed(s);
      break;
  }
  return w.finish();
}

export function decodeOpBody(buf: Bytes): OpBody {
  const r = new Reader(buf);
  const pool = r.fixed(32);
  const prev = r.fixed(32);
  const seq = r.u64();
  const ts = r.u64();
  let kind: OpKind;
  const k = r.u8();
  switch (k) {
    case 0:
      kind = { t: 'genesis', key: r.fixed(32) };
      break;
    case 1:
      kind = { t: 'add', key: r.fixed(32), role: r.u8() as Role };
      break;
    case 2:
      kind = { t: 'remove', key: r.fixed(32) };
      break;
    case 3:
      kind = { t: 'suspend', target: r.fixed(32) };
      break;
    case 4:
      kind = { t: 'contest', suspension: r.fixed(32) };
      break;
    case 5: {
      const remove: Bytes[] = [];
      for (let n = r.count(); n > 0; n--) remove.push(r.fixed(32));
      kind = { t: 'resolve', remove };
      break;
    }
    case 6:
      kind = { t: 'recovery', key: r.fixed(32) };
      break;
    case 7:
      kind = { t: 'hub', rec: readHubRecord(r) };
      break;
    case 8:
      kind = { t: 'admit', key: r.fixed(32), expiry: r.u64() };
      break;
    case 9:
      kind = { t: 'join', key: r.fixed(32), admit: r.fixed(32), at: r.u64(), byAdmit: r.fixed(64), byKey: r.fixed(64) };
      break;
    case 10:
      kind = { t: 'device-box', key: r.fixed(32) };
      break;
    case 11: {
      const key = r.fixed(32);
      const eph = r.fixed(32);
      const wraps: [Bytes, Bytes][] = [];
      for (let n = r.count(); n > 0; n--) wraps.push([r.fixed(32), r.fixed(48)]);
      kind = { t: 'pool-box', key, eph, wraps };
      break;
    }
    case 12:
    case 13: {
      const key = r.fixed(32);
      const by = r.fixed(32);
      const proposed = r.u64();
      const votes: [Bytes, Bytes][] = [];
      const n = r.count();
      if (n > 64) throw new WireError('votes');
      for (let i = 0; i < n; i++) votes.push([r.fixed(32), r.fixed(64)]);
      kind = { t: k === 12 ? 'recovery-change' : 'recovery-reject', key, by, proposed, votes };
      break;
    }
    default:
      throw new WireError('op kind');
  }
  r.end();
  return { pool, prev, seq, ts, kind };
}

export function encodeOp(op: Op): Bytes {
  const w = new Writer().bytes(encodeOpBody(op.body)).count(op.sigs.length);
  for (const [k, s] of op.sigs) w.fixed(k).fixed(s);
  return w.finish();
}
export function decodeOp(buf: Bytes): Op {
  const r = new Reader(buf);
  const body = decodeOpBody(r.bytes());
  const sigs: [Bytes, Bytes][] = [];
  for (let n = r.count(); n > 0; n--) sigs.push([r.fixed(32), r.fixed(64)]);
  r.end();
  return { body, sigs };
}
export function encodeLog(ops: Bytes[]): Bytes {
  const w = new Writer().count(ops.length);
  for (const o of ops) w.bytes(o);
  return w.finish();
}
export function decodeLog(buf: Bytes): Bytes[] {
  if (buf.length === 0) return [];
  const r = new Reader(buf);
  const out: Bytes[] = [];
  for (let n = r.count(); n > 0; n--) out.push(r.bytes());
  r.end();
  return out;
}
/// Appends ops to a log.
export const appendLog = (log: Bytes, ...ops: Bytes[]): Bytes => encodeLog([...decodeLog(log), ...ops]);

/// What a device signs to approve or reject a proposed recovery key (pool::recovery_vote).
export const recoveryVote = (pool: Bytes, key: Bytes, by: Bytes, proposed: number, approve: boolean): Bytes =>
  new Writer().fixed(pool).fixed(key).fixed(by).u64(proposed).u8(approve ? 1 : 0).finish();

/// What an admit key and a joining key both sign for a join (D33; pool::join_statement).
export const joinStatement = (pool: Bytes, admit: Bytes, key: Bytes, t: number): Bytes => new Writer().fixed(pool).fixed(admit).fixed(key).u64(t).finish();

export interface KeyInfo {
  key: Bytes;
  role: Role;
  added: number;
}
export interface Suspension {
  op: Bytes;
  by: Bytes;
  target: Bytes;
  ts: number;
  contested: boolean;
}
export interface PoolState {
  pool: Bytes;
  head: Bytes;
  seq: number;
  headTs: number;
  keys: KeyInfo[];
  recovery: Bytes | null;
  suspensions: Suspension[];
  removed: { key: Bytes; role: Role; ts: number }[];
  hubs: { key: Bytes; rec: HubRecord }[];
  admits: { key: Bytes; expiry: number; ts: number }[];
}

export function decodePoolState(buf: Bytes): PoolState {
  const r = new Reader(buf);
  const pool = r.fixed(32);
  const head = r.fixed(32);
  const seq = r.u64();
  const headTs = r.u64();
  const keys: KeyInfo[] = [];
  for (let n = r.count(); n > 0; n--) keys.push({ key: r.fixed(32), role: r.u8() as Role, added: r.u64() });
  const recovery = r.u8() ? r.fixed(32) : null;
  const suspensions: Suspension[] = [];
  for (let n = r.count(); n > 0; n--) suspensions.push({ op: r.fixed(32), by: r.fixed(32), target: r.fixed(32), ts: r.u64(), contested: r.u8() !== 0 });
  const removed: PoolState['removed'] = [];
  for (let n = r.count(); n > 0; n--) removed.push({ key: r.fixed(32), role: r.u8() as Role, ts: r.u64() });
  const hubs: PoolState['hubs'] = [];
  for (let n = r.count(); n > 0; n--) hubs.push({ key: r.fixed(32), rec: readHubRecord(r) });
  const admits: PoolState['admits'] = [];
  for (let n = r.count(); n > 0; n--) admits.push({ key: r.fixed(32), expiry: r.u64(), ts: r.u64() });
  r.end();
  return { pool, head, seq, headTs, keys, recovery, suspensions, removed, hubs, admits };
}

export const isSuspended = (st: PoolState, k: Bytes): boolean => st.suspensions.some((s) => !s.contested && eq(s.target, k));
export const isActive = (st: PoolState, k: Bytes, role: Role): boolean => st.keys.some((i) => eq(i.key, k) && i.role === role) && !isSuspended(st, k);
export const votingKeys = (st: PoolState): Bytes[] => st.keys.filter((i) => i.role === Role.Device && !isSuspended(st, i.key)).map((i) => i.key);
export const quorum = (n: number): number => (n === 0 ? Infinity : Math.min(Math.floor(n / 2) + 1, 3));
/// Active device keys of a pool (the possible authors and call senders).
export const activeDevices = (st: PoolState): Bytes[] => st.keys.filter((k) => k.role === Role.Device && !isSuspended(st, k.key)).map((k) => k.key);
export const opBodyBytes = (op: Op): Bytes => concat(encodeOpBody(op.body));
