// SPDX-License-Identifier: AGPL-3.0-only
// The canonical wire encoding (D16), mirroring crates/saymore-core/src/wire.rs and the record
// layouts in saymore-core. Golden vectors (tests/vectors.json) keep the two in step.

export type Bytes = Uint8Array;

export class Writer {
  private parts: number[] = [];
  u8(v: number): this {
    this.parts.push(v & 0xff);
    return this;
  }
  u16(v: number): this {
    return this.u8(v >>> 8).u8(v);
  }
  u32(v: number): this {
    return this.u8(v >>> 24).u8(v >>> 16).u8(v >>> 8).u8(v);
  }
  u64(v: number): this {
    const hi = Math.floor(v / 0x100000000);
    return this.u32(hi).u32(v >>> 0);
  }
  fixed(b: Bytes): this {
    for (const x of b) this.parts.push(x);
    return this;
  }
  bytes(b: Bytes): this {
    return this.u32(b.length).fixed(b);
  }
  str(s: string): this {
    return this.bytes(new TextEncoder().encode(s));
  }
  count(n: number): this {
    return this.u32(n);
  }
  finish(): Bytes {
    return Uint8Array.from(this.parts);
  }
}

export class WireError extends Error {}

export class Reader {
  pos = 0;
  constructor(private buf: Bytes) {}
  get remaining(): number {
    return this.buf.length - this.pos;
  }
  private take(n: number): Bytes {
    if (this.remaining < n) throw new WireError('truncated');
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
  u8(): number {
    return this.take(1)[0];
  }
  u16(): number {
    const b = this.take(2);
    return (b[0] << 8) | b[1];
  }
  u32(): number {
    const b = this.take(4);
    return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  }
  u64(): number {
    const hi = this.u32();
    const lo = this.u32();
    return hi * 0x100000000 + lo;
  }
  fixed(n: number): Bytes {
    return this.take(n).slice();
  }
  bytes(): Bytes {
    const n = this.u32();
    if (n > 16 * 1024 * 1024) throw new WireError('too long');
    return this.take(n).slice();
  }
  str(): string {
    return new TextDecoder('utf-8', { fatal: true }).decode(this.bytes());
  }
  count(): number {
    const n = this.u32();
    if (n > this.remaining) throw new WireError('too long');
    return n;
  }
  end(): void {
    if (this.remaining !== 0) throw new WireError('trailing bytes');
  }
}

// ---- helpers ------------------------------------------------------------------------------

export const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export function unhex(s: string): Bytes {
  if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw new WireError('bad hex');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}
export const eq = (a: Bytes, b: Bytes): boolean => a.length === b.length && a.every((x, i) => x === b[i]);
export const concat = (...parts: Bytes[]): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
export const ZERO32 = new Uint8Array(32);

export function b64url(b: Bytes): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function unb64url(s: string): Bytes {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/// The bytes that get signed: tag length (u32 BE), tag, body (crypto::signing_input).
export function signingInput(tag: string, body: Bytes): Bytes {
  return new Writer().str(tag).fixed(body).finish();
}

// ---- tags ---------------------------------------------------------------------------------

export const TAG_JOIN = 'saymore/join/1';
export const TAG_OP = 'saymore/op/1';
export const TAG_INVITE = 'saymore/invite/1';
export const TAG_REPLY = 'saymore/reply/1';
export const TAG_MSG = 'saymore/msg/1';
export const TAG_ROSTER = 'saymore/roster/1';
export const TAG_ATTEST = 'saymore/attest/1';

// ---- addresses, hub records, tickets -----------------------------------------------------

export interface HubRecord {
  addrs: string[]; // textual IPs
  port: number;
  ufrag: string;
  pwd: string;
  fp: Bytes;
}
export interface Ticket {
  hub: Bytes;
  rec: HubRecord;
}

function writeAddr(w: Writer, ip: string): void {
  if (ip.includes(':')) w.u8(6).fixed(ipv6Bytes(ip));
  else w.u8(4).fixed(Uint8Array.from(ip.split('.').map(Number)));
}
function readAddr(r: Reader): string {
  const fam = r.u8();
  if (fam === 4) return Array.from(r.fixed(4)).join('.');
  if (fam === 6) return ipv6Text(r.fixed(16));
  throw new WireError('address family');
}
export function ipv6Bytes(ip: string): Bytes {
  const [head, tail] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined && tail ? tail.split(':') : [];
  const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  const out = new Uint8Array(16);
  groups.forEach((g, i) => {
    const v = parseInt(g, 16);
    out[2 * i] = v >> 8;
    out[2 * i + 1] = v & 0xff;
  });
  return out;
}
export function ipv6Text(b: Bytes): string {
  const g: string[] = [];
  for (let i = 0; i < 16; i += 2) g.push(((b[i] << 8) | b[i + 1]).toString(16));
  // Compress the longest run of zero groups.
  let best = -1;
  let len = 0;
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && g[j] === '0') j++;
    if (j - i > len && j - i > 1) {
      best = i;
      len = j - i;
    }
  }
  if (best < 0) return g.join(':');
  return `${g.slice(0, best).join(':')}::${g.slice(best + len).join(':')}`;
}

export function writeHubRecord(w: Writer, r: HubRecord): void {
  w.count(r.addrs.length);
  for (const a of r.addrs) writeAddr(w, a);
  w.u16(r.port).str(r.ufrag).str(r.pwd).fixed(r.fp);
}
export function readHubRecord(r: Reader): HubRecord {
  const n = r.count();
  if (n > 16) throw new WireError('too many addresses');
  const addrs: string[] = [];
  for (let i = 0; i < n; i++) addrs.push(readAddr(r));
  return { addrs, port: r.u16(), ufrag: r.str(), pwd: r.str(), fp: r.fixed(32) };
}
function writeTickets(w: Writer, t: Ticket[]): void {
  w.count(t.length);
  for (const x of t) {
    w.fixed(x.hub);
    writeHubRecord(w, x.rec);
  }
}
function readTickets(r: Reader): Ticket[] {
  const n = r.count();
  if (n > 8) throw new WireError('too many tickets');
  const out: Ticket[] = [];
  for (let i = 0; i < n; i++) out.push({ hub: r.fixed(32), rec: readHubRecord(r) });
  return out;
}

// ---- pool operations ----------------------------------------------------------------------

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
  | { t: 'pool-box'; key: Bytes; eph: Bytes; wraps: [Bytes, Bytes][] };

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
      w.u8(7);
      writeHubRecord(w, k.rec);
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
  switch (r.u8()) {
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
      const n = r.count();
      const remove: Bytes[] = [];
      for (let i = 0; i < n; i++) remove.push(r.fixed(32));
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
  const n = r.count();
  const sigs: [Bytes, Bytes][] = [];
  for (let i = 0; i < n; i++) sigs.push([r.fixed(32), r.fixed(64)]);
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
  const n = r.count();
  const out: Bytes[] = [];
  for (let i = 0; i < n; i++) out.push(r.bytes());
  r.end();
  return out;
}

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
export const isActive = (st: PoolState, k: Bytes, role: Role): boolean =>
  st.keys.some((i) => eq(i.key, k) && i.role === role) && !isSuspended(st, k);
export const votingKeys = (st: PoolState): Bytes[] => st.keys.filter((i) => i.role === Role.Device && !isSuspended(st, i.key)).map((i) => i.key);
export const quorum = (n: number): number => (n === 0 ? Infinity : Math.min(Math.floor(n / 2) + 1, 3));

// ---- invites and replies ------------------------------------------------------------------

export const enum InviteKind {
  Contact = 1,
  Device = 2,
  HubPairing = 3,
  PrivateChat = 4,
}
export interface Invite {
  kind: InviteKind;
  pool: Bytes;
  head: Bytes;
  secret: Bytes;
  expiry: number;
  tickets: Ticket[];
  bound: Bytes;
  needsReply: boolean;
  signer: Bytes;
  sig: Bytes;
}
export function inviteBody(i: Invite): Bytes {
  const w = new Writer().u8(i.kind).fixed(i.pool).fixed(i.head).fixed(i.secret).u64(i.expiry);
  writeTickets(w, i.tickets);
  return w.fixed(i.bound).u8(i.needsReply ? 1 : 0).fixed(i.signer).finish();
}
export const encodeInvite = (i: Invite): Bytes => concat(inviteBody(i), i.sig);
export function decodeInvite(buf: Bytes): Invite {
  const r = new Reader(buf);
  const inv: Invite = {
    kind: r.u8() as InviteKind,
    pool: r.fixed(32),
    head: r.fixed(32),
    secret: r.fixed(16),
    expiry: r.u64(),
    tickets: readTickets(r),
    bound: r.fixed(32),
    needsReply: r.u8() !== 0,
    signer: r.fixed(32),
    sig: r.fixed(64),
  };
  r.end();
  return inv;
}

export interface Reply {
  pool: Bytes;
  head: Bytes;
  tickets: Ticket[];
  mac: Bytes;
  signer: Bytes;
  sig: Bytes;
}
export function replyMacInput(pool: Bytes, head: Bytes, tickets: Ticket[]): Bytes {
  const w = new Writer().fixed(pool).fixed(head);
  writeTickets(w, tickets);
  return w.finish();
}
export const replyBody = (r: Reply): Bytes => concat(replyMacInput(r.pool, r.head, r.tickets), r.mac, r.signer);
export const encodeReply = (r: Reply): Bytes => concat(replyBody(r), r.sig);
export function decodeReply(buf: Bytes): Reply {
  const r = new Reader(buf);
  const rep: Reply = { pool: r.fixed(32), head: r.fixed(32), tickets: readTickets(r), mac: r.fixed(32), signer: r.fixed(32), sig: r.fixed(64) };
  r.end();
  return rep;
}

// ---- messages and rosters -----------------------------------------------------------------

export type Content =
  | { t: 'text'; text: string }
  /// `key`: the file's own AES-GCM key (inside sealed content); older messages have none.
  | { t: 'attachment'; hash: Bytes; size: number; mime: string; name: string; key?: Bytes }
  | { t: 'delivered'; ids: Bytes[] }
  | { t: 'read'; ids: Bytes[] }
  | { t: 'leave' }
  | { t: 'private-invite'; invite: Bytes }
  | { t: 'sync'; data: Bytes }
  /// Everything else, encrypted (D41); `ct` holds an encoded Content.
  | { t: 'sealed'; kid: Bytes; nonce: Bytes; ct: Bytes }
  /// The author lets the other person use their hubs (on) or stops (D42); sealed, 1:1 only.
  | { t: 'hub-grant'; on: boolean }
  /// A new channel key, wrapped for each member pool: [pool, box key, ciphertext].
  | { t: 'keys'; kid: Bytes; eph: Bytes; wraps: [Bytes, Bytes, Bytes][] };

export interface Message {
  conv: Bytes;
  pool: Bytes;
  author: Bytes;
  ts: number;
  content: Content;
  sig: Bytes;
}

/// The envelope a hub sees: conversation, pool, author and time (also the sealed content's
/// associated data).
export const envelope = (m: { conv: Bytes; pool: Bytes; author: Bytes; ts: number }): Bytes => new Writer().fixed(m.conv).fixed(m.pool).fixed(m.author).u64(m.ts).finish();

export function messageBody(m: Omit<Message, 'sig'>): Bytes {
  const w = new Writer().fixed(m.conv).fixed(m.pool).fixed(m.author).u64(m.ts);
  writeContent(w, m.content);
  return w.finish();
}
export const encodeContent = (c: Content): Bytes => {
  const w = new Writer();
  writeContent(w, c);
  return w.finish();
};
export function decodeContent(buf: Bytes): Content {
  const r = new Reader(buf);
  const c = readContent(r);
  r.end();
  return c;
}

function writeContent(w: Writer, c: Content): void {
  switch (c.t) {
    case 'text':
      w.u8(1).str(c.text);
      break;
    case 'attachment':
      if (c.key) w.u8(10).fixed(c.hash).u64(c.size).str(c.mime).str(c.name).fixed(c.key);
      else w.u8(2).fixed(c.hash).u64(c.size).str(c.mime).str(c.name);
      break;
    case 'delivered':
    case 'read':
      w.u8(c.t === 'delivered' ? 3 : 4).count(c.ids.length);
      for (const id of c.ids) w.fixed(id);
      break;
    case 'leave':
      w.u8(5);
      break;
    case 'private-invite':
      w.u8(6).bytes(c.invite);
      break;
    case 'sync':
      w.u8(7).bytes(c.data);
      break;
    case 'sealed':
      w.u8(8).fixed(c.kid).fixed(c.nonce).bytes(c.ct);
      break;
    case 'hub-grant':
      w.u8(11).u8(c.on ? 1 : 0);
      break;
    case 'keys':
      w.u8(9).fixed(c.kid).fixed(c.eph).count(c.wraps.length);
      for (const [p, k, ct] of c.wraps) w.fixed(p).fixed(k).fixed(ct);
      break;
  }
}
export const encodeMessage = (m: Message): Bytes => concat(messageBody(m), m.sig);
export function decodeMessage(buf: Bytes): Message {
  if (buf.length < 64) throw new WireError('truncated');
  const body = buf.subarray(0, buf.length - 64);
  const r = new Reader(body);
  const conv = r.fixed(32);
  const pool = r.fixed(32);
  const author = r.fixed(32);
  const ts = r.u64();
  const content = readContent(r);
  r.end();
  return { conv, pool, author, ts, content, sig: buf.slice(buf.length - 64) };
}

function readContent(r: Reader): Content {
  let content: Content;
  const kind = r.u8();
  switch (kind) {
    case 1:
      content = { t: 'text', text: r.str() };
      break;
    case 2:
      content = { t: 'attachment', hash: r.fixed(32), size: r.u64(), mime: r.str(), name: r.str() };
      break;
    case 3:
    case 4: {
      const k = kind === 3 ? 'delivered' : 'read';
      const ids: Bytes[] = [];
      for (let n = r.count(); n > 0; n--) ids.push(r.fixed(32));
      content = { t: k, ids };
      break;
    }
    case 5:
      content = { t: 'leave' };
      break;
    case 6:
      content = { t: 'private-invite', invite: r.bytes() };
      break;
    case 7:
      content = { t: 'sync', data: r.bytes() };
      break;
    case 8:
      content = { t: 'sealed', kid: r.fixed(16), nonce: r.fixed(12), ct: r.bytes() };
      break;
    case 9: {
      const kid = r.fixed(16);
      const eph = r.fixed(32);
      const wraps: [Bytes, Bytes, Bytes][] = [];
      for (let n = r.count(); n > 0; n--) wraps.push([r.fixed(32), r.fixed(32), r.fixed(48)]);
      content = { t: 'keys', kid, eph, wraps };
      break;
    }
    case 10:
      content = { t: 'attachment', hash: r.fixed(32), size: r.u64(), mime: r.str(), name: r.str(), key: r.fixed(32) };
      break;
    case 11:
      content = { t: 'hub-grant', on: r.u8() === 1 };
      break;
    default:
      throw new WireError('content kind');
  }
  return content;
}

export interface Roster {
  creator: Bytes;
  members: Bytes[];
  ts: number;
  nonce: Bytes;
  signer: Bytes;
  sig: Bytes;
}
export function rosterBody(r: Omit<Roster, 'sig'>): Bytes {
  const w = new Writer().fixed(r.creator).count(r.members.length);
  for (const m of r.members) w.fixed(m);
  return w.u64(r.ts).fixed(r.nonce).fixed(r.signer).finish();
}
export const encodeRoster = (r: Roster): Bytes => concat(rosterBody(r), r.sig);
export function decodeRoster(buf: Bytes): Roster {
  const r = new Reader(buf);
  const creator = r.fixed(32);
  const members: Bytes[] = [];
  for (let n = r.count(); n > 0; n--) members.push(r.fixed(32));
  const ro = { creator, members, ts: r.u64(), nonce: r.fixed(16), signer: r.fixed(32), sig: r.fixed(64) };
  r.end();
  return ro;
}

// ---- attestation --------------------------------------------------------------------------

export interface Attest {
  key: Bytes;
  pool: Bytes;
  peer: Bytes;
  localFp: Bytes;
  remoteFp: Bytes;
  nonce: Bytes;
  ts: number;
}
export const attestBody = (a: Attest): Bytes =>
  new Writer().fixed(a.key).fixed(a.pool).fixed(a.peer).fixed(a.localFp).fixed(a.remoteFp).fixed(a.nonce).u64(a.ts).finish();
export function decodeAttest(buf: Bytes): Attest & { sig: Bytes } {
  const r = new Reader(buf);
  const a = { key: r.fixed(32), pool: r.fixed(32), peer: r.fixed(32), localFp: r.fixed(32), remoteFp: r.fixed(32), nonce: r.fixed(16), ts: r.u64(), sig: r.fixed(64) };
  r.end();
  return a;
}

// ---- frames -------------------------------------------------------------------------------

export type Val = number | Bytes;
export interface Frame {
  t: number;
  vals: Val[];
}
export function encodeFrame(f: Frame): Bytes {
  const w = new Writer().u8(f.t).count(f.vals.length);
  for (const v of f.vals) {
    if (typeof v === 'number') w.u8(0).u64(v);
    else w.u8(1).bytes(v);
  }
  return w.finish();
}
export function decodeFrame(buf: Bytes): Frame {
  const r = new Reader(buf);
  const t = r.u8();
  const vals: Val[] = [];
  for (let n = r.count(); n > 0; n--) {
    const k = r.u8();
    if (k === 0) vals.push(r.u64());
    else if (k === 1) vals.push(r.bytes());
    else throw new WireError('frame value');
  }
  r.end();
  return { t, vals };
}

/// What an admit key and a joining key both sign for a join (D33; pool::join_statement).
export const joinStatement = (pool: Bytes, admit: Bytes, key: Bytes, t: number): Bytes => new Writer().fixed(pool).fixed(admit).fixed(key).u64(t).finish();
