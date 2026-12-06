// SPDX-License-Identifier: AGPL-3.0-only
// Module proto/link — hub records, tickets, invites and replies (SPECIFICATION §4–5).
//
// Spec:
// - HubRecord = count Addr* port:u16 str(ufrag) str(pwd) fp[32]; Addr = 4 ipv4[4] | 6 ipv6[16];
//   at most 16 addresses.
// - Ticket = hub key[32] HubRecord; at most 8 per invite or reply.
// - Invite body = kind:u8 pool[32] head[32] secret[16] expiry:u64 tickets bound[32]
//   needsReply:u8 signer[32]; the invite is body ‖ sig[64] under TAG_INVITE.
// - Reply body = pool[32] head[32] tickets mac[32] signer[32]; reply = body ‖ sig[64]; the MAC
//   input is pool ‖ head ‖ tickets.
// Tests: tests/unit/wire.test.mjs.

import { type Bytes, concat } from '../lib/bytes.ts';
import { Reader, WireError, Writer } from '../lib/codec.ts';
import { ipv6Bytes, ipv6Text } from '../lib/ip.ts';

export const TAG_INVITE = 'saymore/invite/1';
export const TAG_REPLY = 'saymore/reply/1';

export interface HubRecord {
  addrs: string[];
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

export function writeHubRecord(w: Writer, rec: HubRecord): void {
  w.count(rec.addrs.length);
  for (const a of rec.addrs) writeAddr(w, a);
  w.u16(rec.port).str(rec.ufrag).str(rec.pwd).fixed(rec.fp);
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
  for (const x of t) writeHubRecord(w.fixed(x.hub), x.rec);
}
function readTickets(r: Reader): Ticket[] {
  const n = r.count();
  if (n > 8) throw new WireError('too many tickets');
  const out: Ticket[] = [];
  for (let i = 0; i < n; i++) out.push({ hub: r.fixed(32), rec: readHubRecord(r) });
  return out;
}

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
  const rep = { pool: r.fixed(32), head: r.fixed(32), tickets: readTickets(r), mac: r.fixed(32), signer: r.fixed(32), sig: r.fixed(64) };
  r.end();
  return rep;
}
