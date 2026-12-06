// SPDX-License-Identifier: AGPL-3.0-only
// Module proto/msg — message content, messages and channel rosters (SPECIFICATION §3).
//
// Spec:
// - Message = conv[32] pool[32] author[32] ts:u64 content sig[64] under TAG_MSG; its ID is
//   BLAKE3 of everything but the signature (computed by the core).
// - Content kinds: 1 text, 2 attachment, 3 delivered, 4 read, 5 leave, 6 private invite, 7 sync,
//   8 sealed, 9 keys; inside sealed content only: 10 attachment with its file key, 11 hub grant,
//   12 channel name.
// - `envelope(m)` = conv ‖ pool ‖ author ‖ ts: the associated data of sealed content (D41).
// - Roster = creator[32] count member[32]* ts:u64 nonce[16] signer[32] sig[64] under TAG_ROSTER.
// Tests: tests/unit/wire.test.mjs.

import { type Bytes, concat } from '../lib/bytes.ts';
import { Reader, WireError, Writer } from '../lib/codec.ts';

export const TAG_MSG = 'saymore/msg/1';
export const TAG_ROSTER = 'saymore/roster/1';

export type Content =
  | { t: 'text'; text: string }
  | { t: 'attachment'; hash: Bytes; size: number; mime: string; name: string; key?: Bytes }
  | { t: 'delivered'; ids: Bytes[] }
  | { t: 'read'; ids: Bytes[] }
  | { t: 'leave' }
  | { t: 'private-invite'; invite: Bytes }
  | { t: 'sync'; data: Bytes }
  | { t: 'sealed'; kid: Bytes; nonce: Bytes; ct: Bytes }
  | { t: 'keys'; kid: Bytes; eph: Bytes; wraps: [Bytes, Bytes, Bytes][] }
  | { t: 'hub-grant'; on: boolean }
  /// A channel's name, set by any member; the latest wins (sealed, channels only).
  | { t: 'channel-name'; name: string }
  /// A call started (round 7, sealed): rings members' devices that aren't open, through a push,
  /// and stays in the conversation as its record.
  | { t: 'call'; video: boolean };

export interface Envelope {
  conv: Bytes;
  pool: Bytes;
  author: Bytes;
  ts: number;
}
export interface Message extends Envelope {
  content: Content;
  sig: Bytes;
}

export const envelope = (m: Envelope): Bytes => new Writer().fixed(m.conv).fixed(m.pool).fixed(m.author).u64(m.ts).finish();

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
    case 'keys':
      w.u8(9).fixed(c.kid).fixed(c.eph).count(c.wraps.length);
      for (const [p, k, ct] of c.wraps) w.fixed(p).fixed(k).fixed(ct);
      break;
    case 'hub-grant':
      w.u8(11).u8(c.on ? 1 : 0);
      break;
    case 'call':
      w.u8(13).u8(c.video ? 1 : 0);
      break;
    case 'channel-name':
      w.u8(12).str(c.name);
      break;
  }
}

function readContent(r: Reader): Content {
  const kind = r.u8();
  switch (kind) {
    case 1:
      return { t: 'text', text: r.str() };
    case 2:
      return { t: 'attachment', hash: r.fixed(32), size: r.u64(), mime: r.str(), name: r.str() };
    case 3:
    case 4: {
      const ids: Bytes[] = [];
      for (let n = r.count(); n > 0; n--) ids.push(r.fixed(32));
      return { t: kind === 3 ? 'delivered' : 'read', ids };
    }
    case 5:
      return { t: 'leave' };
    case 6:
      return { t: 'private-invite', invite: r.bytes() };
    case 7:
      return { t: 'sync', data: r.bytes() };
    case 8:
      return { t: 'sealed', kid: r.fixed(16), nonce: r.fixed(12), ct: r.bytes() };
    case 9: {
      const kid = r.fixed(16);
      const eph = r.fixed(32);
      const wraps: [Bytes, Bytes, Bytes][] = [];
      for (let n = r.count(); n > 0; n--) wraps.push([r.fixed(32), r.fixed(32), r.fixed(48)]);
      return { t: 'keys', kid, eph, wraps };
    }
    case 10:
      return { t: 'attachment', hash: r.fixed(32), size: r.u64(), mime: r.str(), name: r.str(), key: r.fixed(32) };
    case 11:
      return { t: 'hub-grant', on: r.u8() === 1 };
    case 12:
      return { t: 'channel-name', name: r.str().slice(0, 100) };
    case 13:
      return { t: 'call', video: r.u8() === 1 };
    default:
      throw new WireError('content kind');
  }
}

export function encodeContent(c: Content): Bytes {
  const w = new Writer();
  writeContent(w, c);
  return w.finish();
}
export function decodeContent(buf: Bytes): Content {
  const r = new Reader(buf);
  const c = readContent(r);
  r.end();
  return c;
}

export function messageBody(m: Omit<Message, 'sig'>): Bytes {
  const w = new Writer().fixed(envelope(m));
  writeContent(w, m.content);
  return w.finish();
}
export const encodeMessage = (m: Message): Bytes => concat(messageBody(m), m.sig);
export function decodeMessage(buf: Bytes): Message {
  if (buf.length < 64) throw new WireError('truncated');
  const r = new Reader(buf.subarray(0, buf.length - 64));
  const env = { conv: r.fixed(32), pool: r.fixed(32), author: r.fixed(32), ts: r.u64() };
  const content = readContent(r);
  r.end();
  return { ...env, content, sig: buf.slice(buf.length - 64) };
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
