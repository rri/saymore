// SPDX-License-Identifier: AGPL-3.0-only
// Module proto/frame — data-channel frames (SPECIFICATION §6).
//
// Spec: Frame = type:u8 count (0 u64 | 1 bytes)*; frames aren't signed (signed records travel
// inside). The type numbers are in proto/frames.ts, generated from the Rust core.
// Tests: tests/unit/wire.test.mjs.

import type { Bytes } from '../lib/bytes.ts';
import { Reader, WireError, Writer } from '../lib/codec.ts';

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
/// Typed accessors: a frame value as bytes or number (empty / 0 when absent or of the other kind).
export const bytesAt = (f: Frame, i: number): Bytes => (f.vals[i] instanceof Uint8Array ? (f.vals[i] as Bytes) : new Uint8Array());
export const numAt = (f: Frame, i: number): number => (typeof f.vals[i] === 'number' ? (f.vals[i] as number) : 0);
