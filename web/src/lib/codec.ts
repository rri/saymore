// SPDX-License-Identifier: AGPL-3.0-only
// Module lib/codec — the canonical wire encoding (D16), mirroring crates/saymore-core/src/wire.rs.
//
// Spec:
// - Integers are big-endian: u8, u16, u32, u64 (exact up to 2^53).
// - `fixed(b)` writes raw bytes; `bytes(b)` and `str(s)` a u32 length then the bytes (UTF-8 for
//   strings); `count(n)` a u32.
// - The reader rejects truncation, lengths over 16 MiB, counts larger than the bytes left, invalid
//   UTF-8, and (with `end()`) trailing bytes.
// Tests: tests/unit/wire.test.mjs (golden vectors shared with the Rust core).

import { type Bytes, fromUtf8, utf8 } from './bytes.ts';

export class WireError extends Error {}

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
    return this.u32(Math.floor(v / 0x100000000)).u32(v >>> 0);
  }
  fixed(b: Bytes): this {
    for (const x of b) this.parts.push(x);
    return this;
  }
  bytes(b: Bytes): this {
    return this.u32(b.length).fixed(b);
  }
  str(s: string): this {
    return this.bytes(utf8(s));
  }
  count(n: number): this {
    return this.u32(n);
  }
  finish(): Bytes {
    return Uint8Array.from(this.parts);
  }
}

const MAX_LEN = 16 * 1024 * 1024;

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
    return this.u32() * 0x100000000 + this.u32();
  }
  fixed(n: number): Bytes {
    return this.take(n).slice();
  }
  bytes(): Bytes {
    const n = this.u32();
    if (n > MAX_LEN) throw new WireError('too long');
    return this.take(n).slice();
  }
  str(): string {
    try {
      return fromUtf8(this.bytes());
    } catch (e) {
      if (e instanceof WireError) throw e;
      throw new WireError('bad utf-8');
    }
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

/// The bytes that get signed: tag length (u32), tag, body (crypto::signing_input).
export const signingInput = (tag: string, body: Bytes): Bytes => new Writer().str(tag).fixed(body).finish();
