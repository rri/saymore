// SPDX-License-Identifier: AGPL-3.0-only
// Module media/fountain — the fountain code for animated codes (D35).
// Spec: any set of distinct frames whose count exceeds the block count by a few percent rebuilds
// the payload, in any order; frames of another session restart the decoder.
// Tests: tests/unit/fountain.test.mjs.
// A fountain code for animated QR codes (D35). The sender splits a payload into blocks and loops
// through an endless stream of frames: first each block on its own (a receiver that catches every
// frame is done after one pass), then repair frames, each the XOR of a random half of the blocks.
// A receiver rebuilds the payload from whichever frames its camera catches, in any order: plain
// blocks fill in directly, and Gaussian elimination over GF(2) solves the rest once it has as
// many repair frames as missing blocks (dense random combinations rarely leave it short; LT's
// sparse degrees wasted a quarter of the frames here, since most hit blocks already received).
//
// Frame: 0x78 ‖ session (u32) ‖ payload length (u32) ‖ frame index (u32) ‖ block.

const HEADER = 13;
const MAGIC = 0x78;

/// A deterministic PRNG (mulberry32), seeded per frame so both sides pick the same blocks.
function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/// Repair frames combine at most this many blocks, which bounds the XOR work for big payloads.
const MAX_DEGREE = 1500;

/// The blocks frame `index` combines.
function blocksOf(session: number, index: number, n: number): number[] {
  if (index < n) return [index];
  const rnd = prng(session ^ Math.imul(index + 1, 0x9e3779b1));
  if (n <= 2 * MAX_DEGREE) {
    const out: number[] = [];
    for (let i = 0; i < n; i++) if (rnd() < 0.5) out.push(i);
    return out.length ? out : [Math.floor(rnd() * n)];
  }
  const set = new Set<number>();
  while (set.size < MAX_DEGREE) set.add(Math.floor(rnd() * n));
  return [...set];
}

const nBlocks = (len: number, block: number): number => Math.max(1, Math.ceil(len / block));

export class FountainEncoder {
  readonly session = crypto.getRandomValues(new Uint32Array(1))[0];
  private readonly blocks: Uint8Array[] = [];
  private next = 0;

  /// `frameBytes`: the most bytes one QR code carries.
  constructor(
    private readonly payload: Uint8Array,
    frameBytes: number,
  ) {
    const size = (frameBytes - HEADER) & ~3;
    const n = nBlocks(payload.length, size);
    for (let i = 0; i < n; i++) {
      const b = new Uint8Array(size);
      b.set(payload.subarray(i * size, (i + 1) * size));
      this.blocks.push(b);
    }
  }

  get blockCount(): number {
    return this.blocks.length;
  }

  /// The next frame of the endless stream.
  frame(): Uint8Array {
    const index = this.next++;
    const out = new Uint8Array(HEADER + this.blocks[0].length);
    const dv = new DataView(out.buffer);
    out[0] = MAGIC;
    dv.setUint32(1, this.session);
    dv.setUint32(5, this.payload.length);
    dv.setUint32(9, index);
    const body = out.subarray(HEADER);
    for (const b of blocksOf(this.session, index, this.blocks.length)) for (let i = 0; i < body.length; i++) body[i] ^= this.blocks[b][i];
    return out;
  }
}

export class FountainDecoder {
  session: number | null = null;
  private length = 0;
  private known: (Uint8Array | null)[] = [];
  private found = 0;
  private pending: { set: Set<number>; data: Uint8Array }[] = [];
  private seen = new Set<number>();
  private block = 0;

  /// Takes one frame; returns false if it isn't a fountain frame.
  add(frame: Uint8Array): boolean {
    if (frame.length <= HEADER || frame[0] !== MAGIC) return false;
    const dv = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const session = dv.getUint32(1);
    const length = dv.getUint32(5);
    const index = dv.getUint32(9);
    const data = frame.slice(HEADER);
    if (session !== this.session || data.length !== this.block || length !== this.length) {
      // A new stream (the other device started over): begin again.
      this.session = session;
      this.length = length;
      this.block = data.length;
      const n = nBlocks(length, this.block);
      this.known = new Array<Uint8Array | null>(n).fill(null);
      this.found = 0;
      this.pending = [];
      this.seen.clear();
    }
    if (this.done || this.seen.has(index)) return true;
    this.seen.add(index);
    const set = new Set(blocksOf(session, index, this.known.length));
    this.reduce({ set, data });
    const unknown = this.known.length - this.found;
    if (!this.done && this.pending.length >= unknown && this.pending.length >= this.nextSolve) {
      if (!this.solve()) this.nextSolve = this.pending.length + 4;
    }
    return true;
  }

  private nextSolve = 0;

  /// Gaussian elimination over the pending symbols, restricted to the unknown blocks. Works on
  /// copies; returns true (and fills every block) only if they determine all of them.
  private solve(): boolean {
    const cols: number[] = [];
    const col = new Map<number, number>();
    this.known.forEach((k, i) => {
      if (!k) {
        col.set(i, cols.length);
        cols.push(i);
      }
    });
    const words = Math.ceil(cols.length / 32);
    const rows = this.pending.map((p) => {
      const bits = new Uint32Array(words);
      for (const b of p.set) {
        const c = col.get(b)!;
        bits[c >>> 5] |= 1 << (c & 31);
      }
      return { bits, data: new Uint32Array(p.data.slice().buffer) };
    });
    const pivotRow: number[] = [];
    let r = 0;
    for (let c = 0; c < cols.length; c++) {
      const w = c >>> 5;
      const m = 1 << (c & 31);
      let p = r;
      while (p < rows.length && !(rows[p].bits[w] & m)) p++;
      if (p === rows.length) return false;
      [rows[r], rows[p]] = [rows[p], rows[r]];
      for (let i = 0; i < rows.length; i++) {
        if (i !== r && rows[i].bits[w] & m) {
          const a = rows[i];
          const b = rows[r];
          for (let k = w; k < words; k++) a.bits[k] ^= b.bits[k];
          for (let k = 0; k < a.data.length; k++) a.data[k] ^= b.data[k];
        }
      }
      pivotRow[c] = r++;
    }
    cols.forEach((b, c) => (this.known[b] = new Uint8Array(rows[pivotRow[c]].data.buffer)));
    this.found = this.known.length;
    this.pending = [];
    return true;
  }

  private reduce(first: { set: Set<number>; data: Uint8Array }): void {
    const queue = [first];
    while (queue.length) {
      const sym = queue.pop()!;
      for (const b of [...sym.set]) {
        const k = this.known[b];
        if (k) {
          for (let i = 0; i < k.length; i++) sym.data[i] ^= k[i];
          sym.set.delete(b);
        }
      }
      if (sym.set.size === 0) continue;
      if (sym.set.size > 1) {
        this.pending.push(sym);
        continue;
      }
      const b = sym.set.values().next().value!;
      this.known[b] = sym.data;
      this.found++;
      // Symbols waiting on this block may now resolve.
      const still: typeof this.pending = [];
      for (const p of this.pending) {
        if (p.set.has(b)) queue.push(p);
        else still.push(p);
      }
      this.pending = still;
    }
  }

  get progress(): number {
    return this.known.length ? this.found / this.known.length : 0;
  }

  get done(): boolean {
    return this.known.length > 0 && this.found === this.known.length;
  }

  /// The payload, once every block is known.
  result(): Uint8Array | null {
    if (!this.done) return null;
    const out = new Uint8Array(this.known.length * this.block);
    this.known.forEach((b, i) => out.set(b!, i * this.block));
    return out.subarray(0, this.length);
  }
}
