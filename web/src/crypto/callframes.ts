// SPDX-License-Identifier: AGPL-3.0-only
// Module crypto/callframes — call media encryption (D46): every audio and video frame is sealed on the sending device,
// beyond the transport's own encryption, so only the call's participants can read it.
//
// Each sending device has its own frame key, derived from the conversation key and its device
// key: HKDF-SHA-256(conversation key, salt = conversation id, info = "saymore/call/1" ‖ device key).
// Every participant already holds the conversation key, so nothing is distributed.
//
// A sealed frame is: clear prefix ‖ AES-256-GCM ciphertext and tag ‖ trailer, where
// - the clear prefix is the codec's own header, which the browsers' packetizers read:
//   10 bytes of a VP8 key frame, 3 of a delta frame, 1 of an Opus frame;
// - the trailer is key id[8] ‖ sender tag[4] ‖ counter[8] (20 bytes): which conversation key,
//   which device (the first 4 bytes of its key), and a per-sender counter;
// - the nonce is sender tag ‖ counter, and the associated data is the prefix and the trailer.
// The counter starts at a random 64-bit value per call, so a frame key never repeats a nonce.
//
// Replays are dropped: per key, a 64-frame sliding window over the counter (THREAT T4).
//
// This module has no DOM or app dependencies: the call worker and the main thread both use it.
// Tests: tests/unit/callcrypt.test.mjs.

export const TRAILER = 20;
const enc = new TextEncoder();

export interface FrameKeys {
  /// This device's key for sending: key id prefix (8), sender tag (4), the AES key.
  send: { kid: Uint8Array; tag: Uint8Array; key: CryptoKey } | null;
  /// Receiving keys by hex(key id prefix ‖ sender tag).
  recv: Map<string, CryptoKey>;
}

/// Counters seen per receiving key: the highest, and a 64-bit mask of the 64 below it.
export type ReplayWindows = Map<string, { top: bigint; mask: bigint }>;

/// Whether a counter is new for its key; records it if so.
export function fresh(win: ReplayWindows, id: string, counter: Uint8Array): boolean {
  const c = new DataView(counter.buffer, counter.byteOffset, 8).getBigUint64(0);
  const w = win.get(id);
  if (!w) {
    win.set(id, { top: c, mask: 1n });
    return true;
  }
  if (c > w.top) {
    const shift = c - w.top;
    w.mask = shift >= 64n ? 1n : ((w.mask << shift) | 1n) & 0xffffffffffffffffn;
    w.top = c;
    return true;
  }
  const back = w.top - c;
  if (back >= 64n) return false;
  const bit = 1n << back;
  if (w.mask & bit) return false;
  w.mask |= bit;
  return true;
}

export interface Stats {
  sealed: number;
  opened: number;
  dropped: number;
}

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/// The frame key of one sending device.
export async function frameKey(convKey: Uint8Array, conv: Uint8Array, device: Uint8Array): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', convKey.slice().buffer as ArrayBuffer, 'HKDF', false, ['deriveKey']);
  const info = new Uint8Array([...enc.encode('saymore/call/1'), ...device]);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: conv.slice().buffer as ArrayBuffer, info }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/// How many leading bytes stay readable: the codec header the packetizer and decoder need.
export function clearBytes(kind: 'audio' | 'video', type: string | undefined, length: number): number {
  const n = kind === 'audio' ? 1 : type === 'key' ? 10 : 3;
  return Math.min(n, length);
}

/// A per-call sender: counts frames from a random start.
export function newCounter(): { next(): Uint8Array } {
  const v = new DataView(crypto.getRandomValues(new Uint8Array(8)).buffer);
  let hi = v.getUint32(0);
  let lo = v.getUint32(4);
  return {
    next() {
      const out = new Uint8Array(8);
      const d = new DataView(out.buffer);
      d.setUint32(0, hi);
      d.setUint32(4, lo);
      lo = (lo + 1) >>> 0;
      if (lo === 0) hi = (hi + 1) >>> 0;
      return out;
    },
  };
}

type Buf = Uint8Array<ArrayBuffer>;
const own = (b: Uint8Array): Buf => b.slice() as Buf;

const nonceOf = (tag: Uint8Array, counter: Uint8Array): Buf => {
  const n = new Uint8Array(12) as Buf;
  n.set(tag, 0);
  n.set(counter, 4);
  return n;
};

/// Seals one encoded frame; null if there is no sending key (the frame is dropped).
export async function sealFrame(data: ArrayBuffer, kind: 'audio' | 'video', type: string | undefined, keys: FrameKeys, counter: { next(): Uint8Array }): Promise<ArrayBuffer | null> {
  const s = keys.send;
  if (!s) return null;
  const src = new Uint8Array(data);
  const c = clearBytes(kind, type, src.length);
  const prefix = src.subarray(0, c);
  const ctr = counter.next();
  const trailer = new Uint8Array(TRAILER);
  trailer.set(s.kid, 0);
  trailer.set(s.tag, 8);
  trailer.set(ctr, 12);
  const ad = new Uint8Array(c + TRAILER);
  ad.set(prefix, 0);
  ad.set(trailer, c);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonceOf(s.tag, ctr), additionalData: ad }, s.key, own(src.subarray(c))));
  const out = new Uint8Array(c + ct.length + TRAILER);
  out.set(prefix, 0);
  out.set(ct, c);
  out.set(trailer, c + ct.length);
  return out.buffer;
}

/// Opens one sealed frame; null if it isn't from a known sender, was changed, or (with a replay
/// window) was seen before.
export async function openFrame(data: ArrayBuffer, kind: 'audio' | 'video', type: string | undefined, keys: FrameKeys, seen?: ReplayWindows): Promise<ArrayBuffer | null> {
  const src = new Uint8Array(data);
  if (src.length < TRAILER + 16) return null;
  const trailer = src.subarray(src.length - TRAILER);
  const id = hex(trailer.subarray(0, 12));
  const key = keys.recv.get(id);
  if (!key) return null;
  const c = clearBytes(kind, type, src.length - TRAILER - 16);
  const ad = new Uint8Array(c + TRAILER);
  ad.set(src.subarray(0, c), 0);
  ad.set(trailer, c);
  try {
    const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonceOf(trailer.subarray(8, 12), trailer.subarray(12, 20)), additionalData: ad }, key, own(src.subarray(c, src.length - TRAILER))));
    // Counted only once authentic, so forged frames can't move the window.
    if (seen && !fresh(seen, id, trailer.subarray(12, 20))) return null;
    const out = new Uint8Array(c + plain.length);
    out.set(src.subarray(0, c), 0);
    out.set(plain, c);
    return out.buffer;
  } catch {
    return null;
  }
}

interface EncodedFrame {
  data: ArrayBuffer;
  type?: string;
}

/// A TransformStream that seals (send) or opens (receive) frames, counting in `stats`.
export function frameTransform(dir: 'send' | 'recv', kind: 'audio' | 'video', keys: () => FrameKeys, stats: Stats): TransformStream<EncodedFrame, EncodedFrame> {
  const counter = newCounter();
  const seen: ReplayWindows = new Map();
  return new TransformStream({
    async transform(frame, out) {
      const k = keys();
      const done = dir === 'send' ? await sealFrame(frame.data, kind, frame.type, k, counter) : await openFrame(frame.data, kind, frame.type, k, seen);
      if (!done) {
        stats.dropped++;
        return;
      }
      frame.data = done;
      if (dir === 'send') stats.sealed++;
      else stats.opened++;
      out.enqueue(frame);
    },
  });
}

/// The index of a receiving key: the conversation key id's first 8 bytes and the sender tag.
export const keyIndex = (kid: Uint8Array, device: Uint8Array): string => hex(kid.subarray(0, 8)) + hex(device.subarray(0, 4));
