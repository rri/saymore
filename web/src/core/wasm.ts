// SPDX-License-Identifier: AGPL-3.0-only
// Module core/wasm — the protocol core in WASM (crates/saymore-wasm): BLAKE3, strict Ed25519 verification and
// validation of pool logs and signed records. Every consensus-critical check goes through here
// so browsers and hubs reach identical verdicts (D17).

// Spec: every function either returns the core's verdict or throws CoreError; `verify`,
// `checkReply`, `checkAttest` return booleans. Tests: tests/unit/wire.test.mjs (vectors).

import { type Bytes, compare, concat } from '../lib/bytes.ts';
import { Writer } from '../lib/codec.ts';
import { type PoolState, decodePoolState } from '../proto/pool.ts';

interface Exports {
  memory: WebAssembly.Memory;
  saymore_alloc(len: number): number;
  saymore_free(ptr: number, len: number): void;
  saymore_reset(): void;
  saymore_result_ptr(): number;
  saymore_result_len(): number;
  saymore_blake3(p: number, l: number): number;
  saymore_blake3_keyed(p: number, l: number): number;
  saymore_verify(p: number, l: number): number;
  saymore_pool_replay(p: number, l: number, now: bigint): number;
  saymore_pool_merge(p: number, l: number, now: bigint): number;
  saymore_qr_decode(p: number, l: number, w: number, h: number): number;
  saymore_message_check(p: number, l: number): number;
  saymore_roster_check(p: number, l: number): number;
  saymore_invite_check(p: number, l: number): number;
  saymore_reply_check(p: number, l: number): number;
  saymore_attest_check(p: number, l: number, now: bigint): number;
}

let ex: Exports | null = null;

export async function initCore(bytes?: BufferSource): Promise<void> {
  if (ex) return;
  const src = bytes ?? (await (await fetch(new URL('./saymore.wasm', import.meta.url))).arrayBuffer());
  const { instance } = await WebAssembly.instantiate(src, {});
  ex = instance.exports as unknown as Exports;
}

export class CoreError extends Error {
  constructor(public code: number) {
    super(`protocol check failed (${code})`);
  }
}

/// Calls a core function with one input; returns its result bytes. Throws on a non-zero code.
function call(fn: (p: number, l: number, ...rest: bigint[]) => number, input: Bytes, ...rest: bigint[]): Bytes {
  if (!ex) throw new Error('core not loaded');
  ex.saymore_reset();
  const p = ex.saymore_alloc(input.length);
  new Uint8Array(ex.memory.buffer, p, input.length).set(input);
  const code = fn(p, input.length, ...rest);
  if (code !== 0) throw new CoreError(code);
  return new Uint8Array(ex.memory.buffer, ex.saymore_result_ptr(), ex.saymore_result_len()).slice();
}

export const blake3 = (b: Bytes): Bytes => call(ex!.saymore_blake3, b);
export const blake3Keyed = (key: Bytes, b: Bytes): Bytes => call(ex!.saymore_blake3_keyed, concat(key, b));
/// Hashes a domain tag and its fields, each length-prefixed (crypto::blake3_tagged).
export function blake3Tagged(tag: string, parts: Bytes[]): Bytes {
  const w = new Writer().str(tag);
  for (const p of parts) w.bytes(p);
  return blake3(w.finish());
}

export function verify(key: Bytes, tag: string, body: Bytes, sig: Bytes): boolean {
  try {
    call(ex!.saymore_verify, concat(key, sig, new Writer().str(tag).finish(), body));
    return true;
  } catch {
    return false;
  }
}

/// Replays a pool log; throws if any operation breaks the rules.
export function replayPool(log: Bytes, now = Date.now()): PoolState {
  return decodePoolState(call(ex!.saymore_pool_replay, log, BigInt(now)));
}

/// Merges two valid logs of one pool (D33): the preferred one plus joins moved from the other.
export function mergePool(a: Bytes, b: Bytes, now = Date.now()): Bytes {
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, a.length);
  return call(ex!.saymore_pool_merge, concat(len, a, b), BigInt(now));
}

/// Reads a QR code from a grayscale image (one byte per pixel, D34); null if none is readable.
export function decodeQr(gray: Uint8Array, w: number, h: number): Bytes | null {
  if (!ex) throw new Error('core not loaded');
  ex.saymore_reset();
  const p = ex.saymore_alloc(gray.length);
  new Uint8Array(ex.memory.buffer, p, gray.length).set(gray);
  if (ex.saymore_qr_decode(p, gray.length, w, h) !== 0) return null;
  return new Uint8Array(ex.memory.buffer, ex.saymore_result_ptr(), ex.saymore_result_len()).slice();
}

/// Checks a message's signature; returns its ID.
export const checkMessage = (m: Bytes): Bytes => call(ex!.saymore_message_check, m);
/// Checks a roster; returns the channel ID.
export const checkRoster = (r: Bytes): Bytes => call(ex!.saymore_roster_check, r);
/// Checks an invite; returns its redeem token.
export const checkInvite = (i: Bytes): Bytes => call(ex!.saymore_invite_check, i);
export function checkReply(secret: Bytes, reply: Bytes): boolean {
  try {
    call(ex!.saymore_reply_check, concat(secret, reply));
    return true;
  } catch {
    return false;
  }
}
export function checkAttest(myKey: Bytes, myFp: Bytes, peerFp: Bytes, attest: Bytes, now = Date.now()): boolean {
  try {
    call(ex!.saymore_attest_check, concat(myKey, myFp, peerFp, attest), BigInt(now));
    return true;
  } catch {
    return false;
  }
}

export const dmId = (a: Bytes, b: Bytes): Bytes => {
  const [lo, hi] = compare(a, b) <= 0 ? [a, b] : [b, a];
  return blake3Tagged('saymore/dm/1', [lo, hi]);
};
export const redeemToken = (secret: Bytes): Bytes => blake3Tagged('saymore/redeem/1', [secret]);
export function replyMac(secret: Bytes, macInput: Bytes): Bytes {
  return blake3Keyed(blake3Tagged('saymore/reply-key/1', [secret]), macInput);
}
