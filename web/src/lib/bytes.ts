// SPDX-License-Identifier: AGPL-3.0-only
// Module lib/bytes — byte arrays and their text forms.
//
// Spec:
// - `hex`/`unhex`: lowercase hex; `unhex` rejects odd length and non-hex characters.
// - `b64url`/`unb64url`: base64url without padding (links, D16).
// - `concat`, `eq` (constant-shape comparison of equal-length arrays), `compare` (lexicographic,
//   then by length), `random(n)` (CSPRNG), `utf8`/`fromUtf8` (fatal on invalid input).
// Tests: tests/unit/lib.test.mjs.

export type Bytes = Uint8Array;

export class BytesError extends Error {}

export const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export function unhex(s: string): Bytes {
  if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw new BytesError('bad hex');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function b64url(b: Bytes): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function unb64url(s: string): Bytes {
  if (/[^A-Za-z0-9_-]/.test(s)) throw new BytesError('bad base64url');
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function eq(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function compare(a: Bytes, b: Bytes): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

export const random = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));
export const utf8 = (s: string): Bytes => new TextEncoder().encode(s);
export const fromUtf8 = (b: Bytes): string => new TextDecoder('utf-8', { fatal: true }).decode(b);
export const ZERO32 = new Uint8Array(32);
/// A copy backed by its own ArrayBuffer (for WebCrypto and transfer).
export const own = (b: Bytes): Uint8Array<ArrayBuffer> => b.slice() as Uint8Array<ArrayBuffer>;
