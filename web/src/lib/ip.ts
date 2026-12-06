// SPDX-License-Identifier: AGPL-3.0-only
// Module lib/ip — IPv6 (and test IPv4) addresses in hub records.
//
// Spec:
// - `ipv6Bytes` parses the full and `::`-compressed forms (and a trailing dotted IPv4 part);
//   throws on anything else.
// - `ipv6Text` prints RFC 5952 text: lowercase, no leading zeros, the longest run of two or more
//   zero groups (the first, on ties) as `::`.
// Tests: tests/unit/lib.test.mjs.

import type { Bytes } from './bytes.ts';

export function ipv6Bytes(ip: string): Bytes {
  let s = ip.trim().toLowerCase();
  const tail4 = s.match(/:(\d+\.\d+\.\d+\.\d+)$/);
  if (tail4) {
    const q = tail4[1].split('.').map(Number);
    if (q.some((n) => n > 255)) throw new Error(`bad address ${ip}`);
    s = `${s.slice(0, -tail4[1].length)}${((q[0] << 8) | q[1]).toString(16)}:${((q[2] << 8) | q[3]).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) throw new Error(`bad address ${ip}`);
  const part = (x: string): string[] => (x ? x.split(':') : []);
  const h = part(halves[0]);
  const t = halves.length === 2 ? part(halves[1]) : [];
  const fill = halves.length === 2 ? 8 - h.length - t.length : 0;
  if (fill < 0 || (halves.length === 1 && h.length !== 8) || (halves.length === 2 && fill < 1)) throw new Error(`bad address ${ip}`);
  const groups = [...h, ...Array(fill).fill('0'), ...t];
  const out = new Uint8Array(16);
  groups.forEach((g, i) => {
    if (!/^[0-9a-f]{1,4}$/.test(g)) throw new Error(`bad address ${ip}`);
    const v = parseInt(g, 16);
    out[2 * i] = v >> 8;
    out[2 * i + 1] = v & 0xff;
  });
  return out;
}

export function ipv6Text(b: Bytes): string {
  const g: string[] = [];
  for (let i = 0; i < 16; i += 2) g.push(((b[i] << 8) | b[i + 1]).toString(16));
  let best = -1;
  let len = 0;
  for (let i = 0; i < 8; ) {
    let j = i;
    while (j < 8 && g[j] === '0') j++;
    if (j - i > len && j - i > 1) {
      best = i;
      len = j - i;
    }
    i = j > i ? j : i + 1;
  }
  if (best < 0) return g.join(':');
  return `${g.slice(0, best).join(':')}::${g.slice(best + len).join(':')}`;
}
