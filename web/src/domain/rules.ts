// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/rules — the pure decisions of the domain layer, in one leaf module so each can be
// tested on its own (no storage, network, DOM or other domain module).
//
// Spec:
// - `parseLink(text)`: `…#i=`, `#r=`, `#h=` (anywhere in the text) or a bare `i=…`; base64url;
//   null for anything else (UX K3).
// - `rank(status)`: pending < received < hub < delivered < read; a message's status only rises.
// - `visibleKinds`: what a conversation shows (text, attachments, private-chat offers, leaves,
//   calls).
// - `notifyLevel(content)`: what a message is worth to other devices that aren't open (round 7):
//   a call rings (2), what people say or share notifies (1), the rest (receipts, sync) nothing.
// - `choosePrimary(order, current, failed)`: the own hub to use (D42).
// - `isStale(members, left, to, currentBox)`: whether a channel key must be replaced (T6).
// - `memberOrder(members, me, name)`: you first, then by name (UX C4).
// - `sameCode(a, b)`: recovery codes compare ignoring case, spaces and dashes (RC1).
// Tests: tests/unit/domain.test.mjs.

import { type Bytes, b64url, unb64url } from '../lib/bytes.ts';

export type LinkKind = 'i' | 'r' | 'h';

export function parseLink(text: string): { kind: LinkKind; data: Bytes } | null {
  const t = text.trim();
  const m = t.match(/#([irh])=([A-Za-z0-9_-]+)/) ?? t.match(/^([irh])=([A-Za-z0-9_-]+)$/);
  if (!m) return null;
  try {
    return { kind: m[1] as LinkKind, data: unb64url(m[2]) };
  } catch {
    return null;
  }
}

/// A link as the address to open it at (the app keeps links out of the address bar).
export const linkUrl = (base: string, l: { kind: LinkKind; data: Bytes }): string => `${base}#${l.kind}=${b64url(l.data)}`;

export type Status = 'pending' | 'received' | 'hub' | 'delivered' | 'read';
export const rank = (s: Status): number => ['pending', 'received', 'hub', 'delivered', 'read'].indexOf(s);

export const notifyLevel = (c: { t: string }): number => (c.t === 'call' ? 2 : c.t === 'text' || c.t === 'attachment' || c.t === 'private-invite' ? 1 : 0);

export const visibleKinds = new Set(['text', 'attachment', 'private-invite', 'leave', 'channel-name', 'call']);

export function choosePrimary(order: string[], current: string, failed: (k: string) => boolean): string | undefined {
  if (!order.length) return undefined;
  if (current && order.includes(current) && !failed(current)) return current;
  return order.find((k) => !failed(k)) ?? order[0];
}

export function isStale(members: string[], left: string[], to: [string, string][], currentBox: (pool: string) => string | undefined): boolean {
  if (to.some(([p]) => left.includes(p))) return true;
  return members
    .filter((m) => !left.includes(m))
    .some((m) => {
      const cur = currentBox(m);
      return !!cur && !to.some(([p, b]) => p === m && b === cur);
    });
}

export function memberOrder(members: string[], me: string, name: (p: string) => string): string[] {
  return [...members].sort((a, b) => (a === me ? -1 : b === me ? 1 : name(a).localeCompare(name(b))));
}

export function sameCode(a: string, b: string): boolean {
  const n = (x: string): string => x.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return n(a) === n(b);
}

/// UX N1: a channel needs this identity and at least one contact.
export const MIN_CHANNEL_CONTACTS = 1;
