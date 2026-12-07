// SPDX-License-Identifier: AGPL-3.0-only
// Module lib/format — text shown to people.
//
// Spec (UX_SPEC P6, C2):
// - `isoDay`: YYYY-MM-DD in local time. `clock`: the locale's hours and minutes. `dayLabel`: the
//   locale's short day and month, used to group messages.
// - `fileSize`: "N B" below 1 KB, "N.N KB" below 1 MB, "N.N MB" above (1 KB = 1000 B).
// - `plural(n, word)`: "1 device", "2 devices".
// - `esc`: escapes & < > " ' for HTML text and attributes (THREAT T29).
// Tests: tests/unit/lib.test.mjs.

export function isoDay(ts: number): string {
  const d = new Date(ts);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
export const clock = (ts: number): string => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
export const dayLabel = (ts: number): string => new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' });

export function fileSize(n: number): string {
  if (n < 1000) return `${n} B`;
  if (n < 1e6) return `${(n / 1e3).toFixed(1)} KB`;
  return `${(n / 1e6).toFixed(1)} MB`;
}

export const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? '' : 's'}`;

const ESC: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = (s: string): string => String(s).replace(/[&<>"']/g, (c) => ESC[c]);

/// ST4: a full timestamp in UTC: 2026-12-05 21:04:13 UTC.
export const utcStamp = (ts: number): string => `${new Date(ts).toISOString().slice(0, 19).replace('T', ' ')} UTC`;

/// When someone was last around (UX H1): "just now", "5 min ago", a time today, "yesterday 14:02",
/// else the date (P6). `short` (a conversation's bar, beside its buttons): "Seen 14:02", "Seen
/// yesterday", "Seen 5 min ago".
export function lastSeen(ts: number, now = Date.now(), short = false): string {
  const say = short ? 'Seen' : 'Last seen';
  const ago = now - ts;
  if (ago < 60_000) return `${say} just now`;
  if (ago < 3_600_000) return `${say} ${Math.floor(ago / 60_000)} min ago`;
  const day = (t: number): string => new Date(t).toDateString();
  if (day(ts) === day(now)) return `${say} ${clock(ts)}`;
  if (day(ts) === day(now - 86_400_000)) return short ? 'Seen yesterday' : `Last seen yesterday ${clock(ts)}`;
  const d = new Date(ts);
  return `${say} ${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
