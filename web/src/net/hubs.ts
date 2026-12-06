// SPDX-License-Identifier: AGPL-3.0-only
// Module net/hubs — this device's hub connections: which hubs to connect to, reconnecting,
// waiting for replies, and routing frames to the modules that handle them.
//
// Spec:
// - The hub rule (D1): connect only to active hubs of this identity and of pools sharing a
//   conversation with it (plus a hub named in a link being redeemed, via `oneShot`).
// - One own hub at a time (D42): the current one while it works, else the first in order of
//   addition that hasn't just failed (`choosePrimary`, pure and tested); other own hubs are
//   closed unless a conversation needs them through another pool.
// - A hub whose record changed (D40) is reconnected at once at its new address.
// - Backoff after a drop: 2 s doubling to 60 s; a successful open clears it.
// - `waitFor(c, types, ms)` resolves with the first matching frame (rejects on ERROR); a waiter
//   is removed when it settles, times out or its connection closes, so a late frame is never
//   swallowed.
// - Frames from one hub are handled strictly in order; modules register handlers with
//   `handle(type, fn)`. Unclaimed ERROR frames become error notices.
// - Events: 'hub-open' and 'hub-closed' (with the connection), 'hubs-tick' on each pass.
// Tests: tests/unit/domain.test.mjs (choosePrimary), browser tests.

import { type Bytes, fromUtf8, hex, utf8 } from '../lib/bytes.ts';
import * as F from '../proto/frames.ts';
import type { Frame } from '../proto/frame.ts';
import type { Ticket } from '../proto/link.ts';
import * as db from '../store/db.ts';
import { me } from '../domain/identity.ts';
import { convTickets, ownHubOrder, ownTickets } from '../domain/pool.ts';
import { type Conv, app, changed, emit, notify } from '../domain/state.ts';
import { type ConnState, HubConn } from './hubconn.ts';
import { handle, handlersFor } from './router.ts';
import { choosePrimary } from '../domain/rules.ts';

export { choosePrimary };

export { handle };

// ---- which hubs -------------------------------------------------------------------------------

export const ownHubs = (): HubConn[] => [...app.hubs.values()].filter((c) => c.state === 'open' && ownTickets().some((t) => hex(t.hub) === c.key));

export function convHubs(c: Conv): HubConn[] {
  const allowed = new Set(convTickets(c).map((t) => hex(t.hub)));
  return [...app.hubs.values()].filter((h) => h.state === 'open' && h.member && allowed.has(h.key));
}
export const convOnline = (c: Conv): boolean => convHubs(c).length > 0;
export const hubState = (key: string): ConnState | 'idle' => app.hubs.get(key)?.state ?? 'idle';


const backoff = new Map<string, number>();
let timer: ReturnType<typeof setTimeout> | null = null;

function primary(): string | undefined {
  const failed = (k: string): boolean => {
    const c = app.hubs.get(k);
    return (!c || c.state === 'closed') && (backoff.get(k) ?? 0) > Date.now();
  };
  const next = choosePrimary(
    ownHubOrder().map((t) => hex(t.hub)),
    app.primaryHub,
    failed,
  );
  if (next && next !== app.primaryHub) {
    app.primaryHub = next;
    void db.put('kv', 'primary-hub', next);
  }
  return next;
}

const recordKey = (t: Ticket): string => `${t.rec.addrs.join(',')}|${t.rec.port}|${hex(t.rec.fp)}`;

/// Connects to every hub the rules allow and retries the ones that dropped; runs every 5 s.
export function connectHubs(): void {
  if (!app.key || !app.identity) return;
  const own = new Set(ownTickets().map((t) => hex(t.hub)));
  const main = primary();
  const wanted = new Map<string, Ticket>();
  for (const t of ownTickets()) if (hex(t.hub) === main) wanted.set(hex(t.hub), t);
  for (const c of app.convs.values())
    for (const t of convTickets(c)) {
      const k = hex(t.hub);
      if (!own.has(k) || k === main) wanted.set(k, t);
    }
  for (const [k, c] of app.hubs) if (own.has(k) && k !== main && c.state !== 'closed' && !wanted.has(k)) c.close();
  for (const [k, t] of wanted) {
    const cur = app.hubs.get(k);
    if (cur && recordKey(cur.ticket) !== recordKey(t)) {
      cur.close();
      backoff.delete(k);
    } else if (cur && cur.state !== 'closed') continue;
    if ((backoff.get(k) ?? 0) > Date.now()) continue;
    open(t);
  }
  void emit('hubs-tick');
  if (timer) clearTimeout(timer);
  timer = setTimeout(connectHubs, 5000);
}

function open(t: Ticket): HubConn {
  const c = new HubConn(t, me, onFrame, onState);
  app.hubs.set(c.key, c);
  c.connect().catch(() => c.close());
  changed();
  return c;
}

function onState(c: HubConn): void {
  if (c.state === 'closed') {
    const prev = backoff.get(c.key);
    const wait = prev ? Math.min(60_000, Math.max(2000, (prev - Date.now()) * 2)) : 2000;
    backoff.set(c.key, Date.now() + wait);
    for (const w of [...(waiters.get(c) ?? [])]) w.fail(new Error('The hub connection closed.'));
    void emit('hub-closed', c);
  } else if (c.state === 'open') {
    backoff.delete(c.key);
    void emit('hub-open', c);
  }
  changed();
}

/// Connects to the hub in a link (an invite's or a pairing code's), outside the usual rules.
export async function oneShot(t: Ticket): Promise<HubConn> {
  const existing = app.hubs.get(hex(t.hub));
  if (existing?.state === 'open') return existing;
  const c = open(t);
  await waitFor(c, [F.WELCOME], 20_000).catch(() => {
    throw new Error('Couldn’t reach the hub in this link. It may be offline. Try again later.');
  });
  return c;
}

/// This device just became a member of its pool: reconnect so the hub serves it as one.
export function reconnectAsMember(c: HubConn): void {
  c.close();
  backoff.delete(c.key);
  connectHubs();
}

// ---- replies -----------------------------------------------------------------------------------

interface Waiter {
  types: number[];
  done(f: Frame): void;
  fail(e: Error): void;
}
const waiters = new Map<HubConn, Waiter[]>();

export function waitFor(c: HubConn, types: number[], ms = 20_000): Promise<Frame> {
  return new Promise((resolve, reject) => {
    const remove = (): void => {
      clearTimeout(t);
      waiters.set(
        c,
        (waiters.get(c) ?? []).filter((x) => x !== w),
      );
    };
    const w: Waiter = {
      types,
      done: (f) => {
        remove();
        resolve(f);
      },
      fail: (e) => {
        remove();
        reject(e);
      },
    };
    const t = setTimeout(() => w.fail(new Error('The hub didn’t answer in time.')), ms);
    waiters.set(c, [...(waiters.get(c) ?? []), w]);
  });
}

/// What a hub's refusal means to the user (F4). Hubs name the rule that failed; the ones a user can
/// act on are said in the app's words, every other one is a fault the user can't fix, said as
/// such (its detail goes to the console).
const HUB_ERRORS: [RegExp, string][] = [
  [/already used/i, 'This invite was already used. Ask for a new one.'],
  [/invite is for someone else/i, 'This invite is for someone else.'],
  [/unknown invite|not redeemable/i, 'This invite isn’t valid on its hub. Ask for a new one.'],
  [/pairing code was used or has expired/i, 'This pairing link was used or has expired. Run saymore-hub pair on the hub again.'],
  [/unknown pairing code/i, 'This pairing link isn’t from that hub. Run saymore-hub pair on the hub again.'],
  [/paired with another identity/i, 'This hub is paired with another identity. To pair it with yours, run saymore-hub pair on the hub again and confirm.'],
  [/isn['’]t paired yet/i, 'This hub isn’t paired yet. Run saymore-hub pair on the hub.'],
  [/only a device of the pool can pair/i, 'Only a device of your identity can pair a hub.'],
  [/only the owner['’]s devices share/i, 'Only the hub owner’s devices can share this hub.'],
  [/only your own devices can manage/i, 'Only your own devices can manage this hub.'],
  [/space for you is full/i, 'Your space on this hub is full.'],
  [/attachment too large/i, 'This file is larger than the hub allows.'],
  [/no such attachment/i, 'That attachment is no longer on the hub.'],
  [/doesn['’]t match its hash/i, 'The attachment was damaged on the way. Send it again.'],
  [/too many requests/i, 'Too many requests at once. Wait a moment, then try again.'],
  [/doesn['’]t serve that conversation|unknown conversation|not a member/i, 'This hub doesn’t carry that conversation.'],
];

/// The user's words for a hub's refusal, or null for a fault the user can't act on.
function knownError(f: Frame): string | null {
  let said = '';
  try {
    said = fromUtf8(f.vals[1] as Bytes);
  } catch {
    /* no text */
  }
  const known = HUB_ERRORS.find(([re]) => re.test(said));
  if (!known) console.warn('hub refused:', said || f.vals[0]);
  return known?.[1] ?? null;
}

/// A refusal of something the user asked for: always said.
export const errorText = (f: Frame): string => knownError(f) ?? 'Your hub couldn’t do that. Try again. If it keeps happening, update saymore and the hub.';

// ---- routing ------------------------------------------------------------------------------------

const queues = new Map<HubConn, Promise<void>>();

function onFrame(c: HubConn, f: Frame): void {
  const w = (waiters.get(c) ?? []).find((x) => x.types.includes(f.t));
  if (w) {
    if (f.t === F.ERROR) {
      // An error someone was waiting for is reported by them.
      w.fail(new Error(errorText(f)));
      return;
    }
    w.done(f);
  }
  const prev = queues.get(c) ?? Promise.resolve();
  queues.set(
    c,
    prev.then(() => dispatch(c, f, !!w)).catch((e) => console.warn('frame', f.t, e)),
  );
}

async function dispatch(c: HubConn, f: Frame, consumed: boolean): Promise<void> {
  const hs = handlersFor(f.t);
  for (const h of hs) await h(c, f, consumed);
  // A refusal nobody is waiting for (of something sent in the background): said only when the
  // user can do something about it.
  if (!hs.length && f.t === F.ERROR) {
    const text = knownError(f);
    if (text) notify(text, 'error');
  }
}

// ---- hub administration (own hubs) ----------------------------------------------------------

/// Asks an own hub for its state, optionally changing settings (`retention_days`).
export function hubAdmin(key: string, set: Record<string, string> = {}): void {
  const c = app.hubs.get(key);
  if (!c || c.state !== 'open') return;
  const vals: Bytes[] = [];
  for (const [k, v] of Object.entries(set)) vals.push(utf8(k), utf8(v));
  c.send({ t: F.ADMIN, vals });
}

handle(F.ADMIN_STATE, (c, f) => {
  const r: Record<string, string> = {};
  for (let i = 0; i + 1 < f.vals.length; i += 2) {
    try {
      r[fromUtf8(f.vals[i] as Bytes)] = fromUtf8(f.vals[i + 1] as Bytes);
    } catch {
      /* skipped */
    }
  }
  app.hubAdmin.set(c.key, r);
  changed();
});
