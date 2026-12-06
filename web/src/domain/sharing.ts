// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/sharing — shared hubs (D42).
//
// Spec:
// - A hub's owner is the pool its attestation names (learned at WELCOME, or set at pairing).
// - Sharing: "Let <name> use my hub" sets `shareHub` on the contact, tells every own hub
//   (GRANT pool on/off) and sends a sealed hub-grant in the 1:1; own hubs are told again on
//   every connection. Another own device's hub-grant updates `shareHub` here too.
// - A contact's hub-grant sets `theyShare`; their hubs whose owner is that contact are then
//   offered. `reconcile` adds each offered hub not switched off and not yet in this identity
//   (the hub co-signs its own addition, at most once a minute per hub), and removes shared hubs
//   that are switched off or no longer offered.
// - Switched-off hubs stay off (synced between own devices).
// Tests: tests/unit/domain.test.mjs (offered), tests/e2e/share.spec.mjs.

import { dmId } from '../core/wasm.ts';
import { eq, hex, unhex } from '../lib/bytes.ts';
import type { HubConn } from '../net/hubconn.ts';
import { handle } from '../net/router.ts';
import * as F from '../proto/frames.ts';
import type { Ticket } from '../proto/link.ts';
import { Role, encodeOp, isActive } from '../proto/pool.ts';
import * as db from '../store/db.ts';
import { saveContact, scheduleSync, send } from './convs.ts';
import { myPool, myPub, myState } from './identity.ts';
import { newOp, ownHubOrder, removeHub, setPoolLog, sharedBy, ticketsOf } from './pool.ts';
import { type Conv, type Msg, app, changed, on } from './state.ts';

on('load', async () => {
  app.hubOwners = (await db.get<Record<string, string>>('kv', 'hub-owners')) ?? {};
  app.disabledHubs = (await db.get<string[]>('kv', 'disabled-hubs')) ?? [];
  app.primaryHub = (await db.get<string>('kv', 'primary-hub')) ?? '';
});

const adopting = new Map<string, number>();

async function setOwner(hub: string, pool: string): Promise<void> {
  if (app.hubOwners[hub] === pool) return;
  app.hubOwners = { ...app.hubOwners, [hub]: pool };
  await db.put('kv', 'hub-owners', app.hubOwners);
}

/// This identity just paired a hub: it owns it, and its grants go out at once.
export async function markOwnHub(c: HubConn): Promise<void> {
  await setOwner(c.key, myPool());
  sendGrants(c);
}

/// Hubs contacts offer this identity: theirs, while they share.
export function offeredHubs(): { ticket: Ticket; from: string }[] {
  const out: { ticket: Ticket; from: string }[] = [];
  for (const c of app.contacts.values()) {
    if (!c.theyShare) continue;
    for (const t of ticketsOf(app.pools.get(c.pool)?.st)) if (app.hubOwners[hex(t.hub)] === c.pool) out.push({ ticket: t, from: c.pool });
  }
  return out;
}

export async function setShareHub(pool: string, on: boolean): Promise<void> {
  const ct = app.contacts.get(pool);
  if (!ct) return;
  await saveContact({ ...ct, shareHub: on }, false);
  for (const c of app.hubs.values()) sendGrants(c);
  const conv = app.convs.get(hex(dmId(unhex(myPool()), unhex(pool))));
  if (conv) await send(conv.id, { t: 'hub-grant', on });
}

/// Tells an own hub which contacts may use it.
export function sendGrants(c: HubConn): void {
  if (c.state !== 'open' || app.hubOwners[c.key] !== myPool()) return;
  for (const ct of app.contacts.values()) if (ct.shareHub !== undefined) c.send({ t: F.GRANT, vals: [unhex(ct.pool), ct.shareHub ? 1 : 0] });
}

/// A hub-grant message: from the contact (they share or stop), or from another of this
/// identity's devices (it changed what this identity shares).
export async function takeGrant(conv: Conv, msg: Msg, on: boolean): Promise<void> {
  if (conv.kind !== 1) return;
  const peer = conv.members.find((m) => m !== myPool());
  const ct = peer && app.contacts.get(peer);
  if (!ct) return;
  if (msg.pool === myPool()) await saveContact({ ...ct, shareHub: on }, false);
  else await saveContact({ ...ct, theyShare: on }, false);
  reconcileShared();
}

export async function setHubUse(hub: string, on: boolean): Promise<void> {
  // Switched on: try at once, whatever an earlier attempt left.
  if (on) adopting.delete(hub);
  app.disabledHubs = on ? app.disabledHubs.filter((h) => h !== hub) : [...new Set([...app.disabledHubs, hub])];
  await db.put('kv', 'disabled-hubs', app.disabledHubs);
  scheduleSync();
  reconcileShared();
  changed();
}


let reconciling = false;

/// Adds offered hubs that aren't switched off; takes out shared hubs no longer offered.
export function reconcileShared(): void {
  const st = myState();
  if (reconciling || !st || !app.key || !isActive(st, myPub(), Role.Device)) return;
  reconciling = true;
  void (async () => {
    try {
      for (const { ticket } of offeredHubs()) {
        const k = hex(ticket.hub);
        if (app.disabledHubs.includes(k) || st.keys.some((x) => eq(x.key, ticket.hub))) continue;
        const c = app.hubs.get(k);
        if (!c || c.state !== 'open' || (adopting.get(k) ?? 0) > Date.now()) continue;
        adopting.set(k, Date.now() + 60_000);
        // The hub signs its own addition (proof of possession) and applies it.
        const op = await newOp({ t: 'add', key: ticket.hub, role: Role.Hub });
        c.send({ t: F.PROPOSE, vals: [encodeOp(op)] });
      }
      for (const t of ownHubOrder()) {
        const k = hex(t.hub);
        const from = sharedBy(k);
        if (!from) continue;
        if (app.disabledHubs.includes(k) || !app.contacts.get(from)?.theyShare) await removeHub(t.hub);
      }
    } catch (e) {
      console.warn('shared hubs:', e);
    } finally {
      reconciling = false;
    }
  })();
}

/// The hubs switched off on another of this identity's devices.
export async function takeDisabledHubs(list: unknown[]): Promise<void> {
  const next = list.filter((h): h is string => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h));
  if (next.join() === app.disabledHubs.join()) return;
  app.disabledHubs = next;
  await db.put('kv', 'disabled-hubs', next);
  reconcileShared();
  changed();
}

// ---- events and frames -------------------------------------------------------------------------

handle(F.WELCOME, async (c, f) => {
  const log = f.vals[1] as Uint8Array;
  if (c.hubPool) {
    await setOwner(c.key, hex(c.hubPool));
    if (log.length) await setPoolLog(hex(c.hubPool), log);
  }
  sendGrants(c);
  reconcileShared();
});
on('pool', () => reconcileShared());
on('hubs-tick', () => reconcileShared());

void eq;
void (null as unknown as Ticket);
