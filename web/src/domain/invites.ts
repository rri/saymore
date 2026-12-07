// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/invites — invites, replies, links and hub pairing (SPECIFICATION §5, UX §3.3).
//
// Spec:
// - A contact invite works once and expires in 7 days. With a hub (own or shared), its redeem
//   token is registered at every own hub first and the invite carries their tickets; without
//   one, it asks for a reply (needsReply) and carries none.
// - Accepting: an invite with tickets is redeemed at one of its hubs (the first that answers),
//   which returns the inviter's log; a needsReply invite is answered, if this identity has a
//   hub, by registering the same secret at its hubs and making a reply link (I4); with neither
//   side having a hub it can't be accepted (I3).
// - A reply completes only an unused invite of this device whose secret its MAC proves, and
//   marks the invite used.
// - Links: `#i=` invite, `#r=` reply, `#h=` hub pairing, base64url; `parseLink` also takes the
//   bare `i=…` form.
// - Pairing: one device adds the hub (the hub signs its own addition, D44); this identity then
//   owns it.
// - Frames: REDEEMED (someone redeemed one of this identity's invites: the contact is named
//   from the invite's private note).
// Tests: tests/unit/domain.test.mjs (parseLink), browser tests.

import { checkInvite, checkReply, dmId, redeemToken, replayPool, replyMac, verify } from '../core/wasm.ts';
import { random } from '../crypto/keys.ts';
import { type Bytes, ZERO32, b64url, hex, unhex } from '../lib/bytes.ts';
import type { HubConn } from '../net/hubconn.ts';
import { connectHubs, oneShot, ownHubs, waitFor } from '../net/hubs.ts';
import { handle } from '../net/router.ts';
import * as F from '../proto/frames.ts';
import { type Invite, InviteKind, type Reply, TAG_INVITE, TAG_REPLY, type Ticket, decodeInvite, decodeReply, encodeInvite, encodeReply, inviteBody, replyBody, replyMacInput } from '../proto/link.ts';
import { Role, encodeOp, isActive } from '../proto/pool.ts';
import * as db from '../store/db.ts';
import { registerDms, saveContact, unforget } from './convs.ts';
import { me, myPool, myPub, myState, sign } from './identity.ts';
import { newOp, ownTickets, ownedHubs, setPoolLog } from './pool.ts';
import { markOwnHub, setShareHub } from './sharing.ts';
import { INVITE_TTL_MS, type Issued, app, changed, emit, notify, on } from './state.ts';

on('load', async () => {
  app.issued = (await db.get<Issued[]>('kv', 'issued')) ?? [];
});

export async function saveIssued(): Promise<void> {
  await db.put('kv', 'issued', app.issued);
}

export async function signedInvite(kind: InviteKind, secret: Bytes, expiry: number, bound: Bytes, needsReply: boolean): Promise<Invite> {
  const st = myState()!;
  const inv: Invite = { kind, pool: st.pool, head: st.head, secret, expiry, tickets: ownTickets(), bound, needsReply, signer: myPub(), sig: new Uint8Array(64) };
  inv.sig = await sign(TAG_INVITE, inviteBody(inv));
  return inv;
}

/// Waits (briefly) for at least one of this pool's hubs to be connected.
async function ownHubsOnline(ms = 10_000): Promise<HubConn[]> {
  const until = Date.now() + ms;
  connectHubs();
  while (Date.now() < until) {
    const h = ownHubs().filter((c) => c.member);
    if (h.length) return h;
    await new Promise((r) => setTimeout(r, 200));
  }
  return [];
}

export async function issueAtHubs(token: Bytes, kind: number, expiry: number, bound: Bytes): Promise<void> {
  const hubs = await ownHubsOnline();
  if (!hubs.length) throw new Error('None of your hubs is online right now.');
  await Promise.all(hubs.map((h) => h.send({ t: F.ISSUE, vals: [token, kind, expiry, bound] })));
}

export const linkBase = (): string => `${location.origin}${location.pathname}`;

/// Makes a contact invite (§9.2). Without a hub, the invite asks for a reply instead.
/// `shareHub`: whoever accepts may use this identity's own hub (D42), shared as soon as they do.
export async function createContactInvite(note: string, shareHub = false): Promise<string> {
  // A pairing still under way (its screen left early) finishes first.
  await pairing?.catch(() => undefined);
  // A hub that just joined publishes its address a moment later: wait for it rather than make
  // an invite that says this identity has no hub.
  const st = myState();
  if (!ownTickets().length && st?.keys.some((k) => k.role === Role.Hub && isActive(st, k.key, Role.Hub))) {
    for (let i = 0; i < 50 && !ownTickets().length; i++) await new Promise((r) => setTimeout(r, 100));
  }
  const secret = random(16);
  const expiry = Date.now() + INVITE_TTL_MS;
  const needsReply = ownTickets().length === 0;
  if (!needsReply) await issueAtHubs(redeemToken(secret), InviteKind.Contact, expiry, ZERO32);
  const inv = await signedInvite(InviteKind.Contact, secret, expiry, ZERO32, needsReply);
  app.issued.push({ secret: hex(secret), kind: InviteKind.Contact, note: note.trim(), created: Date.now(), expiry, needsReply, bound: '', shareHub: shareHub && ownedHubs().length > 0 });
  await saveIssued();
  changed();
  return `${linkBase()}#i=${b64url(encodeInvite(inv))}`;
}

export { linkUrl, parseLink } from './rules.ts';

/// Shares this identity's hub with a new contact once their conversation exists (it registers
/// a moment after the invite is redeemed): the hub-grant travels in it.
async function shareOnceReady(pool: string): Promise<void> {
  const conv = hex(dmId(unhex(myPool()), unhex(pool)));
  for (let i = 0; i < 60 && !app.convs.has(conv); i++) await new Promise((r) => setTimeout(r, 1000));
  await setShareHub(pool, true);
}

export function inspectInvite(data: Bytes): Invite {
  checkInvite(data);
  const inv = decodeInvite(data);
  if (inv.expiry < Date.now()) throw new Error('This invite has expired. Ask for a new one.');
  return inv;
}

/// Accepts a contact invite (or a private-chat invite) and names the new contact.
export async function acceptContactInvite(inv: Invite, name: string): Promise<string> {
  const pool = hex(inv.pool);
  if (pool === myPool()) throw new Error('This is your own invite.');
  if (inv.needsReply) {
    // The inviter has no hub: register the same secret at this pool's hubs and reply (§9.2).
    if (!ownTickets().length) throw new Error('needs-hub');
    await issueAtHubs(redeemToken(inv.secret), InviteKind.Contact, inv.expiry, inv.pool);
    await unforget(pool);
    await saveContact({ pool, name: name.trim() || 'New contact', added: Date.now() });
    const st = myState()!;
    const tickets = ownTickets();
    const rep: Reply = { pool: st.pool, head: st.head, tickets, mac: replyMac(inv.secret, replyMacInput(st.pool, st.head, tickets)), signer: myPub(), sig: new Uint8Array(64) };
    rep.sig = await sign(TAG_REPLY, replyBody(rep));
    return `${linkBase()}#r=${b64url(encodeReply(rep))}`;
  }
  await redeemAt(inv.tickets, redeemToken(inv.secret), pool, name);
  return '';
}

async function redeemAt(tickets: Ticket[], token: Bytes, pool: string, name: string): Promise<void> {
  let lastErr: Error | null = null;
  for (const t of tickets) {
    try {
      const c = await oneShot(t);
      const p = waitFor(c, [F.REDEEMED, F.ERROR]);
      c.send({ t: F.REDEEM, vals: [token, me.log()] });
      const f = await p;
      const log = f.vals[0] as Bytes;
      await setPoolLog(pool, log);
      await unforget(pool);
      await saveContact({ pool, name: name.trim() || 'New contact', added: Date.now() });
      c.member = true;
      for (const h of ownHubs()) registerDms(h);
      connectHubs();
      return;
    } catch (e) {
      lastErr = e as Error;
    }
  }
  throw lastErr ?? new Error('This invite has no hub to connect to.');
}

/// Completes an invite this device sent without a hub, from the invitee's reply.
export async function acceptReply(data: Bytes): Promise<void> {
  const rep = decodeReply(data);
  const iss = app.issued.find((i) => i.needsReply && !i.used && checkReply(unhex(i.secret), data));
  if (!iss) throw new Error('This reply doesn’t match any invite you sent.');
  if (!verify(rep.signer, TAG_REPLY, replyBody(rep), rep.sig)) throw new Error('This reply is damaged.');
  await redeemAt(rep.tickets, redeemToken(unhex(iss.secret)), hex(rep.pool), iss.note);
  iss.used = true;
  await saveIssued();
}

/// Pairs a hub with this pool (§9.4): the hub signs its own addition; this device supplies
/// the quorum, collecting other devices' signatures through existing hubs when needed.
let pairing: Promise<void> | null = null;

export function pairHub(inv: Invite): Promise<void> {
  pairing = pairNow(inv);
  return pairing;
}

async function pairNow(inv: Invite): Promise<void> {
  if (inv.kind !== InviteKind.HubPairing) throw new Error('This isn’t a hub pairing link.');
  const t = inv.tickets[0];
  const c = await oneShot(t);
  let p = waitFor(c, [F.REDEEMED, F.ERROR]);
  c.send({ t: F.PAIR, vals: [redeemToken(inv.secret)] });
  await p;
  const op = await newOp({ t: 'add', key: t.hub, role: Role.Hub });
  p = waitFor(c, [F.OPS_AT, F.PROPOSAL, F.ERROR], 30_000);
  c.send({ t: F.PROPOSE, vals: [encodeOp(op)] });
  const f = await p;
  if (f.t === F.PROPOSAL) {
    for (const h of ownHubs()) h.send({ t: F.PROPOSE, vals: [f.vals[0] as Bytes] });
    notify('Waiting for your other devices to approve the hub.');
    return;
  }
  await setPoolLog(myPool(), f.vals[0] as Bytes);
  // This identity now owns the hub (it had no owner to attest when the session opened).
  await markOwnHub(c);
  // The hub now treats this session as a member of its own pool.
  c.member = true;
  await emit('hub-open', c);
  connectHubs();
  notify('Your hub has been paired with your identity.');
}

handle(F.REDEEMED, async (_c, f, consumed) => {
  // Someone redeemed one of this identity's invites: name them from the invite's private note.
  if (consumed || f.vals.length < 2) return;
  try {
    const pool = hex(replayPool(f.vals[0] as Bytes).pool);
    const token = hex(f.vals[1] as Bytes);
    const iss = app.issued.find((i) => hex(redeemToken(unhex(i.secret))) === token);
    if (!iss) return;
    iss.used = true;
    await saveIssued();
    await unforget(pool);
    const ct = app.contacts.get(pool);
    if (iss.note && (!ct || ct.name === 'New contact')) await saveContact({ pool, name: iss.note, added: ct?.added ?? Date.now() });
    notify(`${iss.note || 'Someone'} accepted your invite.`);
    if (iss.shareHub) void shareOnceReady(pool);
  } catch {
    /* ignored */
  }
});
