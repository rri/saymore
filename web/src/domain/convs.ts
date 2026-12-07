// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/convs — contacts, conversations and messages.
//
// Spec:
// - A 1:1 conversation's ID is dm(pool, peer); a channel's is its roster's; the pool's own
//   conversation dm(pool, pool) carries own-device data (names, display name, switched-off hubs)
//   as `sync` messages, sent half a second after a change.
// - `send(conv, content)` seals the content (D41), signs, stores it as pending (○) and hands it
//   to every connected hub of the conversation; pending messages go out again whenever a hub
//   opens (R9).
// - `ingestMessage` accepts a message only if the core verifies it, its pool is a member, and
//   the author is accepted at its time; it opens it (or keeps it locked until the key arrives,
//   R8), dedupes by ID, upgrades status (pending < received < hub < delivered < read), copies it
//   to the conversation's hubs that lack it (D8), and acts on receipts, leave, sync, keys and
//   hub grants. Others' messages raise the unread count and get a delivery receipt (batched).
// - `markRead` clears unread and sends read receipts only where enabled (D11).
// - Channels: two or more contacts, a fixed signed roster (D6); leaving is a `leave` message.
// - Names: a contact's or channel's name is local; "You" for this identity.
// - Frames: CONV (a conversation this hub carries), MSG_AT (a message), SYNCED (more to fetch).
// Tests: tests/unit/domain.test.mjs (rank, isVisible, memberName), browser tests.

import { checkMessage, checkRoster, dmId, redeemToken } from '../core/wasm.ts';
import { random } from '../crypto/keys.ts';
import { type Bytes, compare, hex, unhex, utf8 } from '../lib/bytes.ts';
import type { HubConn } from '../net/hubconn.ts';
import { connectHubs, convHubs } from '../net/hubs.ts';
import { handle } from '../net/router.ts';
import type { Frame } from '../proto/frame.ts';
import * as F from '../proto/frames.ts';
import { InviteKind, encodeInvite } from '../proto/link.ts';
import { type Content, type Message, type Roster, TAG_MSG, TAG_ROSTER, decodeMessage, decodeRoster, encodeMessage, encodeRoster, messageBody, rosterBody } from '../proto/msg.ts';
import * as db from '../store/db.ts';
import { addDeviceNames, myPool, myPub, sign } from './identity.ts';
import { issueAtHubs, saveIssued, signedInvite } from './invites.ts';
import { openContent, sealContent } from './keyring.ts';
import { acceptsAuthor, convTickets, ownTickets, ticketsOf } from './pool.ts';
import { noteSeen } from './presence.ts';
import { notifyLevel, rank, visibleKinds } from './rules.ts';
import { takeDisabledHubs, takeGrant } from './sharing.ts';
import { type Contact, type Conv, INVITE_TTL_MS, type Msg, type Profile, app, changed, on } from './state.ts';

/// Asks an own hub to carry this pool's 1:1 conversations too (D8, D40).
export function registerDms(c: HubConn): void {
  if (!ownTickets().some((t) => hex(t.hub) === c.key)) return;
  for (const conv of app.convs.values()) {
    const log = conv.kind === 1 && conv.peer && conv.peer !== myPool() ? app.pools.get(conv.peer)?.log : undefined;
    if (log) c.send({ t: F.DM, vals: [log] });
  }
}

function subscribeAll(c: HubConn): void {
  registerDms(c);
  const vals: (number | Bytes)[] = [];
  for (const conv of app.convs.values()) {
    if (!convHubs(conv).includes(c)) continue;
    vals.push(unhex(conv.id), conv.cursors[c.key] ?? 0);
  }
  if (vals.length) c.send({ t: F.SUB, vals });
  // Share the logs of pools this hub's conversations involve, so it can check authors.
  for (const p of app.pools.values()) c.send({ t: F.OPS, vals: [p.log] });
}

async function onConv(c: HubConn, f: Frame): Promise<void> {
  const id = hex(f.vals[0] as Bytes);
  if (isGone(id, f.vals[1] === 1 ? hex(f.vals[2] as Bytes) : undefined)) return;
  let conv = app.convs.get(id);
  if (f.vals[1] === 1) {
    const peer = hex(f.vals[2] as Bytes);
    if (!conv) {
      conv = { id, kind: 1, peer, members: [myPool(), peer].sort(), left: [], cursors: {}, unread: 0, last: Date.now() };
      if (peer !== myPool() && !app.contacts.has(peer)) await saveContact({ pool: peer, name: 'New contact', added: Date.now() });
    }
  } else {
    const rosterBytes = f.vals[2] as Bytes;
    try {
      checkRoster(rosterBytes);
    } catch {
      return;
    }
    const ro = decodeRoster(rosterBytes);
    const left = f.vals[3] as Bytes | undefined;
    const leftList: string[] = [];
    for (let i = 0; left && i + 32 <= left.length; i += 32) leftList.push(hex(left.subarray(i, i + 32)));
    if (!conv) conv = { id, kind: 2, roster: hex(rosterBytes), members: ro.members.map(hex), left: [], cursors: {}, unread: 0, last: ro.ts };
    conv.left = leftList;
  }
  await saveConv(conv);
  if (c.member) c.send({ t: F.SUB, vals: [unhex(id), conv.cursors[c.key] ?? 0] });
  connectHubs();
}

export async function saveContact(ct: Contact, sync = true): Promise<void> {
  app.contacts.set(ct.pool, ct);
  await db.put('contacts', ct.pool, ct);
  if (sync && ct.name !== 'New contact') scheduleSync();
  changed();
}

export async function renameContact(pool: string, name: string): Promise<void> {
  const ct = app.contacts.get(pool);
  if (ct) await saveContact({ ...ct, name: name.trim() || ct.name });
}

// Contact and channel names stay on the receiving side, but follow you to your other devices,
// with your display name (D36): they travel as Sync messages in the pool's own conversation,
// which only its own hubs carry. Without a hub, devices fetch them from each other (fetch.ts).

export const selfConvId = (): string => hex(dmId(unhex(myPool()), unhex(myPool())));

let syncTimer: ReturnType<typeof setTimeout> | null = null;

export function scheduleSync(): void {
  if (syncTimer) clearTimeout(syncTimer);
  syncTimer = setTimeout(() => {
    syncTimer = null;
    if (!app.convs.has(selfConvId())) return;
    const contacts: Record<string, string> = {};
    for (const c of app.contacts.values()) if (c.name !== 'New contact') contacts[c.pool] = c.name;
    void send(selfConvId(), { t: 'sync', data: utf8(JSON.stringify({ contacts, me: app.profile, devices: app.deviceNames, disabledHubs: app.disabledHubs, gone: app.gone })) });
  }, 500);
}

export async function applySync(data: Bytes): Promise<void> {
  let v: { contacts?: Record<string, string>; channels?: Record<string, string>; me?: Profile; devices?: Record<string, string>; disabledHubs?: string[]; gone?: { convs?: unknown; pools?: unknown } };
  try {
    v = JSON.parse(new TextDecoder().decode(data));
  } catch {
    return;
  }
  for (const [pool, name] of Object.entries(v.contacts ?? {})) {
    if (typeof name !== 'string' || !/^[0-9a-f]{64}$/.test(pool)) continue;
    const ct = app.contacts.get(pool);
    if (ct?.name !== name) await saveContact({ pool, name: name.slice(0, 100), added: ct?.added ?? Date.now() }, false);
  }
  if (v.devices && typeof v.devices === 'object') await addDeviceNames(v.devices);
  if (Array.isArray(v.disabledHubs)) await takeDisabledHubs(v.disabledHubs);
  await takeGone(v.gone);
  if (v.me && typeof v.me.name === 'string' && typeof v.me.ts === 'number' && v.me.ts > app.profile.ts) {
    app.profile = { name: v.me.name.slice(0, 100), ts: v.me.ts };
    await db.put('kv', 'profile', app.profile);
    changed();
  }
}

export async function saveConv(c: Conv): Promise<void> {
  app.convs.set(c.id, c);
  if (!app.msgs.has(c.id)) app.msgs.set(c.id, []);
  await db.put('convs', c.id, c);
  changed();
}

/// Any member renames a channel for everyone (sealed, the latest wins).
export async function renameChannel(id: string, name: string): Promise<void> {
  const c = app.convs.get(id);
  const n = name.trim().slice(0, 100);
  if (!c || !n || n === c.name) return;
  const m = await send(id, { t: 'channel-name', name: n });
  // Taken in here too: this device doesn't process its own messages when they come back.
  await saveConv({ ...c, name: n, nameTs: m.ts });
}

// ---- leaving and deleting: gone for good, on every own device ------------------------------------

on('load', async () => {
  const g = await db.get<{ convs: string[]; pools: string[] }>('kv', 'gone');
  if (g) app.gone = g;
});
const isGone = (conv: string, peer?: string): boolean => app.gone.convs.includes(conv) || (!!peer && app.gone.pools.includes(peer));

/// Forgets a conversation here: its messages, attachments and the conversation itself.
async function forgetConv(id: string): Promise<void> {
  for (const m of app.msgs.get(id) ?? []) {
    await db.del('msgs', m.id);
    const ct = m.plain;
    if (ct?.t === 'attachment') await db.del('blobs', hex(ct.hash));
  }
  app.msgs.delete(id);
  app.convs.delete(id);
  app.incomingCalls.delete(id);
  await db.del('convs', id);
}

/// Takes in what another own device left or deleted.
export async function takeGone(g: { convs?: unknown; pools?: unknown } | undefined): Promise<void> {
  const ok = (x: unknown): x is string => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x);
  const convs = Array.isArray(g?.convs) ? g!.convs.filter(ok) : [];
  const pools = Array.isArray(g?.pools) ? g!.pools.filter(ok) : [];
  const next = { convs: [...new Set([...app.gone.convs, ...convs])], pools: [...new Set([...app.gone.pools, ...pools])] };
  if (next.convs.length === app.gone.convs.length && next.pools.length === app.gone.pools.length) return;
  app.gone = next;
  await db.put('kv', 'gone', app.gone);
  for (const id of next.convs) if (app.convs.has(id)) await forgetConv(id);
  for (const p of next.pools) if (app.contacts.has(p)) await forgetContact(p);
  changed();
}

async function forgetContact(pool: string): Promise<void> {
  for (const c of [...app.convs.values()]) if (c.kind === 1 && c.peer === pool) await forgetConv(c.id);
  app.contacts.delete(pool);
  await db.del('contacts', pool);
}

/// UX C3: the contact, the 1:1 and its attachments are erased on all own devices; shared
/// channels stay. Hub sharing with them stops.
export async function deleteContact(pool: string): Promise<void> {
  if (app.contacts.get(pool)?.shareHub) await (await import('./sharing.ts')).setShareHub(pool, false);
  app.gone = { ...app.gone, pools: [...new Set([...app.gone.pools, pool])] };
  await db.put('kv', 'gone', app.gone);
  await forgetContact(pool);
  scheduleSync();
  changed();
}

/// A contact made again (a new invite either way) is no longer deleted.
export async function unforget(pool: string): Promise<void> {
  if (!app.gone.pools.includes(pool)) return;
  app.gone = { ...app.gone, pools: app.gone.pools.filter((p) => p !== pool) };
  await db.put('kv', 'gone', app.gone);
}

async function onMessage(c: HubConn, convId: string, cursor: number, bytes: Bytes): Promise<void> {
  const conv = app.convs.get(convId);
  if (!conv) return;
  conv.cursors[c.key] = Math.max(conv.cursors[c.key] ?? 0, cursor);
  if (!(await ingestMessage(conv, bytes, { hub: c }))) await saveConv(conv);
}

/// Takes in a message that arrived from a hub, or was fetched from another of this pool's
/// devices (`fetched`: its status and read flag there). Returns whether it was valid.
export async function ingestMessage(conv: Conv, bytes: Bytes, from: { hub?: HubConn; fetched?: { status: Msg['status']; read?: boolean } }): Promise<boolean> {
  const convId = conv.id;
  let id: string;
  let m: Message;
  try {
    id = hex(checkMessage(bytes));
    m = decodeMessage(bytes);
  } catch {
    return false;
  }
  const pool = hex(m.pool);
  const st = app.pools.get(pool)?.st;
  if (hex(m.conv) !== convId || !conv.members.includes(pool) || !st || !acceptsAuthor(st, m.author, m.ts)) return false;
  // What they write says when they were last around (UX H1, round 8).
  if (pool !== myPool()) noteSeen(pool, m.ts);
  const c = from.hub;
  const list = app.msgs.get(convId) ?? [];
  const existing = list.find((x) => x.id === id);
  if (existing) {
    const hubs = new Set(existing.hubs ?? []);
    const better = from.fetched && rank(from.fetched.status) > rank(existing.status);
    if (existing.status === 'pending' || (c && !hubs.has(c.key)) || better || (from.fetched?.read && !existing.read)) {
      if (existing.status === 'pending' && c) existing.status = 'hub';
      if (better) existing.status = from.fetched!.status;
      if (from.fetched?.read && !existing.read) {
        existing.read = true;
        conv.unread = Math.max(0, conv.unread - 1);
      }
      if (c) hubs.add(c.key);
      existing.hubs = [...hubs];
      await db.put('msgs', id, existing);
    }
    replicate(conv, existing);
  } else {
    const mine = pool === myPool();
    const msg: Msg = { id, conv: convId, bytes, ts: m.ts, pool, status: from.fetched?.status ?? (mine ? 'hub' : 'received'), hubs: c ? [c.key] : [], read: from.fetched?.read };
    const plain = await openContent(conv, m);
    if (plain) msg.plain = plain;
    else msg.locked = true;
    replicate(conv, msg);
    list.push(msg);
    list.sort((a, b) => a.ts - b.ts);
    app.msgs.set(convId, list);
    await db.put('msgs', id, msg);
    if (plain) await takeContent(conv, msg, plain, !!c);
  }
  await saveConv(conv);
  return true;
}

/// Acts on a message's content once it's readable: device sync, receipts, unread counts.
async function takeContent(conv: Conv, msg: Msg, c2: Content, fromHub: boolean): Promise<void> {
  const mine = msg.pool === myPool();
  if (c2.t === 'sync') {
    if (mine && conv.id === selfConvId()) await applySync(c2.data);
  } else if (c2.t === 'delivered' || c2.t === 'read') {
    for (const ref of c2.ids) {
      const target = (app.msgs.get(conv.id) ?? []).find((x) => x.id === hex(ref) && x.pool === myPool());
      if (target && (target.status !== 'read' || c2.t === 'read')) {
        target.status = c2.t === 'read' ? 'read' : target.status === 'read' ? 'read' : 'delivered';
        await db.put('msgs', target.id, target);
      }
    }
  } else if (c2.t === 'leave') {
    if (!conv.left.includes(msg.pool)) conv.left.push(msg.pool);
  } else if (c2.t === 'channel-name') {
    if (conv.kind === 2 && msg.ts >= (conv.nameTs ?? 0)) {
      conv.name = c2.name;
      conv.nameTs = msg.ts;
    }
  } else if (c2.t === 'keys') {
    /* taken in by openContent */
  } else if (c2.t === 'hub-grant') {
    await takeGrant(conv, msg, c2.on);
  } else {
    conv.last = Math.max(conv.last, msg.ts);
    if (!mine) {
      if (!msg.read) conv.unread++;
      if (fromHub) queueReceipt(conv.id, msg.id);
    }
  }
}

/// A message that arrived before its key, opened now that the key is here.
on('keys-arrived', async () => {
  for (const list of app.msgs.values()) for (const m of list) if (m.locked) await retryLocked(m);
});
async function retryLocked(msg: Msg): Promise<void> {
  const conv = app.convs.get(msg.conv);
  if (!conv || !msg.locked) return;
  const plain = await openContent(conv, decodeMessage(msg.bytes));
  if (!plain) return;
  msg.plain = plain;
  msg.locked = false;
  await db.put('msgs', msg.id, msg);
  await takeContent(conv, msg, plain, msg.status === 'received');
  await saveConv(conv);
  changed();
}

/// A message's readable content (as sealed, while its key is missing).
export const contentOf = (m: Msg): Content => m.plain ?? decodeMessage(m.bytes).content;


/// Hands a message to the conversation's other hubs that don't have it yet, so every
/// participant hub ends up with the full conversation (D8).
function replicate(conv: Conv, m: Msg): void {
  const have = new Set(m.hubs ?? []);
  // A message still fresh may wake the members it hasn't reached; an old one shouldn't.
  const level = m.plain && Date.now() - m.ts < 10 * 60_000 ? notifyLevel(m.plain) : 0;
  for (const h of convHubs(conv)) {
    if (!have.has(h.key)) h.send({ t: F.MSG, vals: [m.bytes, level] });
  }
}

const receiptQueue = new Map<string, Set<string>>();

let receiptTimer: ReturnType<typeof setTimeout> | null = null;

function queueReceipt(conv: string, id: string): void {
  const s = receiptQueue.get(conv) ?? new Set<string>();
  s.add(id);
  receiptQueue.set(conv, s);
  if (!receiptTimer)
    receiptTimer = setTimeout(async () => {
      receiptTimer = null;
      for (const [cv, ids] of receiptQueue) {
        receiptQueue.delete(cv);
        await send(cv, { t: 'delivered', ids: [...ids].map(unhex) });
      }
    }, 800);
}

/// Marks a conversation read; sends read receipts if enabled for it (D11).
export async function markRead(convId: string): Promise<void> {
  const conv = app.convs.get(convId);
  if (!conv) return;
  const unreadIds = (app.msgs.get(convId) ?? []).filter((m) => m.pool !== myPool() && !m.read && isVisible(m)).map((m) => m);
  if (!conv.unread && !unreadIds.length) return;
  conv.unread = 0;
  for (const m of unreadIds) {
    m.read = true;
    await db.put('msgs', m.id, m);
  }
  await saveConv(conv);
  if (conv.readReceipts && unreadIds.length) await send(convId, { t: 'read', ids: unreadIds.map((m) => unhex(m.id)) });
}

export async function setReadReceipts(convId: string, on: boolean): Promise<void> {
  const c = app.convs.get(convId);
  if (c) await saveConv({ ...c, readReceipts: on });
}

export function isVisible(m: Msg): boolean {
  return visibleKinds.has(contentOf(m).t);
}

export async function send(convId: string, content: Content): Promise<Msg> {
  const env = { conv: unhex(convId), pool: unhex(myPool()), author: myPub(), ts: Date.now() };
  // Sealed on this device (D41): hubs store only ciphertext.
  const m: Omit<Message, 'sig'> = { ...env, content: await sealContent(app.convs.get(convId)!, env, content) };
  const sig = await sign(TAG_MSG, messageBody(m));
  const bytes = encodeMessage({ ...m, sig });
  const id = hex(checkMessage(bytes));
  const msg: Msg = { id, conv: convId, bytes, ts: m.ts, pool: myPool(), status: 'pending', plain: content };
  const visible = content.t !== 'delivered' && content.t !== 'read' && content.t !== 'sync' && content.t !== 'keys' && content.t !== 'hub-grant';
  if (visible) {
    const list = app.msgs.get(convId) ?? [];
    list.push(msg);
    app.msgs.set(convId, list);
    const conv = app.convs.get(convId)!;
    conv.last = m.ts;
    await saveConv(conv);
  }
  await db.put('msgs', id, msg);
  if (!visible) app.msgs.get(convId)?.push(msg);
  pushMsg(msg);
  changed();
  return msg;
}

function pushMsg(msg: Msg): void {
  const conv = app.convs.get(msg.conv);
  if (!conv) return;
  // The hub can't read it: say whether it's worth waking the other members' devices (round 7).
  const level = msg.plain ? notifyLevel(msg.plain) : 0;
  for (const h of convHubs(conv)) h.send({ t: F.MSG, vals: [msg.bytes, level] });
}

/// Resends messages no hub has confirmed (the outbox).
export async function flushOutbox(): Promise<void> {
  for (const list of app.msgs.values()) for (const m of list) if (m.status === 'pending' && m.pool === myPool()) pushMsg(m);
}

export function decoded(m: Msg): Message {
  return { ...decodeMessage(m.bytes), content: contentOf(m) };
}

export async function createChannel(members: string[], name: string): Promise<string> {
  if (!ownTickets().length && !members.some((m) => ticketsOf(app.pools.get(m)?.st).length)) {
    throw new Error('needs-hub');
  }
  const all = [...new Set([myPool(), ...members])].map(unhex).sort(compare);
  const ro: Omit<Roster, 'sig'> = { creator: unhex(myPool()), members: all, ts: Date.now(), nonce: random(16), signer: myPub() };
  const sig = await sign(TAG_ROSTER, rosterBody(ro));
  const bytes = encodeRoster({ ...ro, sig });
  const id = hex(checkRoster(bytes));
  const conv: Conv = { id, kind: 2, roster: hex(bytes), members: all.map(hex), left: [], cursors: {}, unread: 0, last: ro.ts };
  await saveConv(conv);
  // Every member pool's hubs may serve it; give them the roster and the members' pool logs.
  for (const h of [...app.hubs.values()].filter((x) => x.state === 'open' && x.member)) {
    if (!convTickets(conv).some((t) => hex(t.hub) === h.key)) continue;
    for (const p of conv.members) {
      const l = app.pools.get(p)?.log;
      if (l) h.send({ t: F.OPS, vals: [l] });
    }
    h.send({ t: F.ROSTER, vals: [bytes] });
    h.send({ t: F.SUB, vals: [unhex(id), 0] });
  }
  connectHubs();
  if (name.trim()) await renameChannel(id, name);
  return id;
}

/// Leaves a channel for good: the leave goes out, then the channel is gone from every own device.
export async function leaveChannel(id: string): Promise<void> {
  await send(id, { t: 'leave' });
  app.gone = { ...app.gone, convs: [...new Set([...app.gone.convs, id])] };
  await db.put('kv', 'gone', app.gone);
  await forgetConv(id);
  scheduleSync();
  changed();
}

/// Offers a private chat to one channel member (D12): an invite bound to their pool.
export async function offerPrivateChat(channel: string, member: string): Promise<void> {
  if (!ownTickets().length) throw new Error('A private chat runs on your own hub, and you don’t have one yet.');
  const secret = random(16);
  const expiry = Date.now() + INVITE_TTL_MS;
  await issueAtHubs(redeemToken(secret), InviteKind.PrivateChat, expiry, unhex(member));
  const inv = await signedInvite(InviteKind.PrivateChat, secret, expiry, unhex(member), false);
  app.issued.push({ secret: hex(secret), kind: InviteKind.PrivateChat, note: '', created: Date.now(), expiry, needsReply: false, bound: member });
  await saveIssued();
  await send(channel, { t: 'private-invite', invite: encodeInvite(inv) });
}

export function memberName(pool: string): string {
  if (pool === myPool()) return 'You';
  return app.contacts.get(pool)?.name ?? `Member ${pool.slice(0, 6)}`;
}

export function convTitle(c: Conv): string {
  if (c.kind === 1) return app.contacts.get(c.peer!)?.name ?? 'Contact';
  return c.name ?? c.members.filter((m) => m !== myPool()).map(memberName).join(', ');
}

// ---- events and frames -------------------------------------------------------------------------

on('own-data', () => scheduleSync());
on('hub-open', (c: HubConn) => {
  if (c.member) subscribeAll(c);
  void flushOutbox();
});
handle(F.CONV, (c, f) => onConv(c, f));
handle(F.MSG_AT, (c, f) => onMessage(c, hex(f.vals[0] as Bytes), f.vals[1] as number, f.vals[2] as Bytes));
handle(F.SYNCED, (c, f) => {
  const conv = app.convs.get(hex(f.vals[0] as Bytes));
  if (conv && (f.vals[1] as number) < (f.vals[2] as number)) c.send({ t: F.SUB, vals: [unhex(conv.id), f.vals[1] as number] });
});
