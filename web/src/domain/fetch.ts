// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/fetch — what one own device fetches from another (D32, D33): the signed payload
// and the direct connection. Tests: tests/e2e/fetch.spec.mjs.
// Fetching from another of your devices without a hub (D32, §9.3).
//
// A fetch is one-way: the device that reads a code pulls what the showing device put in it. The
// code carries a signed payload: the identity's log, contacts (with their logs, so their hubs are
// known), the display name and names, conversations since the recent window, optionally their
// attachments, a WebRTC offer or answer, and proposals waiting for signatures. A link code also
// carries a one-time admit seed, so a new device can join (D33).
//
// When both devices have fetched from each other, the second code carries the answer to the
// first one's offer, and the devices try a direct connection on the local network (WebRTC with
// no ICE servers: nothing outside the two devices). Over it, each sends everything: all
// conversations and every attachment.

import { replayPool, verify } from '../core/wasm.ts';
import { signWith } from '../crypto/keys.ts';
import { type Bytes, concat, eq, hex, unhex } from '../lib/bytes.ts';
import { Reader } from '../lib/codec.ts';
import { iceServers } from '../net/ice.ts';
import { decodeMessage } from '../proto/msg.ts';
import { Role, decodeOp, encodeOp, isSuspended } from '../proto/pool.ts';
import * as db from '../store/db.ts';
import * as A from './api.ts';
import { exportKeys, importKeys } from './keyring.ts';
import { app } from './state.ts';

export const TAG_FETCH = 'saymore/fetch/1';
const MAGIC = 'saymore-fetch/1';

/// Per item: fetched, failed, or skipped (left for a hub or the direct connection, as the sync
/// preferences say).
export type Outcome = 'ok' | 'failed' | 'skipped';
export interface Results {
  identity: Outcome;
  contacts: Outcome;
  recent: Outcome;
  older: Outcome;
  attachments: Outcome;
}
export const RESULT_ITEMS: [keyof Results, string][] = [
  ['identity', 'Identity'],
  ['contacts', 'Contacts'],
  ['recent', 'Recent conversations'],
  ['older', 'Older conversations'],
  ['attachments', 'Attachments'],
];

interface Meta {
  pool: string;
  from: string;
  sentAt: number;
  /// Messages from this time on are included (0: all of them).
  since: number;
  /// Whether the sender has messages from before `since`.
  older: boolean;
  /// Attachments the included messages refer to that aren't included.
  missing: number;
  profile: A.Profile;
  devices: Record<string, string>;
  contacts: A.Contact[];
  convs: Omit<A.Conv, 'cursors' | 'unread'>[];
  msgMeta: [A.Msg['status'], 0 | 1][];
  proposals: string[];
  offer?: string;
  answer?: string;
  /// What the sender fetched from the receiver (the second fetch reports the first).
  results?: Results;
  /// The identity's encryption keys (D41): pool box keys and conversation keys.
  keys?: ReturnType<typeof exportKeys>;
  /// Shared hubs switched off (D42).
  disabledHubs?: string[];
  /// Channels left and contacts deleted: never brought back.
  gone?: { convs: string[]; pools: string[] };
}

export interface Payload {
  meta: Meta;
  log: Bytes;
  logs: Bytes[];
  msgs: Bytes[];
  blobs: { hash: Bytes; mime: string; data: Bytes }[];
  seed: Bytes;
}

// ---- encoding ---------------------------------------------------------------------------------

/// A length-prefixed builder over byte chunks (fast for large attachments; Writer is per-byte).
class Chunks {
  parts: Bytes[] = [];
  u32(n: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n);
    this.parts.push(b);
    return this;
  }
  bytes(b: Bytes): this {
    this.u32(b.length);
    this.parts.push(b);
    return this;
  }
  str(s: string): this {
    return this.bytes(new TextEncoder().encode(s));
  }
  finish(): Bytes {
    return concat(...this.parts);
  }
}

function encodeBody(p: Payload): Bytes {
  const c = new Chunks().str(MAGIC).str(JSON.stringify(p.meta)).bytes(p.log);
  c.u32(p.logs.length);
  for (const l of p.logs) c.bytes(l);
  c.u32(p.msgs.length);
  for (const m of p.msgs) c.bytes(m);
  c.u32(p.blobs.length);
  for (const b of p.blobs) c.bytes(b.hash).str(b.mime).bytes(b.data);
  return c.bytes(p.seed).finish();
}

function decodeBody(body: Bytes): Payload {
  const r = new Reader(body);
  if (r.str() !== MAGIC) throw new Error('That isn’t a saymore code.');
  const meta = JSON.parse(r.str()) as Meta;
  const log = r.bytes();
  const logs: Bytes[] = [];
  for (let n = r.count(); n > 0; n--) logs.push(r.bytes());
  const msgs: Bytes[] = [];
  for (let n = r.count(); n > 0; n--) msgs.push(r.bytes());
  const blobs: Payload['blobs'] = [];
  for (let n = r.count(); n > 0; n--) blobs.push({ hash: r.bytes(), mime: r.str(), data: r.bytes() });
  const seed = r.bytes();
  r.end();
  return { meta, log, logs, msgs, blobs, seed };
}

async function deflate(b: Bytes, how: 'compress' | 'decompress'): Promise<Bytes> {
  const s = new Blob([b as Uint8Array<ArrayBuffer>]).stream().pipeThrough(how === 'compress' ? new CompressionStream('deflate-raw') : new DecompressionStream('deflate-raw'));
  return new Uint8Array(await new Response(s).arrayBuffer());
}

/// Signs and compresses a payload: deflate(body ‖ from key ‖ signature).
async function seal(p: Payload): Promise<Bytes> {
  const body = encodeBody(p);
  const sig = await signWith(app.key!, TAG_FETCH, body);
  return deflate(concat(body, A.myPub(), sig), 'compress');
}

/// Decompresses and checks a payload's signature (not yet whose key it is).
export async function open(sealed: Bytes): Promise<Payload> {
  const all = await deflate(sealed, 'decompress');
  if (all.length < 96) throw new Error('That code is damaged.');
  const body = all.subarray(0, all.length - 96);
  const from = all.subarray(all.length - 96, all.length - 64);
  if (!verify(from, TAG_FETCH, body, all.subarray(all.length - 64))) throw new Error('That code is damaged.');
  const p = decodeBody(body);
  if (p.meta.from !== hex(from)) throw new Error('That code is damaged.');
  return p;
}

// ---- building ---------------------------------------------------------------------------------

const WEEK = 7 * 24 * 3600 * 1000;

/// Everything this device sends: by camera, the recent window and (if set) attachments; over a
/// direct connection, everything.
export async function build(opts: { full: boolean; seed?: Bytes; offer?: string; answer?: string; results?: Results }): Promise<Payload> {
  const weeks = app.fetchSettings.weeks;
  const since = opts.full || weeks === 0 ? 0 : Date.now() - weeks * WEEK;
  const withBlobs = opts.full || !app.fetchSettings.limit;
  const msgs: Bytes[] = [];
  const msgMeta: Meta['msgMeta'] = [];
  const blobs: Payload['blobs'] = [];
  let older = false;
  let missing = 0;
  const seen = new Set<string>();
  for (const list of app.msgs.values()) {
    for (const m of list) {
      if (m.ts < since) {
        older = true;
        continue;
      }
      msgs.push(m.bytes);
      msgMeta.push([m.status, m.read ? 1 : 0]);
      const ct = A.contentOf(m);
      if (ct.t !== 'attachment' || seen.has(hex(ct.hash))) continue;
      seen.add(hex(ct.hash));
      const blob = withBlobs ? await db.get<Blob>('blobs', hex(ct.hash)) : undefined;
      if (blob) blobs.push({ hash: ct.hash, mime: ct.mime, data: new Uint8Array(await blob.arrayBuffer()) });
      else missing++;
    }
  }
  const me = A.myPool();
  const meta: Meta = {
    pool: me,
    from: hex(A.myPub()),
    sentAt: Date.now(),
    since,
    older,
    missing,
    profile: app.profile,
    devices: app.deviceNames,
    contacts: [...app.contacts.values()],
    convs: [...app.convs.values()].map(({ cursors: _c, unread: _u, ...rest }) => rest),
    msgMeta,
    proposals: [...app.outgoing, ...[...app.proposals.values()].map((p) => p.op), ...A.pendingRecoveryOps()].map((op) => hex(encodeOp(op))),
    offer: opts.offer,
    answer: opts.answer,
    results: opts.results,
    keys: exportKeys(),
    disabledHubs: app.disabledHubs,
    gone: app.gone,
  };
  return {
    meta,
    log: app.pools.get(me)!.log,
    logs: [...app.pools.entries()].filter(([k]) => k !== me).map(([, v]) => v.log),
    msgs,
    blobs,
    seed: opts.seed ?? new Uint8Array(),
  };
}

export const sealed = async (opts: Parameters<typeof build>[0]): Promise<Bytes> => seal(await build(opts));

// ---- applying ---------------------------------------------------------------------------------

/// Takes in a fetched payload. A device still waiting to join needs a link code (with a seed);
/// any other device only takes codes from its own identity's devices.
export async function apply(p: Payload): Promise<Results> {
  const m = p.meta;
  if (!app.identity?.pool) {
    if (!p.seed.length) throw new Error('That isn’t a link code. On your other device, choose Link a new device.');
    await A.joinWith(p.log, p.seed);
  } else if (m.pool !== A.myPool()) {
    throw new Error('That code is from a different identity.');
  }
  const st = replayPool(p.log);
  if (hex(st.pool) !== m.pool) throw new Error('That code is damaged.');
  const from = unhex(m.from);
  if (!st.keys.some((k) => eq(k.key, from) && k.role === Role.Device) || isSuspended(st, from)) throw new Error('That code isn’t from one of your devices.');
  await A.setPoolLog(m.pool, p.log);
  for (const l of p.logs) {
    try {
      await A.setPoolLog(hex(replayPool(l).pool), l);
    } catch {
      /* an invalid log is skipped */
    }
  }
  // Keys first, so the messages below open; what was left or deleted stays gone.
  await importKeys(m.keys);
  await A.takeGone(m.gone);
  for (const c of m.contacts) {
    if (app.gone.pools.includes(c?.pool)) continue;
    if (typeof c?.pool !== 'string' || !/^[0-9a-f]{64}$/.test(c.pool) || typeof c.name !== 'string') continue;
    const cur = app.contacts.get(c.pool);
    const share = { shareHub: c.shareHub === true ? true : c.shareHub === false ? false : cur?.shareHub, theyShare: c.theyShare === true || (c.theyShare === undefined && cur?.theyShare) };
    if (!cur || cur.name !== c.name || cur.shareHub !== share.shareHub || !!cur.theyShare !== share.theyShare)
      await A.saveContact({ pool: c.pool, name: c.name.slice(0, 100), added: cur?.added ?? c.added, ...share }, false);
  }
  for (const c of m.convs) {
    if (typeof c?.id !== 'string' || !/^[0-9a-f]{64}$/.test(c.id) || app.gone.convs.includes(c.id) || (c.peer && app.gone.pools.includes(c.peer))) continue;
    const cur = app.convs.get(c.id);
    if (cur) {
      const left = [...new Set([...cur.left, ...(c.left ?? [])])];
      await A.saveConv({ ...cur, left, name: c.name ?? cur.name, last: Math.max(cur.last, c.last ?? 0) });
    } else if (c.kind === 1 || c.kind === 2) {
      await A.saveConv({ ...c, cursors: {}, unread: 0, last: c.last ?? 0, left: c.left ?? [], members: c.members ?? [] });
    }
  }
  for (let i = 0; i < p.msgs.length; i++) {
    let convId: string;
    try {
      convId = hex(decodeMessage(p.msgs[i]).conv);
    } catch {
      continue;
    }
    const conv = app.convs.get(convId);
    const [status, read] = m.msgMeta[i] ?? ['received', 0];
    if (conv) await A.ingestMessage(conv, p.msgs[i], { fetched: { status, read: read === 1 } });
  }
  for (const b of p.blobs) {
    if (await A.blobMatches(b.hash, b.data)) await db.put('blobs', hex(b.hash), new Blob([b.data as Uint8Array<ArrayBuffer>], { type: b.mime }));
  }
  if (m.profile && typeof m.profile.name === 'string' && m.profile.ts > app.profile.ts) await A.setDisplayName(m.profile.name);
  if (m.devices && typeof m.devices === 'object') await A.addDeviceNames(m.devices);
  if (Array.isArray(m.disabledHubs)) await A.takeDisabledHubs(m.disabledHubs);
  for (const h of m.proposals ?? []) {
    try {
      const op = decodeOp(unhex(h));
      await (A.isRecoveryVote(op) ? A.takeRecoveryVotes(op) : A.takeProposal(op));
    } catch {
      /* skip */
    }
  }
  A.connectHubs();
  A.changed();
  return { identity: 'ok', contacts: 'ok', recent: 'ok', older: !m.older || m.since === 0 ? 'ok' : 'skipped', attachments: m.missing === 0 ? 'ok' : 'skipped' };
}

// ---- the direct connection --------------------------------------------------------------------

const CHUNK = 16 * 1024;

/// One side of a direct connection between two of this identity's devices.
export class Direct {
  /// IPv6 host candidates, or saymore's own STUN behind IPv4 routers (net/ice).
  readonly pc = new RTCPeerConnection({ iceServers: iceServers() });
  dc: RTCDataChannel | null = null;
  state: 'new' | 'connecting' | 'open' | 'done' | 'failed' = 'new';
  /// What this device fetched over it, and what the other device reported fetching.
  mine: Results | null = null;
  theirs: Results | null = null;
  onChange: () => void = () => undefined;
  private incoming: Bytes[] = [];
  private expect = -1;
  private got = 0;
  progress = 0;

  /// Creates the offer (the first device to show a code).
  async offer(): Promise<string> {
    this.wire(this.pc.createDataChannel('fetch', { ordered: true }));
    await this.pc.setLocalDescription(await this.pc.createOffer());
    await this.gathered();
    return this.pc.localDescription!.sdp;
  }

  /// Answers an offer read from the other device's code.
  async answer(offer: string): Promise<string> {
    this.pc.ondatachannel = (e) => this.wire(e.channel);
    await this.pc.setRemoteDescription({ type: 'offer', sdp: offer });
    await this.pc.setLocalDescription(await this.pc.createAnswer());
    await this.gathered();
    // The other device still has to read this answer from this device's code: wait longer.
    this.watch(5 * 60_000);
    return this.pc.localDescription!.sdp;
  }

  /// Completes the offer with the answer read from the other device's code.
  async accept(answer: string): Promise<void> {
    await this.pc.setRemoteDescription({ type: 'answer', sdp: answer });
    this.watch(15_000);
  }

  close(): void {
    this.dc?.close();
    this.pc.close();
  }

  private watch(ms: number): void {
    this.state = 'connecting';
    this.onChange();
    setTimeout(() => {
      if (this.state === 'connecting') this.fail();
    }, ms);
    this.pc.onconnectionstatechange = () => {
      if (this.pc.connectionState === 'failed') this.fail();
    };
  }

  private fail(): void {
    if (this.state === 'done') return;
    this.state = 'failed';
    this.onChange();
  }

  private gathered(): Promise<void> {
    if (this.pc.iceGatheringState === 'complete') return Promise.resolve();
    return new Promise((r) => {
      const t = setTimeout(r, 3000);
      this.pc.addEventListener('icegatheringstatechange', () => {
        if (this.pc.iceGatheringState === 'complete') {
          clearTimeout(t);
          r();
        }
      });
    });
  }

  private wire(dc: RTCDataChannel): void {
    this.dc = dc;
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = 1 << 20;
    dc.onopen = () => {
      this.state = 'open';
      this.onChange();
      void this.sendAll();
    };
    dc.onmessage = (e) => void this.receive(e.data);
    dc.onclose = () => {
      if (this.state !== 'done') this.fail();
    };
  }

  private async sendAll(): Promise<void> {
    try {
      const data = await sealed({ full: true });
      const dc = this.dc!;
      dc.send(JSON.stringify({ t: 'payload', len: data.length }));
      for (let off = 0; off < data.length; off += CHUNK) {
        if (dc.bufferedAmount > 4 << 20) await new Promise<void>((r) => dc.addEventListener('bufferedamountlow', () => r(), { once: true }));
        dc.send(data.slice(off, off + CHUNK) as Uint8Array<ArrayBuffer>);
      }
    } catch {
      this.fail();
    }
  }

  private async receive(d: string | ArrayBuffer): Promise<void> {
    if (typeof d === 'string') {
      const msg = JSON.parse(d) as { t: string; len?: number; results?: Results };
      if (msg.t === 'payload') {
        this.expect = msg.len!;
        this.incoming = [];
        this.got = 0;
      } else if (msg.t === 'results') {
        this.theirs = msg.results!;
        this.finish();
      }
      return;
    }
    if (this.expect < 0) return;
    this.incoming.push(new Uint8Array(d));
    this.got += d.byteLength;
    this.progress = this.got / this.expect;
    this.onChange();
    if (this.got < this.expect) return;
    this.expect = -1;
    try {
      this.mine = await apply(await open(concat(...this.incoming)));
    } catch {
      this.mine = { identity: 'failed', contacts: 'failed', recent: 'failed', older: 'failed', attachments: 'failed' };
    }
    this.incoming = [];
    this.dc?.send(JSON.stringify({ t: 'results', results: this.mine }));
    this.finish();
  }

  private finish(): void {
    if (this.mine && this.theirs) {
      this.state = 'done';
      setTimeout(() => this.close(), 2000);
    }
    this.onChange();
  }
}
