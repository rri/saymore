// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/keyring — this device's encryption keys (D41): its device box key, the pool box
// keys it holds, and conversation keys. The scheme is in crypto/box.ts.
//
// Spec:
// - Publishes this device's box key when the log lacks it; adopts pool box keys wrapped for it;
//   makes the pool's first box key (R1); hands the current one to devices that published their
//   box key later; makes a new one after a suspension, without the suspended device (T5).
// - 1:1 keys are agreed from the two pools' current box keys (any held pair opens history);
//   channel keys are random, sent in a `keys` message wrapped for each member's current box key,
//   and replaced when a member left or changed box key (`stale`, T6).
// - Leave and keys messages stay readable to hubs; everything else is sealed.
// - When a key arrives, 'keys-arrived' is emitted so locked messages open.
// - Fetches carry the pool box keys and conversation keys (`exportKeys`/`importKeys`).
// Tests: tests/unit/crypto.test.mjs (stale), browser tests.
//
// Pool box keys and device box keys are read from pool logs; this module publishes this
// device's box key, adopts wrapped pool box keys, creates the pool's first box key, hands the
// current one to devices that joined later, and replaces it after a suspension.

import { type BoxPair, keyId, newBox, open, pairKey, seal, unwrap, wrap } from '../crypto/box.ts';
import { type FrameKeys, frameKey, keyIndex } from '../crypto/callframes.ts';
import { type Bytes, eq, hex, unhex } from '../lib/bytes.ts';
import { type Content, type Message, decodeContent, encodeContent, envelope } from '../proto/msg.ts';
import { type OpKind, Role, decodeLog, decodeOp, isActive } from '../proto/pool.ts';
import * as db from '../store/db.ts';
import { send } from './convs.ts';
import { myPool, myPub, myState } from './identity.ts';
import { newOp, submitOp } from './pool.ts';
import { isStale } from './rules.ts';
import { type Conv, app, emit, on } from './state.ts';

on('load', () => loadKeyring());
// Not awaited: key work submits ops, which store the log and emit 'own-pool' again.
on('own-pool', () => void ensureKeys());
on('unlocked', () => void ensureKeys());

interface ChanKey {
  key: string;
  conv: string;
  ts: number;
  /// [pool, box key] pairs it was wrapped to.
  to: [string, string][];
}

const ring = {
  device: null as BoxPair | null,
  /// Pool box private keys by public key (hex).
  pool: {} as Record<string, string>,
  /// Conversation keys by key id (hex): channel keys from `keys` messages, and cached 1:1 keys.
  conv: {} as Record<string, ChanKey>,
};

export async function loadKeyring(): Promise<void> {
  ring.device = (await db.get<BoxPair>('kv', 'device-box')) ?? null;
  ring.pool = (await db.get<Record<string, string>>('kv', 'pool-boxes')) ?? {};
  ring.conv = (await db.get<Record<string, ChanKey>>('kv', 'conv-keys')) ?? {};
}

const savePool = (): Promise<void> => db.put('kv', 'pool-boxes', ring.pool);
const saveConv = (): Promise<void> => db.put('kv', 'conv-keys', ring.conv);

// ---- what the pool logs say ------------------------------------------------------------------

interface Boxes {
  /// Pool box keys in order; the last is current.
  pubs: Bytes[];
  /// Each device's box key, by device key (hex).
  devices: Map<string, Bytes>;
  /// The pool-box operations, for their wraps.
  ops: Extract<OpKind, { t: 'pool-box' }>[];
}

const boxCache = new Map<string, { len: number; b: Boxes }>();

export function boxesOf(pool: string): Boxes {
  const log = app.pools.get(pool)?.log;
  const hit = boxCache.get(pool);
  if (hit && log && hit.len === log.length) return hit.b;
  const b: Boxes = { pubs: [], devices: new Map(), ops: [] };
  for (const raw of log ? decodeLog(log) : []) {
    let op;
    try {
      op = decodeOp(raw);
    } catch {
      continue;
    }
    const k = op.body.kind;
    if (k.t === 'device-box' && op.sigs[0]) b.devices.set(hex(op.sigs[0][0]), k.key);
    if (k.t === 'pool-box') {
      b.ops.push(k);
      if (!b.pubs.length || !eq(b.pubs[b.pubs.length - 1], k.key)) b.pubs.push(k.key);
    }
  }
  boxCache.set(pool, { len: log?.length ?? 0, b });
  return b;
}

const current = (pool: string): Bytes | undefined => boxesOf(pool).pubs.at(-1);
/// The current pool box key, with its private half if this device holds it.
function ownCurrent(): BoxPair | null {
  const pub = current(myPool());
  const priv = pub && ring.pool[hex(pub)];
  return pub && priv ? { pub, priv: unhex(priv) } : null;
}

// ---- keeping this pool's keys in order ---------------------------------------------------------

let running: Promise<void> | null = null;
let again = false;

/// Brings this device's keys in line with its pool's log. Runs after every change to it.
export function ensureKeys(): Promise<void> {
  if (running) {
    again = true;
    return running;
  }
  running = (async () => {
    do {
      again = false;
      try {
        await ensureOnce();
      } catch (e) {
        console.warn('keys:', e);
      }
    } while (again);
  })().finally(() => {
    running = null;
  });
  return running;
}

async function ensureOnce(): Promise<void> {
  const st = myState();
  if (!st || !app.key || !isActive(st, myPub(), Role.Device)) return;
  const pool = myPool();
  // This device's box key, published.
  if (!ring.device) {
    ring.device = await newBox();
    await db.put('kv', 'device-box', ring.device);
  }
  let b = boxesOf(pool);
  const mineNow = b.devices.get(hex(myPub()));
  if (!mineNow || !eq(mineNow, ring.device.pub)) {
    await submitOp(await newOp({ t: 'device-box', key: ring.device.pub }));
    b = boxesOf(pool);
    if (!b.devices.get(hex(myPub()))) return;
  }
  // Pool box keys wrapped for this device.
  let adopted = false;
  for (const op of b.ops) {
    if (ring.pool[hex(op.key)]) continue;
    const w = op.wraps.find(([d]) => eq(d, myPub()));
    if (!w) continue;
    try {
      ring.pool[hex(op.key)] = hex(await unwrap(w[1], ring.device.priv, ring.device.pub, op.eph, unhex(pool)));
      adopted = true;
    } catch {
      /* wrapped for an older box key of this device */
    }
  }
  if (adopted) {
    await savePool();
    retryLocked();
  }
  // The pool's first box key.
  if (!b.pubs.length) return publishPoolBox(await newBox(), []);
  // Devices that published their box key after the current pool key was wrapped.
  const cur = ownCurrent();
  if (!cur) return;
  const missing = activeDevices().filter(([d, box]) => !b.ops.some((op) => eq(op.key, cur.pub) && op.wraps.some(([wd]) => hex(wd) === d)) && box);
  if (missing.length) await publishPoolBox(cur, missing.map(([d]) => d), true);
}

/// Active devices of this pool with their published box keys.
function activeDevices(exclude?: Bytes): [string, Bytes][] {
  const st = myState()!;
  const b = boxesOf(myPool());
  return st.keys
    .filter((k) => k.role === Role.Device && isActive(st, k.key, Role.Device) && !(exclude && eq(k.key, exclude)))
    .map((k) => [hex(k.key), b.devices.get(hex(k.key))] as [string, Bytes | undefined])
    .filter((x): x is [string, Bytes] => !!x[1]);
}

/// Publishes a pool box key wrapped for the given devices (all active ones when `only` is
/// empty and not `onlyThese`).
async function publishPoolBox(box: BoxPair, only: string[], onlyThese = false, exclude?: Bytes): Promise<void> {
  const pool = myPool();
  const eph = await newBox();
  const wraps: [Bytes, Bytes][] = [];
  for (const [d, devBox] of activeDevices(exclude)) {
    if (onlyThese && !only.includes(d)) continue;
    wraps.push([unhex(d), await wrap(box.priv, eph.priv, eph.pub, devBox, unhex(pool))]);
  }
  if (!wraps.length) return;
  ring.pool[hex(box.pub)] = hex(box.priv);
  await savePool();
  await submitOp(await newOp({ t: 'pool-box', key: box.pub, eph: eph.pub, wraps }));
}

/// After a suspension: a new pool box key for every active device but the suspended one, so
/// what's sent from now on is out of its reach. Channels take a new key at their next message.
export async function rotatePoolBox(suspended: Bytes): Promise<void> {
  await publishPoolBox(await newBox(), [], false, suspended);
}

// ---- conversation keys -----------------------------------------------------------------------

const peerOf = (c: Conv): string => c.members.find((m) => m !== myPool()) ?? myPool();

/// The 1:1 key between this pool's box key `mine` and the peer's `theirs`, cached.
async function pairFor(c: Conv, mine: BoxPair, theirs: Bytes): Promise<{ kid: Bytes; key: Bytes }> {
  const key = await pairKey(mine.priv, mine.pub, theirs, unhex(c.id));
  const kid = keyId(key);
  if (!ring.conv[hex(kid)]) {
    ring.conv[hex(kid)] = { key: hex(key), conv: c.id, ts: Date.now(), to: [] };
    await saveConv();
  }
  return { kid, key };
}

/// The key to send with in a conversation; makes a new channel key when needed.
async function sendKey(c: Conv): Promise<{ kid: Bytes; key: Bytes }> {
  const mine = ownCurrent();
  if (!mine) throw new Error('This device doesn’t have your encryption key yet. Sync it with another of your devices (Settings → Devices).');
  if (c.kind === 1) {
    const peer = peerOf(c);
    const theirs = peer === myPool() ? mine.pub : current(peer);
    if (!theirs) throw new Error('They need to open the latest saymore once before you can send to them.');
    return pairFor(c, mine, theirs);
  }
  const k = channelKey(c);
  if (k && !stale(c, k[1])) return { kid: unhex(k[0]), key: unhex(k[1].key) };
  return newChannelKey(c);
}

/// The newest channel key this device holds for a channel.
function channelKey(c: Conv): [string, ChanKey] | undefined {
  return Object.entries(ring.conv)
    .filter(([, v]) => v.conv === c.id && v.to.length)
    .sort((a, b) => b[1].ts - a[1].ts)[0];
}

const stale = (c: Conv, k: ChanKey): boolean =>
  isStale(c.members, c.left, k.to, (m) => {
    const cur = current(m);
    return cur ? hex(cur) : undefined;
  });

async function newChannelKey(c: Conv): Promise<{ kid: Bytes; key: Bytes }> {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const kid = keyId(key);
  const eph = await newBox();
  const wraps: [Bytes, Bytes, Bytes][] = [];
  const to: [string, string][] = [];
  for (const m of c.members.filter((x) => !c.left.includes(x))) {
    const box = current(m);
    if (!box) continue;
    wraps.push([unhex(m), box, await wrap(key, eph.priv, eph.pub, box, unhex(c.id))]);
    to.push([m, hex(box)]);
  }
  ring.conv[hex(kid)] = { key: hex(key), conv: c.id, ts: Date.now(), to };
  await saveConv();
  await send(c.id, { t: 'keys', kid, eph: eph.pub, wraps });
  return { kid, key };
}

/// Takes in a channel key sent to this pool.
async function adoptKeys(c: Conv, k: Extract<Content, { t: 'keys' }>, ts: number): Promise<void> {
  if (ring.conv[hex(k.kid)]) return;
  const w = k.wraps.find(([p]) => hex(p) === myPool());
  const priv = w && ring.pool[hex(w[1])];
  if (!w || !priv) return;
  try {
    const key = await unwrap(w[2], unhex(priv), w[1], k.eph, unhex(c.id));
    if (!eq(keyId(key), k.kid)) return;
    ring.conv[hex(k.kid)] = { key: hex(key), conv: c.id, ts, to: k.wraps.map(([p, b]) => [hex(p), hex(b)]) };
    await saveConv();
    retryLocked();
  } catch {
    /* not for a key this device holds */
  }
}

/// Finds the key a sealed message names: held already, or agreed from any pair of box keys.
async function openKey(c: Conv, kid: Bytes): Promise<Bytes | null> {
  const have = ring.conv[hex(kid)];
  if (have) return unhex(have.key);
  if (c.kind !== 1) return null;
  const peer = peerOf(c);
  const theirs = boxesOf(peer).pubs;
  for (const [pub, priv] of Object.entries(ring.pool)) {
    if (!boxesOf(myPool()).pubs.some((p) => hex(p) === pub)) continue;
    for (const t of peer === myPool() ? boxesOf(myPool()).pubs : theirs) {
      const got = await pairFor(c, { pub: unhex(pub), priv: unhex(priv) }, t);
      if (eq(got.kid, kid)) return got.key;
    }
  }
  return null;
}

// ---- sealing and opening ---------------------------------------------------------------------

/// What a hub may see as it is: a leave record (the hub acts on it) and channel keys.
const plainKinds = new Set(['leave', 'keys']);

export async function sealContent(c: Conv, m: { conv: Bytes; pool: Bytes; author: Bytes; ts: number }, content: Content): Promise<Content> {
  if (plainKinds.has(content.t)) return content;
  const { kid, key } = await sendKey(c);
  const { nonce, ct } = await seal(key, encodeContent(content), envelope(m));
  return { t: 'sealed', kid, nonce, ct };
}

/// The readable content of a message, or null while its key is missing.
export async function openContent(c: Conv, m: Message): Promise<Content | null> {
  const ct = m.content;
  if (ct.t === 'keys') {
    await adoptKeys(c, ct, m.ts);
    return ct;
  }
  if (ct.t !== 'sealed') return ct;
  const key = await openKey(c, ct.kid);
  if (!key) return null;
  try {
    return decodeContent(await open(key, ct.nonce, ct.ct, envelope(m)));
  } catch {
    return null;
  }
}

/// Messages whose key arrived after them, opened again.
function retryLocked(): void {
  void emit('keys-arrived');
}

// ---- other sealed data: call signals and call media (D46) ------------------------------------

/// Seals bytes under the conversation's current key (call signals).
export async function sealBytes(c: Conv, plain: Bytes, ad: Bytes): Promise<{ kid: Bytes; nonce: Bytes; ct: Bytes }> {
  const { kid, key } = await sendKey(c);
  return { kid, ...(await seal(key, plain, ad)) };
}

/// Opens bytes sealed under any key of the conversation this device holds; null otherwise.
export async function openBytes(c: Conv, kid: Bytes, nonce: Bytes, ct: Bytes, ad: Bytes): Promise<Bytes | null> {
  const key = await openKey(c, kid);
  if (!key) return null;
  try {
    return await open(key, nonce, ct, ad);
  } catch {
    return null;
  }
}

/// Frame keys for a call in a conversation: this device's for sending, and one per member
/// device for each conversation key this device holds.
export async function callKeys(c: Conv, devices: Bytes[]): Promise<FrameKeys> {
  const { kid, key } = await sendKey(c);
  const conv = unhex(c.id);
  const recv = new Map<string, CryptoKey>();
  const held = Object.entries(ring.conv).filter(([, v]) => v.conv === c.id);
  for (const [k, v] of held) for (const d of devices) recv.set(keyIndex(unhex(k), d), await frameKey(unhex(v.key), conv, d));
  return { send: { kid: kid.slice(0, 8), tag: myPub().slice(0, 4), key: await frameKey(key, conv, myPub()) }, recv };
}

// ---- carried by a fetch between this pool's devices -------------------------------------------

export const exportKeys = (): { pool: Record<string, string>; conv: Record<string, ChanKey> } => ({ pool: { ...ring.pool }, conv: { ...ring.conv } });

export async function importKeys(k: { pool?: Record<string, string>; conv?: Record<string, ChanKey> } | undefined): Promise<void> {
  if (!k) return;
  let any = false;
  for (const [pub, priv] of Object.entries(k.pool ?? {})) {
    if (/^[0-9a-f]{64}$/.test(pub) && /^[0-9a-f]{64}$/.test(priv) && !ring.pool[pub]) {
      ring.pool[pub] = priv;
      any = true;
    }
  }
  for (const [kid, v] of Object.entries(k.conv ?? {})) {
    if (/^[0-9a-f]{32}$/.test(kid) && v && typeof v.key === 'string' && !ring.conv[kid]) {
      ring.conv[kid] = { key: v.key, conv: String(v.conv), ts: Number(v.ts) || 0, to: Array.isArray(v.to) ? v.to : [] };
      any = true;
    }
  }
  if (any) {
    await savePool();
    await saveConv();
    retryLocked();
    void ensureKeys();
  }
}

/// Erased with the identity.
export function clearKeyring(): void {
  ring.device = null;
  ring.pool = {};
  ring.conv = {};
  boxCache.clear();
}
