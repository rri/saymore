// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/state — the app's data, change notification, notices and events.
//
// Spec:
// - `app` holds everything the interface renders; modules change it and call `changed()`, which
//   notifies subscribers once per microtask (coalesced).
// - `notify(text, kind)` shows a notice for 6 s (UX F4).
// - Events decouple modules: `on(name, fn)` / `emit(name, ...)`; `emit` awaits handlers in
//   registration order and isolates their failures (logged, never thrown to the emitter).
//   Events: 'own-pool' (this identity's log changed), 'pool' (any pool log changed, with its
//   ID), 'hub-open' / 'hub-closed' (a hub connection, with it), 'unlocked'.
// Tests: tests/unit/domain.test.mjs.

import type { Bytes } from '../lib/bytes.ts';
import type { StoredKey } from '../crypto/keys.ts';
import type { HubConn } from '../net/hubconn.ts';
import type { Content } from '../proto/msg.ts';
import type { Op, PoolState } from '../proto/pool.ts';
import type { InviteKind } from '../proto/link.ts';

export const INVITE_TTL_MS = 7 * 24 * 3600 * 1000;

export const GRACE_MS = 3600 * 1000;

export interface Identity {
  stored: StoredKey;
  /// Empty while a new device waits to join an identity (D33).
  pool: string;
  created: number;
}

/// Your display name, shown only on your own devices (D36).
export interface Profile {
  name: string;
  ts: number;
}

/// Sync preferences: what this device sends by camera (D32).
export interface FetchSettings {
  /// Recent conversations: weeks back, or 0 for everything.
  weeks: 0 | 1 | 2 | 4;
  /// Leave attachments out of camera syncs (the direct connection still carries them).
  limit: boolean;
}

export interface Contact {
  pool: string;
  name: string;
  added: number;
  /// This identity lets them use its hubs (D42).
  shareHub?: boolean;
  /// They let this identity use theirs.
  theyShare?: boolean;
}

export interface Conv {
  id: string;
  kind: 1 | 2;
  peer?: string;
  roster?: string; // hex of encoded roster
  members: string[];
  left: string[];
  /// A channel's name, shared by its members; `nameTs` orders changes (latest wins).
  name?: string;
  nameTs?: number;
  cursors: Record<string, number>;
  unread: number;
  last: number;
  readReceipts?: boolean;
}

export interface Msg {
  id: string;
  conv: string;
  bytes: Bytes;
  ts: number;
  pool: string;
  status: 'pending' | 'hub' | 'delivered' | 'read' | 'received';
  read?: boolean;
  /// Hubs known to hold this message.
  hubs?: string[];
  /// The readable content (D41): opened from the sealed message, or as sent.
  plain?: Content;
  /// Sealed with a key this device doesn't hold yet; opened when it arrives.
  locked?: boolean;
}

export interface Issued {
  secret: string;
  kind: InviteKind;
  note: string;
  created: number;
  expiry: number;
  needsReply: boolean;
  bound: string;
  used?: boolean;
  /// Share this identity's own hub with whoever accepts (round 8).
  shareHub?: boolean;
}

type Listener = () => void;

export const app = {
  ready: false,
  storageError: '' as string,
  identity: null as Identity | null,
  profile: { name: '', ts: 0 } as Profile,
  fetchSettings: { weeks: 2, limit: true } as FetchSettings,
  /// Friendly names of this identity's devices ("Safari on iOS"), by public key (hex).
  deviceNames: {} as Record<string, string>,
  /// Pool changes still waiting for other devices' signatures, offered when they fetch.
  outgoing: [] as Op[],
  key: null as CryptoKey | null,
  /// The device lock closed the app while it ran (a minute in the background); the key stays
  /// open underneath, so messages and calls still arrive.
  screenLocked: false,
  pools: new Map<string, { log: Bytes; st: PoolState }>(),
  contacts: new Map<string, Contact>(),
  convs: new Map<string, Conv>(),
  msgs: new Map<string, Msg[]>(),
  hubs: new Map<string, HubConn>(),
  issued: [] as Issued[],
  proposals: new Map<string, { op: Op; token: string }>(),
  /// Recovery code changes in progress (domain/recovery), by key, proposer and time.
  recoveryProposals: new Map<string, { key: Bytes; by: Bytes; proposed: number; approvals: [Bytes, Bytes][]; rejections: [Bytes, Bytes][] }>(),
  hubAdmin: new Map<string, Record<string, string>>(),
  notices: [] as Notice[],
  /// The call this device is in (domain/calls): direct connections to each other device in it.
  call: null as null | {
    /// The call record's message id.
    id: string;
    conv: string;
    video: boolean;
    local: MediaStream;
    /// `h264`: that device takes H.264 for calls (it said so).
    peers: Map<string, { pc: RTCPeerConnection; stream: MediaStream | null; pool: string; state: 'connecting' | 'connected'; h264: boolean }>;
    /// This device started it, and it still rings the others.
    outgoing: boolean;
    ringing: boolean;
    started: number;
    connectedAt?: number;
  },
  /// Calls ringing here, by conversation.
  incomingCalls: new Map<string, { id: string; from: string; fromKey: Bytes; ts: number; video: boolean; h264: boolean }>(),
  blobUrls: new Map<string, string>(),
  transfers: new Map<string, { done: number; total: number }>(),
  /// Files on their way out, shown in their conversation until sent (UX C2).
  uploads: new Map<string, { conv: string; name: string; done: number; total: number; ts: number }>(),
  pendingLink: null as null | { kind: 'i' | 'r' | 'h'; data: Bytes },
  /// Each hub's owner pool, from its attestation (hex → hex).
  hubOwners: {} as Record<string, string>,
  /// Hubs shared with this identity that the user switched off (they stay off).
  disabledHubs: [] as string[],
  /// The own hub this device uses (D42): kept while it works.
  primaryHub: '' as string,
  /// Left channels and deleted contacts: never shown again, synced between own devices.
  gone: { convs: [] as string[], pools: [] as string[] },
};

const listeners: Listener[] = [];

export const subscribe = (l: Listener): void => void listeners.push(l);

let scheduled = false;

export function changed(): void {
  if (scheduled) return;
  scheduled = true;
  queueMicrotask(() => {
    scheduled = false;
    for (const l of listeners) l();
  });
}

type Handler = (...args: never[]) => unknown;
const handlers = new Map<string, Handler[]>();
export function on<A extends unknown[]>(name: string, fn: (...args: A) => unknown): void {
  handlers.set(name, [...(handlers.get(name) ?? []), fn as unknown as Handler]);
}
export async function emit(name: string, ...args: unknown[]): Promise<void> {
  for (const fn of handlers.get(name) ?? []) {
    try {
      await (fn as (...a: unknown[]) => unknown)(...args);
    } catch (e) {
      console.warn(`${name}:`, e);
    }
  }
}

// ---- notices (UX F4) ------------------------------------------------------------------------
// One kind of notice, shown at the top of the screen under the bar: a result ("Saved.") leaves
// after 6 s; an error stays until dismissed; a question stays until answered. The same card shows
// the states that need the user (a call, an approval, a suspension, an update): ui/frame.

export interface NoticeAction {
  label: string;
  run?: () => unknown;
  kind?: 'primary' | 'danger';
}
export interface Notice {
  id: number;
  text: string;
  kind: 'info' | 'error';
  /// Buttons; none for a result, Dismiss for an error, the answers for a question.
  actions: NoticeAction[];
  transient: boolean;
}

let noticeId = 0;
const NOTICE_MS = 6000;

export function notify(text: string, kind: 'info' | 'error' = 'info'): void {
  // The same notice twice (a retry failing again) shows once.
  app.notices = app.notices.filter((n) => n.text !== text);
  const id = ++noticeId;
  const transient = kind === 'info';
  app.notices.push({ id, text, kind, actions: transient ? [] : [{ label: 'Dismiss' }], transient });
  changed();
  if (transient) setTimeout(() => dismissNotice(id), NOTICE_MS);
}

/// A question before a consequential step: `text` says what happens; `yes` names the step (its
/// button), `run` takes it. Cancel leaves everything as it was.
export function ask(text: string, yes: string, run: () => unknown, kind: 'primary' | 'danger' = 'primary'): void {
  app.notices = app.notices.filter((n) => n.text !== text);
  app.notices.push({ id: ++noticeId, text, kind: 'info', actions: [{ label: yes, run, kind }, { label: 'Cancel' }], transient: false });
  changed();
}

export function dismissNotice(id: number): void {
  const before = app.notices.length;
  app.notices = app.notices.filter((n) => n.id !== id);
  if (app.notices.length !== before) changed();
}
