// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/calls — voice and video calls (UX §3.5, D2, D46; round 8).
//
// Spec:
// - Every frame is sealed per sender (crypto/callframes) in a worker (RTCRtpScriptTransform) or
//   on this thread (encoded streams); a browser with neither refuses to call (CA1).
// - Calls are direct between devices only (round 8: no hub relays media): 1:1, or in a channel a
//   mesh of up to MAX_PARTY people, each connected to each. Devices reach each other over IPv6
//   host candidates, or behind IPv4 routers through saymore's own STUN responder (net/ice).
// - Tuned (round 9, media/sdp): H.264 first (hardware on phones and most computers), then VP8;
//   Opus for voice (mono, FEC, DTX, 32 kbit/s); the microphone marked as speech, the camera as
//   motion; each video stream capped by the call's size, keeping the frame rate when squeezed.
// - A call is one `id`: the message id of its record in the conversation (a sealed `call`
//   message, which also rings devices that aren't open, through a push). Signals for it travel
//   sealed under the conversation key through every hub of the conversation (T3):
//   ring (caller → the other members' devices), accept (a device answers, with its offer),
//   answer, peers (the caller tells a newcomer who else is in), offer (a newcomer to each of
//   them), decline, cancel (the caller stopped ringing: it hung up, or nobody answered within
//   RING_MS; `answered` when another device of the same person took it), leave (hung up).
// - A ring shows until accepted, declined, cancelled, or RING_MS + 5 s old. A call record that
//   this person never answered is a missed call (UX CA4).
// - A participant whose connection fails is dropped; a 1:1 call ends when the other side leaves
//   or drops; the caller of a 1:1 call nobody answered hears "didn't answer". An answered call
//   that doesn't connect within CONNECT_MS ends ("couldn't connect"); one the caller hung up on
//   while it connected ends at once.
// Tests: tests/unit/callcrypt.test.mjs, tests/e2e/flow.spec.mjs (audio and video, both ways;
// ring, cancel, missed), tests/e2e/spec.spec.mjs.

import { type FrameKeys, type Stats, frameTransform } from '../crypto/callframes.ts';
import { type Bytes, hex, unhex } from '../lib/bytes.ts';
import { h264Here, videoBitrate, videoSdp, voiceSdp } from '../media/sdp.ts';
import { convHubs } from '../net/hubs.ts';
import { iceServers } from '../net/ice.ts';
import { Role, isSuspended } from '../proto/pool.ts';
import * as db from '../store/db.ts';
import { send } from './convs.ts';
import { myPool, myPub } from './identity.ts';
import { callKeys } from './keyring.ts';
import { onSignal, sendSignal } from './signals.ts';
import { type Conv, app, changed, notify, on } from './state.ts';

/// The most people in a call: each phone sends its video to every other.
export const MAX_PARTY = 4;
/// How long a call rings.
export const RING_MS = 45_000;
/// How long an answered call may take to connect.
export const CONNECT_MS = 20_000;

/// How this browser encrypts call frames (D46), or null if it can't: then there is no call.
type CallMode = 'script' | 'streams';

function callMode(): CallMode | null {
  if (typeof (globalThis as { RTCRtpScriptTransform?: unknown }).RTCRtpScriptTransform === 'function') return 'script';
  if (typeof RTCRtpSender !== 'undefined' && 'createEncodedStreams' in RTCRtpSender.prototype) return 'streams';
  return null;
}

export const callsSupported = (): boolean => callMode() !== null;

// ---- who and how ------------------------------------------------------------------------------

/// The active devices of a pool.
const devicesOf = (pool: string): Bytes[] => {
  const st = app.pools.get(pool)?.st;
  return (st?.keys ?? []).filter((k) => k.role === Role.Device && !isSuspended(st!, k.key)).map((k) => k.key);
};
/// Every member device of a conversation, this one included: the possible senders of frames.
const memberDevices = (conv: Conv): Bytes[] => conv.members.flatMap(devicesOf);
/// The devices a call rings: the other members'.
const ringTargets = (conv: Conv): Bytes[] => conv.members.filter((p) => p !== myPool()).flatMap(devicesOf);

/// Sends a call signal to a device through every hub of the conversation: whichever it is on.
function signal(conv: Conv, to: Bytes, kind: string, body: Record<string, unknown>): void {
  for (const h of convHubs(conv)) sendSignal(h, to, kind, { conv: conv.id, ...body });
}

/// What the camera and microphone give: a portrait picture on a phone held upright (a landscape
/// request comes out sideways there); one voice channel, echo cancelled, noise suppressed, level
/// kept even.
async function media(video: boolean): Promise<MediaStream> {
  const portrait = typeof innerHeight === 'number' && innerHeight > innerWidth;
  const picture = { facingMode: 'user', width: { ideal: portrait ? 720 : 1280 }, height: { ideal: portrait ? 1280 : 720 }, frameRate: { ideal: 30 } };
  const s = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 }, video: video ? picture : false });
  for (const t of s.getAudioTracks()) t.contentHint = 'speech';
  for (const t of s.getVideoTracks()) t.contentHint = 'motion';
  return s;
}

/// This side's description, with Opus set for voice and, when both ends take it (`h264`, what
/// the other end said), H.264 first among the video codecs.
async function setLocal(pc: RTCPeerConnection, d: RTCSessionDescriptionInit, h264: boolean | undefined): Promise<void> {
  await pc.setLocalDescription({ type: d.type, sdp: videoSdp(voiceSdp(d.sdp ?? ''), h264Here() && h264 === true) });
}

/// Each sender's limits: voice at 32 kbit/s and first in line; video by the call's size,
/// keeping its frame rate when the network is tight.
function tuneSenders(call: NonNullable<typeof app.call>): void {
  for (const p of call.peers.values()) {
    for (const s of p.pc.getSenders()) {
      const kind = s.track?.kind;
      if (!kind) continue;
      const params = s.getParameters();
      if (!params.encodings?.length) continue;
      const e = params.encodings[0] as RTCRtpEncodingParameters & { priority?: string; networkPriority?: string };
      if (kind === 'audio') {
        e.maxBitrate = 32_000;
        e.priority = e.networkPriority = 'high';
      } else {
        e.maxBitrate = videoBitrate(call.peers.size);
        (params as RTCRtpSendParameters & { degradationPreference?: string }).degradationPreference = 'maintain-framerate';
      }
      void s.setParameters(params).catch(() => undefined);
    }
  }
}

// ---- frame encryption (D46) -------------------------------------------------------------------

let callWorker: Worker | null = null;
let frameKeys: FrameKeys = { send: null, recv: new Map() };
const mainStats: Stats = { sealed: 0, opened: 0, dropped: 0 };

async function refreshCallKeys(conv: Conv): Promise<void> {
  frameKeys = await callKeys(conv, memberDevices(conv));
  callWorker?.postMessage({ t: 'keys', keys: frameKeys });
}

function encryptMedia(part: RTCRtpSender | RTCRtpReceiver, dir: 'send' | 'recv', kind: 'audio' | 'video'): void {
  if (callMode() === 'script') {
    const T = (globalThis as unknown as { RTCRtpScriptTransform: new (w: Worker, o: unknown) => unknown }).RTCRtpScriptTransform;
    (part as unknown as { transform: unknown }).transform = new T(callWorker!, { dir, kind });
  } else {
    const s = (part as unknown as { createEncodedStreams(): { readable: ReadableStream; writable: WritableStream } }).createEncodedStreams();
    void s.readable.pipeThrough(frameTransform(dir, kind, () => frameKeys, mainStats)).pipeTo(s.writable);
  }
}

/// The video codec each connection receives (tests and diagnostics): "video/H264", "video/VP8".
(globalThis as { saymoreCallCodecs?: () => Promise<string[]> }).saymoreCallCodecs = async () => {
  const out: string[] = [];
  for (const p of app.call?.peers.values() ?? []) {
    const stats = await p.pc.getStats();
    stats.forEach((r) => {
      if (r.type === 'inbound-rtp' && r.kind === 'video' && r.codecId) out.push(stats.get(r.codecId)?.mimeType ?? '');
    });
  }
  return out;
};

/// What the call's frame transform did (for tests and diagnostics).
(globalThis as { saymoreCallStats?: () => Promise<Stats> }).saymoreCallStats = () => callStats();

export function callStats(): Promise<Stats> {
  if (!callWorker) return Promise.resolve({ ...mainStats });
  return new Promise((ok) => {
    const w = callWorker!;
    const on = (e: MessageEvent): void => {
      if (e.data?.t !== 'stats') return;
      w.removeEventListener('message', on);
      ok(e.data.stats as Stats);
    };
    w.addEventListener('message', on);
    w.postMessage({ t: 'stats' });
  });
}

// ---- answered calls (missed calls are the rest) -------------------------------------------------

let answered = new Set<string>();
on('load', async () => {
  answered = new Set((await db.get<string[]>('kv', 'answered-calls')) ?? []);
});
function markAnswered(id: string): void {
  if (answered.has(id)) return;
  answered.add(id);
  void db.put('kv', 'answered-calls', [...answered].slice(-500));
}
/// Whether this person took a call (a call record from someone else not answered is missed).
export const wasAnswered = (id: string): boolean => answered.has(id);

// ---- the call -----------------------------------------------------------------------------------

type Call = NonNullable<typeof app.call>;
type Peer = Call['peers'] extends Map<string, infer P> ? P : never;

const ringTimers = new Map<string, ReturnType<typeof setTimeout>>();

function newPeer(call: Call, conv: Conv, device: Bytes, pool: string, h264?: boolean): RTCPeerConnection {
  const pc = new RTCPeerConnection({ iceServers: iceServers(), ...(callMode() === 'streams' ? { encodedInsertableStreams: true } : {}) } as RTCConfiguration);
  for (const tr of call.local.getTracks()) encryptMedia(pc.addTrack(tr, call.local), 'send', tr.kind as 'audio' | 'video');
  const peer: Peer = { pc, stream: null, pool, state: 'connecting', h264: h264 === true };
  call.peers.set(hex(device), peer);
  pc.ontrack = (e) => {
    encryptMedia(e.receiver, 'recv', e.track.kind as 'audio' | 'video');
    peer.stream = e.streams[0] ?? peer.stream ?? new MediaStream();
    if (!peer.stream.getTracks().includes(e.track)) peer.stream.addTrack(e.track);
    changed();
  };
  pc.onconnectionstatechange = () => {
    if (app.call !== call) return;
    if (pc.connectionState === 'connected') {
      peer.state = 'connected';
      call.connectedAt ??= Date.now();
      tuneSenders(call);
    } else if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
      dropPeer(call, conv, hex(device));
      return;
    }
    changed();
  };
  return pc;
}

function dropPeer(call: Call, conv: Conv, device: string): void {
  const p = call.peers.get(device);
  if (!p) return;
  p.pc.close();
  call.peers.delete(device);
  tuneSenders(call);
  // A 1:1 call is over when the other side is gone; a channel call goes on.
  if (conv.kind === 1 || (call.peers.size === 0 && !call.ringing)) endCall(false);
  else changed();
}

function waitIce(pc: RTCPeerConnection): Promise<void> {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((r) => {
    const t = setTimeout(r, 2000);
    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === 'complete') {
        clearTimeout(t);
        r();
      }
    };
  });
}

async function prepare(conv: Conv, video: boolean): Promise<MediaStream> {
  if (!callMode()) throw new Error('This browser can’t encrypt calls, so saymore doesn’t make calls in it. Use a current version of Chrome, Firefox or Safari.');
  if (!convHubs(conv).length) throw new Error('No hub for this conversation is online.');
  if (app.call) endCall();
  if (callMode() === 'script' && !callWorker) callWorker = new Worker('callworker.js');
  await refreshCallKeys(conv);
  return media(video);
}

/// Starts a call, or answers the one ringing in this conversation.
export async function startCall(convId: string, video: boolean): Promise<void> {
  if (app.incomingCalls.has(convId)) return acceptCall(convId);
  const conv = app.convs.get(convId)!;
  const local = await prepare(conv, video);
  const rec = await send(convId, { t: 'call', video });
  const call: Call = { id: rec.id, conv: convId, video, local, peers: new Map(), outgoing: true, ringing: true, started: Date.now() };
  app.call = call;
  for (const k of ringTargets(conv)) signal(conv, k, 'ring', { id: call.id, video, h264: h264Here() });
  // Nobody answers: stop ringing. In a 1:1 the call is over.
  ringTimers.set(
    call.id,
    setTimeout(() => {
      if (app.call !== call || !call.ringing) return;
      stopRinging(call, conv);
      if (call.peers.size === 0) {
        endCall(false);
        if (conv.kind === 1) notify(`${peerName(conv)} didn’t answer.`);
      }
    }, RING_MS),
  );
  changed();
}

/// Answers the call ringing in a conversation: this device offers a connection to the caller.
async function acceptCall(convId: string): Promise<void> {
  const inc = app.incomingCalls.get(convId)!;
  const conv = app.convs.get(convId)!;
  const local = await prepare(conv, inc.video);
  app.incomingCalls.delete(convId);
  markAnswered(inc.id);
  const call: Call = { id: inc.id, conv: convId, video: inc.video, local, peers: new Map(), outgoing: false, ringing: false, started: Date.now() };
  app.call = call;
  const pc = newPeer(call, conv, inc.fromKey, inc.from, inc.h264);
  await setLocal(pc, await pc.createOffer(), inc.h264);
  await waitIce(pc);
  signal(conv, inc.fromKey, 'accept', { id: call.id, sdp: pc.localDescription!.sdp, h264: h264Here() });
  // Never left waiting: a call that doesn't connect soon ends, and says so.
  setTimeout(() => {
    if (app.call === call && !call.connectedAt) {
      endCall();
      notify('The call couldn’t connect.', 'error');
    }
  }, CONNECT_MS);
  changed();
}

/// Turns a ringing call away (this person's choice); a 1:1 caller hears it.
export function declineCall(convId: string): void {
  const inc = app.incomingCalls.get(convId);
  const conv = app.convs.get(convId);
  app.incomingCalls.delete(convId);
  if (inc && conv) signal(conv, inc.fromKey, 'decline', { id: inc.id });
  changed();
}

function stopRinging(call: Call, conv: Conv, answeredBy?: string): void {
  if (!call.ringing) return;
  call.ringing = false;
  clearTimeout(ringTimers.get(call.id));
  ringTimers.delete(call.id);
  for (const k of ringTargets(conv)) {
    const d = hex(k);
    if (call.peers.has(d)) continue;
    // The others of the person who answered: answered elsewhere, not missed.
    const pool = conv.members.find((p) => devicesOf(p).some((x) => hex(x) === d));
    signal(conv, k, 'cancel', { id: call.id, answered: !!answeredBy && pool === answeredBy });
  }
}

/// Hangs up (or stops ringing): everyone in it hears so.
export function endCall(byUser = true): void {
  const call = app.call;
  if (!call) return;
  app.call = null;
  const conv = app.convs.get(call.conv);
  if (conv) {
    stopRinging(call, conv);
    if (byUser) for (const d of call.peers.keys()) signal(conv, unhex(d), 'leave', { id: call.id });
  }
  for (const p of call.peers.values()) p.pc.close();
  for (const t of call.local.getTracks()) t.stop();
  changed();
}

const peerName = (conv: Conv): string => {
  const c = conv.peer ? app.contacts.get(conv.peer) : undefined;
  return c?.name ?? 'They';
};

// ---- signals ----------------------------------------------------------------------------------

type Body = { conv: string; id?: string; sdp?: string; video?: boolean; devices?: string[]; answered?: boolean; h264?: boolean; h264Devices?: string[] };

async function onCallSignal(kind: string, from: Bytes, fromPool: string, conv: Conv, b: Body): Promise<void> {
  if (typeof b.id !== 'string') return;
  const call = app.call?.id === b.id ? app.call : null;
  const device = hex(from);
  switch (kind) {
    case 'ring': {
      if (call || fromPool === myPool() || app.incomingCalls.get(conv.id)?.id === b.id) return;
      app.incomingCalls.set(conv.id, { id: b.id, from: fromPool, fromKey: from, ts: Date.now(), video: b.video !== false, h264: b.h264 === true });
      // A ring that loses its cancel (the caller's network gone) still stops.
      setTimeout(() => {
        if (app.incomingCalls.get(conv.id)?.id === b.id) {
          app.incomingCalls.delete(conv.id);
          changed();
        }
      }, RING_MS + 5000);
      changed();
      if (answering?.conv === conv.id && Date.now() < answering.until) void answerNow(conv.id);
      return;
    }
    case 'cancel': {
      // Hung up while this device was still connecting to it: over.
      if (call && !call.outgoing && !call.connectedAt) return endCall(false);
      if (app.incomingCalls.get(conv.id)?.id !== b.id) return;
      app.incomingCalls.delete(conv.id);
      if (b.answered) markAnswered(b.id);
      void closeRingNotification(conv.id);
      changed();
      return;
    }
    case 'accept': {
      // Answered after the caller hung up: tell the device, so it doesn't wait.
      if (!call) return signal(conv, from, 'leave', { id: b.id });
      if (!call.outgoing || !b.sdp || call.peers.has(device)) return;
      if (call.peers.size >= MAX_PARTY - 1) {
        signal(conv, from, 'leave', { id: call.id });
        return;
      }
      const others = [...call.peers.entries()].filter(([, p]) => p.h264).map(([d]) => d);
      const all = [...call.peers.keys()];
      const pc = newPeer(call, conv, from, fromPool, b.h264);
      // A 1:1 call is taken: stop ringing (the person's other devices hear it was answered; this
      // one, now a peer, hears nothing).
      if (conv.kind === 1) stopRinging(call, conv, fromPool);
      await refreshCallKeys(conv);
      await pc.setRemoteDescription({ type: 'offer', sdp: b.sdp });
      await setLocal(pc, await pc.createAnswer(), b.h264);
      await waitIce(pc);
      signal(conv, from, 'answer', { id: call.id, sdp: pc.localDescription!.sdp });
      if (all.length) signal(conv, from, 'peers', { id: call.id, devices: all, h264Devices: others });
      changed();
      return;
    }
    case 'offer': {
      if (!call || !b.sdp || call.peers.has(device) || call.peers.size >= MAX_PARTY - 1) return;
      const pc = newPeer(call, conv, from, fromPool, b.h264);
      await refreshCallKeys(conv);
      await pc.setRemoteDescription({ type: 'offer', sdp: b.sdp });
      await setLocal(pc, await pc.createAnswer(), b.h264);
      await waitIce(pc);
      signal(conv, from, 'answer', { id: call.id, sdp: pc.localDescription!.sdp });
      changed();
      return;
    }
    case 'answer': {
      const pc = call?.peers.get(device)?.pc;
      if (pc?.signalingState === 'have-local-offer' && b.sdp) await pc.setRemoteDescription({ type: 'answer', sdp: b.sdp });
      return;
    }
    case 'peers': {
      // A newcomer connects to everyone already in (a mesh).
      if (!call) return;
      for (const d of (b.devices ?? []).slice(0, MAX_PARTY - 2)) {
        if (!/^[0-9a-f]{64}$/.test(d) || call.peers.has(d) || d === hex(myPub())) continue;
        const pool = conv.members.find((p) => devicesOf(p).some((x) => hex(x) === d));
        if (!pool) continue;
        const h264 = (b.h264Devices ?? []).includes(d);
        const pc = newPeer(call, conv, unhex(d), pool, h264);
        await setLocal(pc, await pc.createOffer(), h264);
        await waitIce(pc);
        signal(conv, unhex(d), 'offer', { id: call.id, sdp: pc.localDescription!.sdp, h264: h264Here() });
      }
      return;
    }
    case 'decline': {
      if (!call?.outgoing || conv.kind !== 1 || call.peers.size) return;
      endCall(false);
      notify(`${peerName(conv)} declined the call.`);
      return;
    }
    case 'leave': {
      if (call) dropPeer(call, conv, device);
      return;
    }
  }
}

/// The system's ringing notification for a call that stopped (it was pushed while saymore was
/// closed).
async function closeRingNotification(conv: string): Promise<void> {
  try {
    const reg = await navigator.serviceWorker?.getRegistration();
    for (const n of (await reg?.getNotifications({ tag: `call:${conv}` })) ?? []) n.close();
  } catch {
    /* no notifications here */
  }
}

/// Answer from a notification (round 7): join the conversation's call when its ring arrives,
/// within a minute.
let answering: { conv: string; until: number } | null = null;
export function answerWhenRinging(conv: string): void {
  answering = { conv, until: Date.now() + 60_000 };
  if (app.incomingCalls.has(conv)) void answerNow(conv);
}
function answerNow(conv: string): Promise<void> {
  answering = null;
  return startCall(conv, app.incomingCalls.get(conv)?.video !== false).catch(() => undefined);
}

for (const kind of ['ring', 'cancel', 'accept', 'offer', 'answer', 'peers', 'decline', 'leave'])
  onSignal(kind, (_c, from, fromPool, conv, body) => onCallSignal(kind, from, fromPool, conv, body as Body));
