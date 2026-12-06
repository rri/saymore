// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/calls — voice and video calls (UX §3.5, D2, D46).
//
// Spec:
// - Every frame is sealed per sender (crypto/callframes) in a worker (RTCRtpScriptTransform) or
//   on this thread (encoded streams); a browser with neither refuses to call (CA1).
// - Signals (offers, answers, "calling", fallback) travel through a hub sealed and
//   authenticated under the conversation key, bound to the sender and recipient devices; a
//   signal that doesn't open is ignored (THREAT T3).
// - 1:1: the caller offers a direct path to each of the peer's devices; if it isn't up within
//   12 s, both move to the hub's SFU. Channels go straight to the SFU and ring every member
//   device. No ICE servers: hosts have public IPv6 (D3, D4).
// - An incoming call appears as a banner until joined or dismissed; a dropped hub ends a call
//   through it. Frame keys refresh when participants change.
// Tests: tests/unit/callcrypt.test.mjs, tests/e2e/flow.spec.mjs, tests/e2e/spec.spec.mjs.

import { type FrameKeys, type Stats, frameTransform } from '../crypto/callframes.ts';
import { type Bytes, concat, hex, unhex } from '../lib/bytes.ts';
import type { HubConn } from '../net/hubconn.ts';
import { convHubs } from '../net/hubs.ts';
import { handle } from '../net/router.ts';
import type { Frame } from '../proto/frame.ts';
import * as F from '../proto/frames.ts';
import { Role, isSuspended } from '../proto/pool.ts';
import { myPool, myPub } from './identity.ts';
import { callKeys, openBytes, sealBytes } from './keyring.ts';
import { ownTickets } from './pool.ts';
import { type Conv, app, changed, on } from './state.ts';

/// How this browser encrypts call frames (D46), or null if it can't: then there is no call.
type CallMode = 'script' | 'streams';

function callMode(): CallMode | null {
  if (typeof (globalThis as { RTCRtpScriptTransform?: unknown }).RTCRtpScriptTransform === 'function') return 'script';
  if (typeof RTCRtpSender !== 'undefined' && 'createEncodedStreams' in RTCRtpSender.prototype) return 'streams';
  return null;
}

export const callsSupported = (): boolean => callMode() !== null;

export async function startCall(convId: string, video: boolean): Promise<void> {
  const conv = app.convs.get(convId)!;
  if (!callMode()) throw new Error('This browser can’t encrypt calls, so saymore doesn’t make calls in it. Use a current version of Chrome, Firefox or Safari.');
  const hub = callHub(conv);
  if (!hub) throw new Error('No hub for this conversation is online.');
  const incoming = app.incomingCalls.get(convId);
  app.incomingCalls.delete(convId);
  const local = await navigator.mediaDevices.getUserMedia({ audio: true, video });
  // 1:1 calls try a direct path first (D2); the hub only helps the two devices find each other.
  if (conv.kind === 1 && incoming?.offer && incoming.fromKey) return answerDirect(conv, hub, local, video, incoming.fromKey, incoming.offer);
  if (conv.kind === 1 && !incoming) return offerDirect(conv, hub, local, video);
  await joinSfu(conv, hub, local, video);
}

function callHub(conv: Conv): HubConn | undefined {
  const own = new Set(ownTickets().map((t) => hex(t.hub)));
  return convHubs(conv).sort((a, b) => Number(own.has(b.key)) - Number(own.has(a.key)))[0];
}

/// Every member device of a conversation, this one included: the possible senders of a call.
const memberDevices = (conv: Conv): Bytes[] =>
  conv.members.flatMap((p) => {
    const st = app.pools.get(p)?.st;
    return (st?.keys ?? []).filter((k) => k.role === Role.Device && !isSuspended(st!, k.key)).map((k) => k.key);
  });

// The frame transform (D46): in a worker with RTCRtpScriptTransform, else on this thread.
let callWorker: Worker | null = null;

let frameKeys: FrameKeys = { send: null, recv: new Map() };

const mainStats: Stats = { sealed: 0, opened: 0, dropped: 0 };

async function refreshCallKeys(conv: Conv): Promise<void> {
  frameKeys = await callKeys(conv, memberDevices(conv));
  callWorker?.postMessage({ t: 'keys', keys: frameKeys });
}

function encryptMedia(pc: RTCPeerConnection, part: RTCRtpSender | RTCRtpReceiver, dir: 'send' | 'recv', kind: 'audio' | 'video'): void {
  const mode = callMode();
  if (mode === 'script') {
    const T = (globalThis as unknown as { RTCRtpScriptTransform: new (w: Worker, o: unknown) => unknown }).RTCRtpScriptTransform;
    (part as unknown as { transform: unknown }).transform = new T(callWorker!, { dir, kind });
  } else {
    const s = (part as unknown as { createEncodedStreams(): { readable: ReadableStream; writable: WritableStream } }).createEncodedStreams();
    void s.readable.pipeThrough(frameTransform(dir, kind, () => frameKeys, mainStats)).pipeTo(s.writable);
  }
  void pc;
}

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

/// Calls use no ICE servers: hubs and devices have public IPv6 addresses, so host candidates are
/// enough (D3, D4). Every frame is sealed before it leaves (D46).
async function newCallPc(conv: Conv, hub: HubConn, local: MediaStream, video: boolean): Promise<RTCPeerConnection> {
  const mode = callMode();
  if (mode === 'script' && !callWorker) callWorker = new Worker('callworker.js');
  await refreshCallKeys(conv);
  const pc = new RTCPeerConnection({ iceServers: [], ...(mode === 'streams' ? { encodedInsertableStreams: true } : {}) } as RTCConfiguration);
  for (const tr of local.getTracks()) encryptMedia(pc, pc.addTrack(tr, local), 'send', tr.kind as 'audio' | 'video');
  app.call = { conv: conv.id, hub: hub.key, pc, local, remote: new Map(), participants: [], video };
  pc.ontrack = (e) => {
    encryptMedia(pc, e.receiver, 'recv', e.track.kind as 'audio' | 'video');
    const s = e.streams[0] ?? new MediaStream([e.track]);
    app.call?.remote.set(s.id, s);
    e.track.onended = () => {
      app.call?.remote.delete(s.id);
      changed();
    };
    changed();
  };
  changed();
  return pc;
}

const peerDeviceKeys = (conv: Conv): Bytes[] =>
  conv.members.filter((m) => m !== myPool()).flatMap((p) => (app.pools.get(p)?.st.keys ?? []).filter((k) => k.role === Role.Device && !isSuspended(app.pools.get(p)!.st, k.key)).map((k) => k.key));

/// A call signal to one device, through a hub: sealed under the conversation key (D46), so the
/// hub can neither read nor change it (a changed SDP fingerprint would let it intercept a
/// direct call). Format: conv[32] ‖ key id[16] ‖ nonce[12] ‖ ciphertext; the associated data is
/// the conversation, sender device and recipient device.
function signal(hub: HubConn, to: Bytes, kind: string, body: { conv: string; sdp?: string; video?: boolean }): void {
  const conv = app.convs.get(body.conv);
  if (!conv) return;
  const cid = unhex(conv.id);
  void sealBytes(conv, new TextEncoder().encode(`${kind}:${JSON.stringify(body)}`), concat(cid, myPub(), to))
    .then(({ kid, nonce, ct }) => hub.send({ t: F.SIGNAL, vals: [to, concat(cid, kid, nonce, ct)] }))
    .catch((e) => console.warn('signal:', e));
}

async function offerDirect(conv: Conv, hub: HubConn, local: MediaStream, video: boolean): Promise<void> {
  const pc = await newCallPc(conv, hub, local, video);
  await pc.setLocalDescription(await pc.createOffer());
  await waitIce(pc);
  for (const k of peerDeviceKeys(conv)) signal(hub, k, 'dcall', { conv: conv.id, sdp: pc.localDescription!.sdp, video });
  // If no direct path comes up, both sides move to the hub's SFU.
  setTimeout(() => {
    const call = app.call;
    if (call && call.pc === pc && pc.connectionState !== 'connected') {
      const peer = call.direct?.peer;
      if (peer) signal(hub, peer, 'dfallback', { conv: conv.id });
      else for (const k of peerDeviceKeys(conv)) signal(hub, k, 'call', { conv: conv.id, video });
      pc.close();
      void joinSfu(conv, hub, local, video);
    }
  }, 12_000);
}

async function answerDirect(conv: Conv, hub: HubConn, local: MediaStream, video: boolean, from: Bytes, offer: string): Promise<void> {
  const pc = await newCallPc(conv, hub, local, video);
  app.call!.direct = { peer: from };
  await pc.setRemoteDescription({ type: 'offer', sdp: offer });
  await pc.setLocalDescription(await pc.createAnswer());
  await waitIce(pc);
  signal(hub, from, 'danswer', { conv: conv.id, sdp: pc.localDescription!.sdp });
  app.call!.participants = [hex(myPub()), hex(from)];
  changed();
}

async function joinSfu(conv: Conv, hub: HubConn, local: MediaStream, video: boolean): Promise<void> {
  const pc = await newCallPc(conv, hub, local, video);
  await pc.setLocalDescription(await pc.createOffer());
  await waitIce(pc);
  hub.send({ t: F.CALL_JOIN, vals: [unhex(conv.id), new TextEncoder().encode(pc.localDescription!.sdp)] });
  if (conv.kind === 2) for (const k of peerDeviceKeys(conv)) signal(hub, k, 'call', { conv: conv.id, video });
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

async function onCallSdp(c: HubConn, f: Frame): Promise<void> {
  const call = app.call;
  if (!call || call.direct || call.hub !== c.key || hex(f.vals[0] as Bytes) !== call.conv) return;
  const sdp = new TextDecoder().decode(f.vals[1] as Bytes);
  if (call.pc.signalingState === 'have-local-offer') {
    await call.pc.setRemoteDescription({ type: 'answer', sdp });
  } else {
    // A renegotiation offer from the hub (someone's tracks were added).
    await call.pc.setRemoteDescription({ type: 'offer', sdp });
    await call.pc.setLocalDescription(await call.pc.createAnswer());
    c.send({ t: F.CALL_ANSWER, vals: [unhex(call.conv), new TextEncoder().encode(call.pc.localDescription!.sdp)] });
  }
}

function onCallState(f: Frame): void {
  if (!app.call || app.call.direct || hex(f.vals[0] as Bytes) !== app.call.conv) return;
  app.call.participants = f.vals.slice(1).map((v) => hex(v as Bytes));
  // Someone joined: their devices' keys may be new (a device linked since the call began).
  const conv = app.convs.get(app.call.conv);
  if (conv) void refreshCallKeys(conv);
  changed();
}

async function onSignal(c: HubConn, from: Bytes, fromPool: string, sealed: Bytes): Promise<void> {
  if (sealed.length < 32 + 16 + 12 + 16) return;
  const sconv = app.convs.get(hex(sealed.subarray(0, 32)));
  if (!sconv || !sconv.members.includes(fromPool)) return;
  const data = await openBytes(sconv, sealed.subarray(32, 48), sealed.subarray(48, 60), sealed.subarray(60), concat(sealed.subarray(0, 32), from, myPub()));
  if (!data) return;
  const text = new TextDecoder().decode(data);
  const i = text.indexOf(':');
  const kind = text.slice(0, i);
  let body: { conv: string; sdp?: string; video?: boolean };
  try {
    body = JSON.parse(text.slice(i + 1));
  } catch {
    return;
  }
  const conv = app.convs.get(body.conv);
  if (!conv || conv !== sconv) return;
  if (kind === 'call' || kind === 'dcall') {
    if (app.call?.conv === conv.id) return;
    app.incomingCalls.set(conv.id, { from: fromPool, ts: Date.now(), fromKey: from, offer: kind === 'dcall' ? body.sdp : undefined, video: body.video });
    changed();
  } else if (kind === 'danswer') {
    const call = app.call;
    if (call && call.conv === conv.id && !call.direct && call.pc.signalingState === 'have-local-offer') {
      call.direct = { peer: from };
      call.participants = [hex(myPub()), hex(from)];
      void call.pc.setRemoteDescription({ type: 'answer', sdp: body.sdp! });
      changed();
    }
  } else if (kind === 'dfallback') {
    const call = app.call;
    if (call && call.conv === conv.id && call.direct) {
      const { local, video } = call;
      call.pc.close();
      const hub = app.hubs.get(call.hub) ?? c;
      void joinSfu(conv, hub, local, video);
    }
  }
}

export function endCall(): void {
  const call = app.call;
  if (!call) return;
  for (const t of call.local.getTracks()) t.stop();
  call.pc.close();
  if (!call.direct) app.hubs.get(call.hub)?.send({ t: F.CALL_LEAVE, vals: [unhex(call.conv)] });
  app.call = null;
  changed();
}

// ---- events and frames -------------------------------------------------------------------------

on('hub-closed', (c: HubConn) => {
  if (app.call?.hub === c.key) endCall();
});
handle(F.SIGNAL_FROM, (c, f) => void onSignal(c, f.vals[0] as Bytes, hex(f.vals[1] as Bytes), f.vals[2] as Bytes));
handle(F.CALL_SDP, (c, f) => onCallSdp(c, f));
handle(F.CALL_STATE, (_c, f) => onCallState(f));
