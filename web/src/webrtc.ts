// SPDX-License-Identifier: AGPL-3.0-only
import type { IdentityPool, Message, PeerNodeInfo, Thread } from './types.ts';
import {
  applyIncomingPoolManifest,
  appendSystemEvent,
  canonicalManifestPreimage,
  clearPendingOutboundPoolLinkTarget,
  consumeIssuedPoolLinkToken,
  consumePendingChannelRedeem,
  deterministicDirectThreadId,
  getPendingOutboundPoolLinkTarget,
  notify,
  persistNow,
  pushToast,
  registerNetworkHooks,
  resolveCanonicalPoolId,
  state,
  verifyMessageSignatureForPool,
} from './state.ts';
import {
  b64ToBytes,
  bytesToB64,
  bytesToHex,
  hexToBytes,
  wasmAeadOpen,
  wasmAeadSeal,
  wasmBlake3Hex,
  wasmEcdhDeriveKey,
  wasmEd25519Sign,
  wasmEd25519Verify,
} from './wasm.ts';
import {
  acquireLocalCallMedia,
  CHUNK_SIZE_BYTES,
  getLocalCallMedia,
  getRawMediaForTransfer,
  MAX_MEDIA_BYTES,
  registerMediaBytes,
  releaseLocalCallMedia,
} from './media.ts';
import { randomHex, resolvePoolDisplay, shortId } from './sigil.ts';

interface PeerLinkSession {
  peerKey: string; // remote instanceId or endpoint key
  endpoint: string;
  remoteInstanceId: string;
  remotePoolId: string;
  remoteX25519PubHex: string;
  pc: RTCPeerConnection;
  dc: RTCDataChannel | null;
  makingOffer: boolean;
  ignoreOffer: boolean;
  sentHello: boolean;
  sendQueue: string[];
}

interface IncomingBlobAssembly {
  blobId: string;
  mediaKeyHex: string;
  mimeType: string;
  name: string;
  kind: 'image' | 'audio' | 'video';
  durationSec: number | null;
  totalBytes: number;
  totalChunks: number;
  startedAtMs: number;
  receivedChunks: Map<number, Uint8Array>;
  pendingMessage: Message;
}

const MAX_INFLIGHT_BLOBS = 8;
const BLOB_ASSEMBLY_TTL_MS = 60_000;

const sessions: Map<string, PeerLinkSession> = new Map();
const incomingBlobs: Map<string, IncomingBlobAssembly> = new Map();
const pendingOnConnectQueue: Array<(sess: PeerLinkSession) => void> = [];
const seenEnvIds: Set<string> = new Set();
let localBroadcastBus: BroadcastChannel | null = null;
let daemonAvailable = false;
let peerHostedSignalingAvailable = false;
const guestMailboxSecret = randomHex(32);

function buildPeerStunConfig(): RTCIceServer[] {
  const urls: string[] = [];
  if (state.daemonStunEndpoint && state.daemonStunEndpoint.startsWith('stun:')) {
    urls.push(state.daemonStunEndpoint);
  }
  for (const p of state.peers) {
    if (p.stunEndpoint && p.stunEndpoint.startsWith('stun:') && !urls.includes(p.stunEndpoint)) {
      urls.push(p.stunEndpoint);
    }
    if (urls.length >= 3) break;
  }
  return urls.length > 0 ? [{ urls }] : [];
}

const LOCAL_API_HEADERS = {
  'Content-Type': 'application/json',
  'X-Saymore-Local': '1',
};

async function registerWithActiveDaemon(): Promise<void> {
  if (daemonAvailable) {
    try {
      await fetch('/api/local/register', {
        method: 'POST',
        headers: LOCAL_API_HEADERS,
        body: JSON.stringify({
          instanceId: state.keyring.instanceId,
          poolId: state.selfPoolId,
          mailboxSecret: guestMailboxSecret,
        }),
      });
    } catch {
      // Ignore transient daemon error
    }
  } else if (peerHostedSignalingAvailable) {
    try {
      await fetch('/api/p2p/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          instanceId: state.keyring.instanceId,
          poolId: state.selfPoolId,
          mailboxSecret: guestMailboxSecret,
        }),
      });
    } catch {
      // Ignore transient host error
    }
  }
}

function buildHelloPacket(): Record<string, unknown> {
  return {
    t: 'HELLO',
    instanceId: state.keyring.instanceId,
    poolId: state.selfPoolId,
    x25519PubHex: state.keyring.x25519PubHex,
    endpoint: state.daemonPeerEndpoint,
    stun: state.daemonStunEndpoint,
    manifest: state.pools[state.selfPoolId],
    gossip: state.peers.slice(0, 16),
  };
}

async function sendSignalingEnvelope(
  toEndpoint: string,
  targetInstanceId: string,
  body: Record<string, unknown>
): Promise<void> {
  const envelope = {
    envId: randomHex(10),
    fromInstanceId: state.keyring.instanceId,
    fromPoolId: state.selfPoolId,
    fromEndpoint: state.daemonPeerEndpoint,
    toEndpoint,
    targetInstanceId,
    ...body,
  };

  // Deliver over local BroadcastChannel for same-machine multi-tab profiles
  if (localBroadcastBus) {
    try {
      localBroadcastBus.postMessage(envelope);
    } catch {
      // Ignore closed channel
    }
  }

  // Deliver 1-hop directly via local saymore-daemon HTTP/UDP signaling endpoint
  if (daemonAvailable && toEndpoint && toEndpoint !== 'local-bus') {
    try {
      await fetch('/api/local/signal/send', {
        method: 'POST',
        headers: LOCAL_API_HEADERS,
        body: JSON.stringify(envelope),
      });
    } catch {
      // Offline or unreachable endpoint
    }
  } else if (peerHostedSignalingAvailable) {
    // Browser opened directly from a peer distribution link: exchange signaling via host peer
    try {
      await fetch('/api/p2p/signal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
    } catch {
      // Offline host peer
    }
  }
}

function getOrCreateSession(peerKey: string, endpoint: string): PeerLinkSession {
  const existing = sessions.get(peerKey);
  if (existing) {
    if (existing.pc.connectionState === 'closed') {
      sessions.delete(peerKey);
    } else {
      if (endpoint && endpoint !== 'local-bus') existing.endpoint = endpoint;
      return existing;
    }
  }

  const pc = new RTCPeerConnection({ iceServers: buildPeerStunConfig() });
  const sess: PeerLinkSession = {
    peerKey,
    endpoint: endpoint || 'local-bus',
    remoteInstanceId: peerKey.startsWith('inst_') ? peerKey : '',
    remotePoolId: '',
    remoteX25519PubHex: '',
    pc,
    dc: null,
    makingOffer: false,
    ignoreOffer: false,
    sentHello: false,
    sendQueue: [],
  };
  sessions.set(peerKey, sess);

  pc.onicecandidate = (ev) => {
    if (ev.candidate && ev.candidate.candidate) {
      void sendSignalingEnvelope(sess.endpoint, sess.remoteInstanceId, {
        sigType: 'ice',
        candidate: ev.candidate.toJSON(),
      });
    }
  };

  pc.onnegotiationneeded = async () => {
    try {
      sess.makingOffer = true;
      await pc.setLocalDescription();
      if (pc.localDescription) {
        await sendSignalingEnvelope(sess.endpoint, sess.remoteInstanceId, {
          sigType: 'sdp',
          description: pc.localDescription.toJSON(),
        });
      }
    } catch {
      // Negotiation aborted or closed
    } finally {
      sess.makingOffer = false;
    }
  };

  pc.onconnectionstatechange = () => {
    if (pc.connectionState === 'connected') {
      updatePeerStatusFlag(sess, true);
    } else if (pc.connectionState === 'failed') {
      // Keep session alive for 1-hop direct E2EE fallback (e.g. Firefox Private/loopback without ICE candidates)
      sess.dc = null;
      updatePeerStatusFlag(sess, Boolean(sess.remotePoolId));
    } else if (pc.connectionState === 'closed') {
      sessions.delete(peerKey);
      updatePeerStatusFlag(sess, false);
    }
  };

  pc.ontrack = (ev) => {
    const stream = ev.streams[0] || new MediaStream([ev.track]);
    if (state.activeCall && sess.remotePoolId) {
      let part = state.activeCall.participants.find((p) => p.poolId === sess.remotePoolId);
      if (!part) {
        part = {
          poolId: sess.remotePoolId,
          instanceId: sess.remoteInstanceId,
          isSelf: false,
          micOn: true,
          camOn: ev.track.kind === 'video',
          stream,
        };
        state.activeCall.participants.push(part);
      } else {
        part.stream = stream;
        if (ev.track.kind === 'video') part.camOn = true;
      }
      notify();
    }
  };

  pc.ondatachannel = (ev) => {
    attachDataChannel(sess, ev.channel);
  };

  return sess;
}

function updatePeerStatusFlag(sess: PeerLinkSession, connected: boolean): void {
  let found = state.peers.find(
    (p) =>
      (sess.remoteInstanceId && p.instanceId === sess.remoteInstanceId) ||
      (sess.endpoint !== 'local-bus' && p.signalingEndpoint === sess.endpoint)
  );
  if (!found && sess.remoteInstanceId) {
    found = {
      instanceId: sess.remoteInstanceId,
      poolId: sess.remotePoolId,
      signalingEndpoint: sess.endpoint,
      stunEndpoint: null,
      connectedWebRtc: connected,
    };
    state.peers.push(found);
  } else if (found) {
    found.connectedWebRtc = connected;
    if (sess.remotePoolId) found.poolId = sess.remotePoolId;
  }
  notify();
}

function attachDataChannel(sess: PeerLinkSession, dc: RTCDataChannel): void {
  sess.dc = dc;
  dc.onopen = () => {
    sess.sentHello = true;
    updatePeerStatusFlag(sess, true);
    dc.send(JSON.stringify(buildHelloPacket()));
    while (sess.sendQueue.length > 0 && dc.readyState === 'open') {
      const next = sess.sendQueue.shift();
      if (next) dc.send(next);
    }
    while (pendingOnConnectQueue.length > 0 && dc.readyState === 'open') {
      const fn = pendingOnConnectQueue.shift();
      if (fn) fn(sess);
    }
  };
  dc.onmessage = (ev) => {
    if (typeof ev.data === 'string') {
      void handleDataChannelPacket(sess, ev.data);
    }
  };
  dc.onclose = () => {
    sess.dc = null;
    updatePeerStatusFlag(sess, Boolean(sess.remotePoolId));
  };
}

function flushPendingSessionCallbacks(sess: PeerLinkSession): void {
  if (!sess.sentHello) {
    sess.sentHello = true;
    sendOverSession(sess, buildHelloPacket());
  }
  while (pendingOnConnectQueue.length > 0) {
    const fn = pendingOnConnectQueue.shift();
    if (fn) fn(sess);
  }
}

function sendOverSession(sess: PeerLinkSession, obj: Record<string, unknown>): void {
  const raw = JSON.stringify(obj);
  if (sess.dc && sess.dc.readyState === 'open') {
    sess.dc.send(raw);
  } else if (sess.remoteInstanceId) {
    // Seamless 1-hop direct E2EE packet delivery while WebRTC ICE negotiates or when loopback ICE is unavailable
    void sendSignalingEnvelope(sess.endpoint, sess.remoteInstanceId, {
      sigType: 'pkt',
      pkt: obj,
    });
  } else if (sess.sendQueue.length < 128) {
    sess.sendQueue.push(raw);
  }
}

export async function initiateWebRtcToPeer(peerKey: string, endpoint: string): Promise<void> {
  if (peerKey === state.keyring.instanceId) return;
  const sess = getOrCreateSession(peerKey, endpoint);
  if (!sess.dc && sess.pc.connectionState !== 'failed' && sess.pc.connectionState !== 'closed') {
    const dc = sess.pc.createDataChannel('saymore-v1', { ordered: true });
    attachDataChannel(sess, dc);
  }
  flushPendingSessionCallbacks(sess);
}

async function handleSignalingEnvelope(env: Record<string, unknown>): Promise<void> {
  const fromInst = String(env.fromInstanceId || '');
  const targetInst = String(env.targetInstanceId || '');
  if (!fromInst || fromInst === state.keyring.instanceId) return;
  if (targetInst && targetInst !== state.keyring.instanceId) return;

  const envId = String(env.envId || '');
  if (envId) {
    if (seenEnvIds.has(envId)) return;
    if (seenEnvIds.size >= 512) {
      const oldest = seenEnvIds.values().next().value;
      if (oldest) seenEnvIds.delete(oldest);
    }
    seenEnvIds.add(envId);
  }

  const fromEndpoint = String(env.fromEndpoint || 'local-bus');
  const sigType = String(env.sigType || '');

  if (sigType === 'discover') {
    const sess = getOrCreateSession(fromInst, fromEndpoint);
    sess.remoteInstanceId = fromInst;
    await sendSignalingEnvelope(fromEndpoint, fromInst, { sigType: 'discover-ack' });
    if (state.keyring.instanceId < fromInst) {
      await initiateWebRtcToPeer(fromInst, fromEndpoint);
    } else {
      flushPendingSessionCallbacks(sess);
    }
    return;
  }

  if (sigType === 'discover-ack') {
    const sess = getOrCreateSession(fromInst, fromEndpoint);
    sess.remoteInstanceId = fromInst;
    if (state.keyring.instanceId < fromInst) {
      await initiateWebRtcToPeer(fromInst, fromEndpoint);
    } else {
      flushPendingSessionCallbacks(sess);
    }
    return;
  }

  const sess = getOrCreateSession(fromInst, fromEndpoint);
  sess.remoteInstanceId = fromInst;

  if (sigType === 'pkt' && env.pkt && typeof env.pkt === 'object') {
    flushPendingSessionCallbacks(sess);
    await handleDataChannelPacket(sess, JSON.stringify(env.pkt));
    return;
  }

  if (typeof env.fromPoolId === 'string' && !sess.remotePoolId) {
    sess.remotePoolId = env.fromPoolId;
  }

  const polite = state.keyring.instanceId > fromInst;

  try {
    if (sigType === 'sdp' && env.description) {
      const desc = env.description as RTCSessionDescriptionInit;
      const offerCollision =
        desc.type === 'offer' && (sess.makingOffer || sess.pc.signalingState !== 'stable');
      sess.ignoreOffer = !polite && offerCollision;
      if (sess.ignoreOffer) return;

      await sess.pc.setRemoteDescription(desc);
      if (desc.type === 'offer') {
        await sess.pc.setLocalDescription();
        if (sess.pc.localDescription) {
          await sendSignalingEnvelope(sess.endpoint, fromInst, {
            sigType: 'sdp',
            description: sess.pc.localDescription.toJSON(),
          });
        }
      }
    } else if (sigType === 'ice' && env.candidate) {
      if (!sess.ignoreOffer) {
        await sess.pc.addIceCandidate(env.candidate as RTCIceCandidateInit);
      }
    }
  } catch {
    // Malformed SDP/ICE ignored safely
  }
}

// ---- E2EE Key Derivation for Threads ----

function deriveThreadSymmetricKey(th: Thread, remotePoolId: string): Uint8Array | null {
  if (th.kind === 'channel' && th.channelKeyHex) {
    const k = hexToBytes(th.channelKeyHex);
    return k.length === 32 ? k : null;
  }
  // 1:1 or self-pool sync: X25519 ECDH pairwise key
  const targetPool = state.pools[remotePoolId];
  const remoteKey = targetPool?.activeKeys[0];
  if (!remoteKey || !remoteKey.x25519PubHex) return null;
  return wasmEcdhDeriveKey(
    state.keyring.x25519SecHex,
    remoteKey.x25519PubHex,
    `saymore-thread:${th.id}`
  );
}

// ---- DataChannel Packet Handler ----

async function handleDataChannelPacket(sess: PeerLinkSession, raw: string): Promise<void> {
  if (raw.length > 131_072) return;
  let pkt: Record<string, unknown>;
  try {
    pkt = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return;
  }

  const t = String(pkt.t || '');

  if (t === 'HELLO') {
    const remoteInst = String(pkt.instanceId || '');
    const remotePool = String(pkt.poolId || '');
    const remoteX = String(pkt.x25519PubHex || '');
    if (remoteInst) sess.remoteInstanceId = remoteInst;
    if (remotePool) sess.remotePoolId = remotePool;
    if (pkt.manifest && typeof pkt.manifest === 'object') {
      applyIncomingPoolManifest(pkt.manifest as IdentityPool);
    }
    // Bind remoteX25519PubHex only if present in verified pool manifest!
    const verifiedPool = state.pools[sess.remotePoolId];
    if (verifiedPool && /^[0-9a-f]{64}$/.test(remoteX)) {
      const matchedKey = verifiedPool.activeKeys.find((k) => k.x25519PubHex === remoteX);
      if (matchedKey) sess.remoteX25519PubHex = remoteX;
    }
    if (Array.isArray(pkt.gossip)) {
      for (const g of pkt.gossip.slice(0, 24)) {
        if (g && typeof g === 'object') {
          const ep = String((g as PeerNodeInfo).signalingEndpoint || '');
          if (ep && ep !== state.daemonPeerEndpoint && !state.peers.some((p) => p.signalingEndpoint === ep)) {
            state.peers.push({
              instanceId: String((g as PeerNodeInfo).instanceId || ''),
              poolId: String((g as PeerNodeInfo).poolId || ''),
              signalingEndpoint: ep,
              stunEndpoint: (g as PeerNodeInfo).stunEndpoint || null,
              connectedWebRtc: false,
            });
          }
        }
      }
    }
    updatePeerStatusFlag(sess, true);
    // If this connected peer belongs to our OWN Identity Pool, sync all threads & messages!
    if (sess.remotePoolId === state.selfPoolId) {
      syncOwnPoolStateToSibling(sess);
    }
    void syncSharedThreadsToPeer(sess);
    return;
  }

  if (t === 'POOL_MANIFEST' && pkt.manifest && typeof pkt.manifest === 'object') {
    const incoming = pkt.manifest as IdentityPool;
    if (applyIncomingPoolManifest(incoming)) {
      if (
        (sess.remotePoolId && incoming.mergedFrom?.includes(sess.remotePoolId)) ||
        (sess.remoteX25519PubHex &&
          incoming.activeKeys.some((k) => k.x25519PubHex === sess.remoteX25519PubHex))
      ) {
        sess.remotePoolId = incoming.poolId;
        updatePeerStatusFlag(sess, true);
      }
    }
    return;
  }

  if (t === 'POOL_LINK_REQ') {
    // Verify single-use locally issued token AND joiner manifest signature!
    const token = String(pkt.token || '');
    if (!consumeIssuedPoolLinkToken(token)) {
      return;
    }
    const joinerPool = pkt.joinerManifest as IdentityPool | undefined;
    if (!joinerPool || !Array.isArray(joinerPool.activeKeys) || joinerPool.activeKeys.length === 0) {
      return;
    }
    const joinerPre = canonicalManifestPreimage(
      joinerPool.poolId,
      joinerPool.epoch,
      joinerPool.activeKeys,
      joinerPool.mergedFrom
    );
    const allJoinerSigned = joinerPool.activeKeys.every((jk) => {
      const s = joinerPool.signatures?.[jk.keyId];
      return Boolean(s && wasmEd25519Verify(jk.keyId, joinerPre, s));
    });
    if (!allJoinerSigned) return;

    const selfPool = state.pools[state.selfPoolId];
    if (!selfPool) return;

    const mergedKeys = [...selfPool.activeKeys];
    for (const jk of joinerPool.activeKeys) {
      if (!mergedKeys.some((mk) => mk.keyId === jk.keyId)) {
        mergedKeys.push({
          ...jk,
          label: jk.label || `Linked Device #${mergedKeys.length + 1}`,
          isCurrentInstance: false,
        });
      }
    }
    const mergedFrom = Array.from(
      new Set([...selfPool.mergedFrom, joinerPool.poolId, ...joinerPool.mergedFrom])
    );
    const nextEpoch = selfPool.epoch + 1;
    const pre = canonicalManifestPreimage(selfPool.poolId, nextEpoch, mergedKeys, mergedFrom);
    const mySig = wasmEd25519Sign(state.keyring.ed25519SeedHex, pre);

    selfPool.epoch = nextEpoch;
    selfPool.activeKeys = mergedKeys;
    selfPool.mergedFrom = mergedFrom;
    selfPool.signatures = { [state.keyring.ed25519PubHex]: mySig };
    sess.remotePoolId = selfPool.poolId;

    await persistNow();
    notify();

    sendOverSession(sess, {
      t: 'POOL_LINK_COMMIT',
      mergedManifest: selfPool,
      threads: state.threads,
      messagesByThread: state.messagesByThread,
      localPetnames: state.localPetnames,
    });
    broadcastPoolManifestToMesh(selfPool);
    pushToast(
      'ok',
      'New Device Linked to Your Account',
      `Your account now syncs across ${selfPool.activeKeys.length} devices.`
    );
    return;
  }

  if (t === 'POOL_LINK_COMMIT' && pkt.mergedManifest) {
    const merged = pkt.mergedManifest as IdentityPool;
    const expectedTarget = getPendingOutboundPoolLinkTarget();
    if (!expectedTarget || merged.poolId !== expectedTarget) {
      return;
    }
    const pre = canonicalManifestPreimage(
      merged.poolId,
      merged.epoch,
      merged.activeKeys,
      merged.mergedFrom
    );
    // Verify our own key is included AND at least 1 target pool key validly signed the merged manifest!
    const includesUs = merged.activeKeys.some((k) => k.keyId === state.keyring.ed25519PubHex);
    const peerSigned = merged.activeKeys.some((k) => {
      if (k.keyId === state.keyring.ed25519PubHex) return false;
      const s = merged.signatures?.[k.keyId];
      return Boolean(s && wasmEd25519Verify(k.keyId, pre, s));
    });
    if (!includesUs || !peerSigned) return;

    clearPendingOutboundPoolLinkTarget();
    merged.signatures[state.keyring.ed25519PubHex] = wasmEd25519Sign(
      state.keyring.ed25519SeedHex,
      pre
    );
    merged.activeKeys = merged.activeKeys.map((k) => ({
      ...k,
      isCurrentInstance: k.keyId === state.keyring.ed25519PubHex,
    }));

    state.selfPoolId = merged.poolId;
    state.keyring.selfPoolId = merged.poolId;
    state.pools[merged.poolId] = merged;
    sess.remotePoolId = merged.poolId;

    if (pkt.localPetnames && typeof pkt.localPetnames === 'object') {
      Object.assign(state.localPetnames, pkt.localPetnames);
    }
    if (Array.isArray(pkt.threads)) {
      for (const rth of pkt.threads as Thread[]) {
        if (!state.threads.some((x) => x.id === rth.id)) {
          state.threads.push(rth);
        }
      }
    }
    if (pkt.messagesByThread && typeof pkt.messagesByThread === 'object') {
      const mbt = pkt.messagesByThread as Record<string, Message[]>;
      for (const [tid, list] of Object.entries(mbt)) {
        if (!state.messagesByThread[tid]) state.messagesByThread[tid] = [];
        for (const m of list) {
          const cleanMsg: Message = m.attachment
            ? { ...m, attachment: { ...m.attachment, url: '' } }
            : m;
          if (!state.messagesByThread[tid].some((em) => em.id === cleanMsg.id)) {
            state.messagesByThread[tid].push(cleanMsg);
          }
        }
      }
    }

    await persistNow();
    notify();
    void registerWithActiveDaemon();
    broadcastPoolManifestToMesh(merged);
    for (const s of sessions.values()) {
      sendOverSession(s, buildHelloPacket());
    }
    pushToast('ok', 'Devices Connected!', 'Both browsers now share one Identity Pool.');
    return;
  }

  if (t === 'POOL_STATE_SYNC' && sess.remotePoolId === state.selfPoolId) {
    if (Array.isArray(pkt.threads)) {
      for (const rth of pkt.threads as Thread[]) {
        if (!state.threads.some((x) => x.id === rth.id)) state.threads.push(rth);
      }
    }
    if (pkt.localPetnames && typeof pkt.localPetnames === 'object') {
      Object.assign(state.localPetnames, pkt.localPetnames);
    }
    await persistNow();
    notify();
    return;
  }

  if (t === 'CHAT_SEALED') {
    await receiveSealedChatPacket(sess, pkt);
    return;
  }

  if (t === 'BLOB_CHUNK') {
    await receiveBlobChunkPacket(pkt);
    return;
  }

  if (t === 'CHAN_REDEEM') {
    handleIncomingChannelRedeem(sess, pkt);
    return;
  }

  if (t === 'CHAN_ADMIT') {
    await handleChannelAdmission(sess, pkt);
    return;
  }

  if (t === 'CHAN_SYNC' && pkt.thread) {
    const incomingTh = pkt.thread as Thread;
    const localTh = state.threads.find((x) => x.id === incomingTh.id && x.kind === 'channel');
    if (localTh && localTh.memberPoolIds.includes(sess.remotePoolId)) {
      // Monotonic union of member pools (no unauthorized member removal)
      for (const pid of incomingTh.memberPoolIds || []) {
        if (/^[0-9a-f]{64}$/.test(pid) && !localTh.memberPoolIds.includes(pid)) {
          localTh.memberPoolIds.push(pid);
        }
      }
      // Monotonic invite state merge: terminal states ('used' / 'revoked' / 'expired') never revert to 'active'
      for (const remInv of incomingTh.invites || []) {
        const locInv = localTh.invites.find((x) => x.inviteId === remInv.inviteId);
        if (!locInv) {
          localTh.invites.unshift({ ...remInv, invitePrivHex: null });
        } else if (locInv.status === 'active' && remInv.status !== 'active') {
          locInv.status = remInv.status;
          locInv.validatedByPoolId = remInv.validatedByPoolId;
          locInv.redeemedByPoolId = remInv.redeemedByPoolId;
          locInv.invitePrivHex = null;
        }
      }
      await persistNow();
      notify();
    }
    return;
  }

  if (t === 'CALL_SIG') {
    await handleCallSignalPacket(sess, pkt);
  }
}

function syncOwnPoolStateToSibling(sess: PeerLinkSession): void {
  sendOverSession(sess, {
    t: 'POOL_STATE_SYNC',
    threads: state.threads,
    localPetnames: state.localPetnames,
  });
}

async function receiveSealedChatPacket(
  sess: PeerLinkSession,
  pkt: Record<string, unknown>
): Promise<void> {
  const threadId = String(pkt.threadId || '');
  const senderPoolId = resolveCanonicalPoolId(String(pkt.senderPoolId || ''));
  const sealedB64 = String(pkt.sealed || '');
  if (!threadId || !senderPoolId || !sealedB64) return;

  if (pkt.senderManifest && typeof pkt.senderManifest === 'object') {
    applyIncomingPoolManifest(pkt.senderManifest as IdentityPool);
  }
  const senderPool = state.pools[senderPoolId];
  if (!senderPool) return;

  // Ensure 1:1 thread exists if someone messaged us directly
  let th = state.threads.find((x) => x.id === threadId);
  if (!th && threadId.startsWith('dm_')) {
    const peerPid = senderPoolId === state.selfPoolId ? String(pkt.peerPoolId || '') : senderPoolId;
    if (peerPid) {
      th = {
        id: threadId,
        kind: 'direct',
        peerPoolId: peerPid,
        channelName: null,
        channelKeyHex: null,
        memberPoolIds: [state.selfPoolId, peerPid],
        unreadCount: 0,
        hasRemoteLiveCall: false,
        invites: [],
      };
      state.threads.unshift(th);
      state.messagesByThread[threadId] = [];
    }
  }
  if (!th) return;

  const keySourcePool = senderPoolId === state.selfPoolId ? sess.remotePoolId : senderPoolId;
  const symKey =
    th.kind === 'channel'
      ? deriveThreadSymmetricKey(th, keySourcePool)
      : wasmEcdhDeriveKey(
          state.keyring.x25519SecHex,
          String(pkt.senderX25519Pub || ''),
          `saymore-thread:${threadId}`
        );
  if (!symKey) return;

  const opened = wasmAeadOpen(symKey, `saymore-msg:${threadId}`, b64ToBytes(sealedB64));
  if (!opened) return;

  let msg: Message;
  try {
    msg = JSON.parse(new TextDecoder().decode(opened)) as Message;
  } catch {
    return;
  }

  // Verify Ed25519 signature & 1-hour key forgetting rule!
  if (!verifyMessageSignatureForPool(senderPool, msg, state.nowMs)) {
    pushToast(
      'reject',
      'Ignored Unverified / Retired-Device Message',
      `Dropped message from ${shortId(senderPoolId)}: key is retired or signature invalid.`
    );
    return;
  }

  // Deduplicate
  if (!state.messagesByThread[threadId]) state.messagesByThread[threadId] = [];
  if (state.messagesByThread[threadId].some((m) => m.id === msg.id)) return;

  const sk = senderPool.activeKeys.find((k) => k.keyId === msg.signerKeyId);
  if (sk) {
    sk.verifiedEvents += 1;
    sk.lastActiveTs = state.nowMs;
  }

  if (
    msg.attachment &&
    msg.attachment.sizeBytes > 0 &&
    msg.attachment.sizeBytes <= MAX_MEDIA_BYTES
  ) {
    const expectedChunks = Math.max(1, Math.ceil(msg.attachment.sizeBytes / CHUNK_SIZE_BYTES));
    if (msg.attachment.chunksCount !== expectedChunks) return;

    // Evict stale >60s assemblies and bound concurrent assemblies to MAX_INFLIGHT_BLOBS
    for (const [bid, oldAsm] of incomingBlobs.entries()) {
      if (state.nowMs - oldAsm.startedAtMs > BLOB_ASSEMBLY_TTL_MS) {
        incomingBlobs.delete(bid);
      }
    }
    if (incomingBlobs.size >= MAX_INFLIGHT_BLOBS) {
      const oldestKey = incomingBlobs.keys().next().value;
      if (oldestKey) incomingBlobs.delete(oldestKey);
    }

    const mediaKeyHex = String(msg.attachment.keyHex || '');
    if (!/^[0-9a-f]{64}$/.test(mediaKeyHex)) return;

    msg.attachment.url = '';
    incomingBlobs.set(msg.attachment.blobId, {
      blobId: msg.attachment.blobId,
      mediaKeyHex,
      mimeType: msg.attachment.mimeType,
      name: msg.attachment.name,
      kind: msg.attachment.kind,
      durationSec: msg.attachment.durationSec,
      totalBytes: msg.attachment.sizeBytes,
      totalChunks: expectedChunks,
      startedAtMs: state.nowMs,
      receivedChunks: new Map(),
      pendingMessage: msg,
    });
    return;
  }

  state.messagesByThread[threadId].push(msg);
  if (state.widgetView === 'directory' || state.activeThreadId !== threadId) {
    th.unreadCount += 1;
  }
  await persistNow();
  notify();

  if (senderPoolId !== state.selfPoolId) {
    const lbl = resolvePoolDisplay(senderPoolId, state.localPetnames, state.selfPoolId);
    pushToast('info', lbl.primary, msg.text || 'Sent an attachment');
  }
}

async function receiveBlobChunkPacket(pkt: Record<string, unknown>): Promise<void> {
  const blobId = String(pkt.blobId || '');
  const idx = Number(pkt.idx ?? -1);
  const b64 = String(pkt.data || '');
  const asm = incomingBlobs.get(blobId);
  if (!asm || idx < 0 || idx >= asm.totalChunks || asm.totalBytes > MAX_MEDIA_BYTES) return;

  const sealedChunk = b64ToBytes(b64);
  if (sealedChunk.length < 28 || sealedChunk.length > CHUNK_SIZE_BYTES + 28) return;
  const mediaKey = hexToBytes(asm.mediaKeyHex);
  const bytes = wasmAeadOpen(mediaKey, `saymore-chunk:${blobId}:${idx}`, sealedChunk);
  if (!bytes || bytes.length > CHUNK_SIZE_BYTES) return;
  asm.receivedChunks.set(idx, bytes);

  if (asm.receivedChunks.size < asm.totalChunks) return;

  // Reassemble & verify BLAKE3 digest!
  const full = new Uint8Array(asm.totalBytes);
  let offset = 0;
  for (let i = 0; i < asm.totalChunks; i++) {
    const part = asm.receivedChunks.get(i);
    if (!part || offset + part.length > asm.totalBytes) {
      incomingBlobs.delete(blobId);
      return;
    }
    full.set(part, offset);
    offset += part.length;
  }
  incomingBlobs.delete(blobId);

  if (wasmBlake3Hex(full) !== asm.blobId) {
    pushToast('reject', 'Media Verification Failed', 'Dropped corrupted media attachment.');
    return;
  }

  const verifiedAtt = await registerMediaBytes(
    full,
    asm.mimeType,
    asm.name,
    asm.kind,
    asm.durationSec,
    asm.mediaKeyHex
  );
  const msg = asm.pendingMessage;
  msg.attachment = verifiedAtt;
  if (!state.messagesByThread[msg.threadId]) state.messagesByThread[msg.threadId] = [];
  if (!state.messagesByThread[msg.threadId].some((m) => m.id === msg.id)) {
    state.messagesByThread[msg.threadId].push(msg);
    const th = state.threads.find((t) => t.id === msg.threadId);
    if (th && (state.widgetView === 'directory' || state.activeThreadId !== th.id)) {
      th.unreadCount += 1;
    }
  }
  await persistNow();
  notify();
}

// ---- Single-Use Channel Invite Validation (1 Online Member Validates — 7.4a) ----

function handleIncomingChannelRedeem(sess: PeerLinkSession, pkt: Record<string, unknown>): void {
  const chanId = String(pkt.channelId || '');
  const invId = String(pkt.inviteId || '');
  const sigHex = String(pkt.inviteSigHex || '');
  const newcomerManifest = pkt.newcomerManifest as IdentityPool | undefined;
  if (!chanId || !invId || !sigHex || !newcomerManifest) return;

  const th = state.threads.find((t) => t.id === chanId && t.kind === 'channel');
  if (!th) return;
  const inv = th.invites.find((i) => i.inviteId === invId);
  if (!inv) return;

  if (inv.status !== 'active' || state.nowMs >= inv.expiresAtMs) {
    if (inv.status === 'active') inv.status = 'expired';
    sendOverSession(sess, {
      t: 'CHAN_ADMIT',
      channelId: chanId,
      accepted: false,
      reason: `Invite link is ${inv.status}.`,
    });
    return;
  }

  const proofMsg = `saymore-v1-redeem|${chanId}|${invId}|${newcomerManifest.poolId}`;
  if (!wasmEd25519Verify(inv.invitePubHex, proofMsg, sigHex)) {
    sendOverSession(sess, {
      t: 'CHAN_ADMIT',
      channelId: chanId,
      accepted: false,
      reason: 'Invalid invite signature.',
    });
    return;
  }

  // Valid! Consume single-use invite & admit newcomer pool
  applyIncomingPoolManifest(newcomerManifest);
  inv.status = 'used';
  inv.invitePrivHex = null;
  inv.validatedByPoolId = state.selfPoolId;
  inv.redeemedByPoolId = newcomerManifest.poolId;
  if (!th.memberPoolIds.includes(newcomerManifest.poolId)) {
    th.memberPoolIds.push(newcomerManifest.poolId);
  }

  const lbl = resolvePoolDisplay(newcomerManifest.poolId, state.localPetnames, state.selfPoolId);
  appendSystemEvent(th.id, state.selfPoolId, `${lbl.primary} joined via one-time invite.`);
  void persistNow();
  notify();

  const sanitizedThread: Thread = {
    ...th,
    invites: th.invites.map((i) => ({ ...i, invitePrivHex: null })),
  };
  sendOverSession(sess, {
    t: 'CHAN_ADMIT',
    accepted: true,
    thread: sanitizedThread,
    messages: (state.messagesByThread[th.id] || []).map((m) => ({ ...m, attachment: null })),
    memberManifests: th.memberPoolIds.map((pid) => state.pools[pid]).filter(Boolean),
  });
  broadcastChannelStateToMembers(th);
}

async function handleChannelAdmission(
  sess: PeerLinkSession,
  pkt: Record<string, unknown>
): Promise<void> {
  if (!pkt.accepted) {
    const rejChanId = String(pkt.channelId || '');
    if (!rejChanId || !consumePendingChannelRedeem(rejChanId)) return;
    pushToast('reject', 'Invite Not Accepted', String(pkt.reason || 'Invite expired or cancelled.'));
    return;
  }
  const incomingTh = pkt.thread as Thread;
  if (!incomingTh || !incomingTh.id || incomingTh.kind !== 'channel') return;
  if (!consumePendingChannelRedeem(incomingTh.id)) {
    return;
  }

  if (Array.isArray(pkt.memberManifests)) {
    for (const m of pkt.memberManifests as IdentityPool[]) {
      applyIncomingPoolManifest(m);
    }
  }
  // Admitting peer must hold a verified manifest and be a member of the channel!
  if (!sess.remotePoolId || !incomingTh.memberPoolIds?.includes(sess.remotePoolId)) {
    return;
  }

  if (!state.threads.some((t) => t.id === incomingTh.id)) {
    incomingTh.unreadCount = 0;
    state.threads.unshift(incomingTh);
  }
  if (Array.isArray(pkt.messages)) {
    const verifiedHistory: Message[] = [];
    for (const rawM of pkt.messages as Message[]) {
      const cleanM: Message = rawM.attachment ? { ...rawM, attachment: null } : rawM;
      const authPool = state.pools[cleanM.authorPoolId];
      if (authPool && cleanM.sigHex && verifyMessageSignatureForPool(authPool, cleanM, state.nowMs)) {
        verifiedHistory.push(cleanM);
      }
    }
    state.messagesByThread[incomingTh.id] = verifiedHistory;
  }
  state.activeThreadId = incomingTh.id;
  state.widgetView = 'thread';
  await persistNow();
  notify();
  pushToast('ok', `Joined "${incomingTh.channelName}"`, 'Connected with channel members.');
}

// ---- Outbound Mesh Broadcasts ----

function broadcastPoolManifestToMesh(pool: IdentityPool): void {
  for (const sess of sessions.values()) {
    sendOverSession(sess, { t: 'POOL_MANIFEST', manifest: pool });
  }
}

function broadcastChannelStateToMembers(th: Thread): void {
  const sanitized: Thread = {
    ...th,
    invites: th.invites.map((i) => ({ ...i, invitePrivHex: null })),
  };
  for (const sess of sessions.values()) {
    if (th.memberPoolIds.includes(sess.remotePoolId)) {
      sendOverSession(sess, { t: 'CHAN_SYNC', thread: sanitized });
    }
  }
}

async function sendSingleMessageOverSession(
  sess: PeerLinkSession,
  th: Thread,
  msg: Message
): Promise<void> {
  if (!sess.remotePoolId || msg.kind !== 'chat') return;
  const senderPool = state.pools[msg.authorPoolId];
  if (!senderPool) return;

  let symKey: Uint8Array | null = null;
  if (th.kind === 'channel') {
    symKey = deriveThreadSymmetricKey(th, sess.remotePoolId);
  } else {
    const remPool = state.pools[sess.remotePoolId];
    const targetXPub =
      sess.remoteX25519PubHex || remPool?.activeKeys[0]?.x25519PubHex || '';
    if (targetXPub) {
      symKey = wasmEcdhDeriveKey(
        state.keyring.x25519SecHex,
        targetXPub,
        `saymore-thread:${th.id}`
      );
    }
  }
  if (!symKey) return;

  const wireMsg: Message = msg.attachment
    ? { ...msg, attachment: { ...msg.attachment, url: '' } }
    : msg;
  const ptBytes = new TextEncoder().encode(JSON.stringify(wireMsg));
  const sealed = wasmAeadSeal(symKey, `saymore-msg:${th.id}`, ptBytes);

  sendOverSession(sess, {
    t: 'CHAT_SEALED',
    threadId: th.id,
    senderPoolId: msg.authorPoolId,
    peerPoolId: th.peerPoolId || '',
    senderX25519Pub: state.keyring.x25519PubHex,
    senderManifest: senderPool,
    sealed: bytesToB64(sealed),
  });

  if (msg.attachment && msg.attachment.keyHex) {
    const rawMedia = await getRawMediaForTransfer(msg.attachment.blobId);
    const mediaKey = hexToBytes(msg.attachment.keyHex);
    if (rawMedia && mediaKey.length === 32) {
      const totalChunks = Math.max(1, Math.ceil(rawMedia.bytes.length / CHUNK_SIZE_BYTES));
      for (let idx = 0; idx < totalChunks; idx++) {
        const slice = rawMedia.bytes.subarray(
          idx * CHUNK_SIZE_BYTES,
          Math.min((idx + 1) * CHUNK_SIZE_BYTES, rawMedia.bytes.length)
        );
        const sealedChunk = wasmAeadSeal(
          mediaKey,
          `saymore-chunk:${msg.attachment.blobId}:${idx}`,
          slice
        );
        sendOverSession(sess, {
          t: 'BLOB_CHUNK',
          blobId: msg.attachment.blobId,
          idx,
          data: bytesToB64(sealedChunk),
        });
      }
    }
  }
}

async function syncSharedThreadsToPeer(sess: PeerLinkSession): Promise<void> {
  if (!sess.remotePoolId) return;
  const isSibling = sess.remotePoolId === state.selfPoolId;
  for (const th of state.threads) {
    if (!isSibling && !th.memberPoolIds.includes(sess.remotePoolId)) continue;
    if (th.kind === 'channel') {
      sendOverSession(sess, {
        t: 'CHAN_SYNC',
        thread: { ...th, invites: th.invites.map((i) => ({ ...i, invitePrivHex: null })) },
      });
    }
    const msgs = (state.messagesByThread[th.id] || []).slice(-64);
    for (const m of msgs) {
      if (isSibling || m.authorPoolId === state.selfPoolId) {
        await sendSingleMessageOverSession(sess, th, m);
      }
    }
  }
}

async function broadcastChatMessageToRecipients(
  msg: Message,
  recipientPools: string[]
): Promise<void> {
  const th = state.threads.find((t) => t.id === msg.threadId);
  if (!th) return;

  const reachedPools = new Set<string>();
  for (const sess of sessions.values()) {
    if (!sess.remotePoolId || !recipientPools.includes(sess.remotePoolId)) continue;
    reachedPools.add(sess.remotePoolId);
    await sendSingleMessageOverSession(sess, th, msg);
  }

  // If any target recipient pool has no open WebRTC session yet, wake discovery so HELLO sync delivers it!
  const missingRemote = recipientPools.some((pid) => pid !== state.selfPoolId && !reachedPools.has(pid));
  if (missingRemote) {
    const endpoints = new Set<string>(['local-bus']);
    if (state.daemonPeerEndpoint) endpoints.add(state.daemonPeerEndpoint);
    for (const p of state.peers) {
      if (p.signalingEndpoint) endpoints.add(p.signalingEndpoint);
    }
    for (const ep of endpoints) {
      await sendSignalingEnvelope(ep, '', { sigType: 'discover' });
    }
  }
}

// ---- Full-Mesh Real-Time Voice & Video Calls ----

export async function startOrJoinMeshCall(threadId: string, withVideo: boolean): Promise<void> {
  const th = state.threads.find((t) => t.id === threadId);
  if (!th) return;

  const stream = await acquireLocalCallMedia(true, withVideo);
  const callId = `call_${randomHex(6)}`;

  state.activeCall = {
    callId,
    threadId,
    startedAtMs: state.nowMs,
    collapsed: false,
    fullscreen: false,
    selfMicOn: true,
    selfCamOn: withVideo,
    participants: [
      {
        poolId: state.selfPoolId,
        instanceId: state.keyring.instanceId,
        isSelf: true,
        micOn: true,
        camOn: Boolean(stream && stream.getVideoTracks().length > 0),
        stream,
      },
    ],
  };
  state.incomingCall = null;
  notify();

  for (const sess of sessions.values()) {
    if (sess.remotePoolId && th.memberPoolIds.includes(sess.remotePoolId)) {
      if (sess.remotePoolId === state.selfPoolId) continue;
      if (stream) {
        for (const track of stream.getTracks()) {
          const alreadyAdded = sess.pc.getSenders().some((s) => s.track === track);
          if (!alreadyAdded) sess.pc.addTrack(track, stream);
        }
      }
      sendOverSession(sess, {
        t: 'CALL_SIG',
        action: 'RING',
        callId,
        threadId:
          th.kind === 'direct'
            ? deterministicDirectThreadId(state.selfPoolId, sess.remotePoolId)
            : th.id,
        withVideo,
      });
    }
  }
}

export async function acceptIncomingMeshCall(): Promise<void> {
  const inc = state.incomingCall;
  if (!inc) return;
  const stream = await acquireLocalCallMedia(true, inc.withVideo);

  state.activeThreadId = inc.threadId;
  state.widgetView = 'thread';
  state.activeCall = {
    callId: inc.callId,
    threadId: inc.threadId,
    startedAtMs: state.nowMs,
    collapsed: false,
    fullscreen: false,
    selfMicOn: true,
    selfCamOn: Boolean(stream && stream.getVideoTracks().length > 0),
    participants: [
      {
        poolId: state.selfPoolId,
        instanceId: state.keyring.instanceId,
        isSelf: true,
        micOn: true,
        camOn: Boolean(stream && stream.getVideoTracks().length > 0),
        stream,
      },
      {
        poolId: inc.callerPoolId,
        instanceId: inc.callerInstanceId,
        isSelf: false,
        micOn: true,
        camOn: inc.withVideo,
        stream: null,
      },
    ],
  };
  state.incomingCall = null;
  notify();

  for (const sess of sessions.values()) {
    if (sess.remotePoolId === state.selfPoolId) {
      // Cancel ringing on sibling devices in our Identity Pool!
      sendOverSession(sess, { t: 'CALL_SIG', action: 'ANSWERED_SIBLING', callId: inc.callId });
    } else if (sess.remotePoolId === inc.callerPoolId) {
      if (stream) {
        for (const track of stream.getTracks()) {
          if (!sess.pc.getSenders().some((s) => s.track === track)) {
            sess.pc.addTrack(track, stream);
          }
        }
      }
      sendOverSession(sess, { t: 'CALL_SIG', action: 'ACCEPT', callId: inc.callId, threadId: inc.threadId });
    }
  }
}

export function declineIncomingMeshCall(): void {
  const inc = state.incomingCall;
  if (!inc) return;
  state.incomingCall = null;
  for (const sess of sessions.values()) {
    if (sess.remotePoolId === state.selfPoolId) {
      sendOverSession(sess, { t: 'CALL_SIG', action: 'ANSWERED_SIBLING', callId: inc.callId });
    } else if (sess.remotePoolId === inc.callerPoolId) {
      sendOverSession(sess, { t: 'CALL_SIG', action: 'HANGUP', callId: inc.callId });
    }
  }
  notify();
}

export function endMeshCall(): void {
  const call = state.activeCall;
  if (call) {
    for (const sess of sessions.values()) {
      for (const sender of sess.pc.getSenders()) {
        if (sender.track) sess.pc.removeTrack(sender);
      }
      sendOverSession(sess, { t: 'CALL_SIG', action: 'HANGUP', callId: call.callId });
    }
  }
  releaseLocalCallMedia();
  state.activeCall = null;
  notify();
}

async function handleCallSignalPacket(
  sess: PeerLinkSession,
  pkt: Record<string, unknown>
): Promise<void> {
  const action = String(pkt.action || '');
  const callId = String(pkt.callId || '');
  const threadId = String(pkt.threadId || '');

  if (action === 'RING' && sess.remotePoolId) {
    // Ensure thread exists
    if (!state.threads.some((t) => t.id === threadId) && threadId.startsWith('dm_')) {
      state.threads.unshift({
        id: threadId,
        kind: 'direct',
        peerPoolId: sess.remotePoolId,
        channelName: null,
        channelKeyHex: null,
        memberPoolIds: [state.selfPoolId, sess.remotePoolId],
        unreadCount: 0,
        hasRemoteLiveCall: true,
        invites: [],
      });
      state.messagesByThread[threadId] = [];
    }
    state.incomingCall = {
      callId,
      threadId,
      callerPoolId: sess.remotePoolId,
      callerInstanceId: sess.remoteInstanceId,
      withVideo: Boolean(pkt.withVideo),
    };
    notify();
  } else if (action === 'ANSWERED_SIBLING' && state.incomingCall?.callId === callId) {
    state.incomingCall = null;
    pushToast('info', 'Answered on Another Device', 'Stopped ringing here.');
    notify();
  } else if (action === 'ACCEPT' && state.activeCall && sess.remotePoolId) {
    if (!state.activeCall.participants.some((p) => p.poolId === sess.remotePoolId)) {
      state.activeCall.participants.push({
        poolId: sess.remotePoolId,
        instanceId: sess.remoteInstanceId,
        isSelf: false,
        micOn: true,
        camOn: false,
        stream: null,
      });
      notify();
    }
  } else if (action === 'HANGUP') {
    if (state.incomingCall?.callId === callId) state.incomingCall = null;
    if (state.activeCall) {
      state.activeCall.participants = state.activeCall.participants.filter(
        (p) => p.poolId !== sess.remotePoolId
      );
      if (state.activeCall.participants.length <= 1) {
        releaseLocalCallMedia();
        state.activeCall = null;
      }
    }
    notify();
  }
}

// ---- Startup & Polling Loop ----

export async function startMeshNetworking(): Promise<void> {
  registerNetworkHooks({
    broadcastPoolManifest: broadcastPoolManifestToMesh,
    broadcastChatMessage: (msg, recipients) => {
      void broadcastChatMessageToRecipients(msg, recipients);
    },
    connectToEndpoint: async (endpoint: string) => {
      if (!endpoint) return;
      if (daemonAvailable) {
        try {
          const r = await fetch('/api/local/peers/add', {
            method: 'POST',
            headers: LOCAL_API_HEADERS,
            body: JSON.stringify({ endpoint }),
          });
          if (r.ok) {
            const list = (await r.json()) as Array<{
              instanceId: string;
              poolId: string;
              signalingEndpoint: string;
              stunEndpoint: string;
            }>;
            for (const item of list) {
              if (item.instanceId && item.instanceId !== state.keyring.instanceId) {
                if (state.keyring.instanceId < item.instanceId) {
                  await initiateWebRtcToPeer(item.instanceId, item.signalingEndpoint);
                } else {
                  await sendSignalingEnvelope(item.signalingEndpoint, item.instanceId, {
                    sigType: 'discover',
                  });
                }
              }
            }
          }
        } catch {
          // Ignore network error
        }
      }
      await sendSignalingEnvelope(endpoint, '', { sigType: 'discover' });
    },
    sendPoolLinkRequest: (endpoint, _targetPoolId, linkToken) => {
      const myManifest = state.pools[state.selfPoolId];
      const pkt = {
        t: 'POOL_LINK_REQ',
        token: linkToken,
        joinerManifest: myManifest,
      };
      let sentAny = false;
      for (const sess of sessions.values()) {
        if (!endpoint || sess.endpoint === endpoint || sess.endpoint === 'local-bus') {
          sendOverSession(sess, pkt);
          sentAny = true;
        }
      }
      if (!sentAny) {
        pendingOnConnectQueue.push((sess) => sendOverSession(sess, pkt));
      }
    },
    sendChannelInviteRedeem: (endpoint, channelId, inviteId, inviteSigHex) => {
      const myManifest = state.pools[state.selfPoolId];
      const pkt = {
        t: 'CHAN_REDEEM',
        channelId,
        inviteId,
        inviteSigHex,
        newcomerManifest: myManifest,
      };
      let sentAny = false;
      for (const sess of sessions.values()) {
        if (!endpoint || sess.endpoint === endpoint || sess.endpoint === 'local-bus') {
          sendOverSession(sess, pkt);
          sentAny = true;
        }
      }
      if (!sentAny) {
        pendingOnConnectQueue.push((sess) => sendOverSession(sess, pkt));
      }
    },
    broadcastChannelState: broadcastChannelStateToMembers,
    syncDaemonRegistration: () => {
      void registerWithActiveDaemon();
    },
  });

  // 1. Sync with local saymore-daemon FIRST so daemonPeerEndpoint & STUN are ready before discovery
  let initialLocalPeers: Array<{
    instanceId: string;
    poolId: string;
    signalingEndpoint: string;
    stunEndpoint: string;
  }> = [];
  try {
    const infoResp = await fetch('/api/local/info', {
      headers: { 'X-Saymore-Local': '1' },
    });
    if (infoResp.ok) {
      daemonAvailable = true;
      const info = (await infoResp.json()) as {
        peerEndpoint: string;
        stunEndpoint: string;
        bundleHash: string;
        peers: Array<{
          instanceId: string;
          poolId: string;
          signalingEndpoint: string;
          stunEndpoint: string;
        }>;
      };
      state.daemonPeerEndpoint = info.peerEndpoint;
      state.daemonStunEndpoint = info.stunEndpoint;
      state.bundleHashHex = info.bundleHash;
      initialLocalPeers = info.peers || [];

      await registerWithActiveDaemon();
    }
  } catch {
    daemonAvailable = false;
  }

  // 2. Setup BroadcastChannel for instant local multi-tab discovery
  if (typeof BroadcastChannel !== 'undefined') {
    localBroadcastBus = new BroadcastChannel('saymore_local_sig_v1');
    localBroadcastBus.onmessage = (ev) => {
      if (ev.data && typeof ev.data === 'object') {
        void handleSignalingEnvelope(ev.data as Record<string, unknown>);
      }
    };
    await sendSignalingEnvelope('local-bus', '', { sigType: 'discover' });
  }

  if (daemonAvailable) {
    for (const p of initialLocalPeers) {
      if (p.instanceId === state.keyring.instanceId) continue;
      if (!state.peers.some((x) => x.instanceId && x.instanceId === p.instanceId)) {
        state.peers.push({
          instanceId: p.instanceId,
          poolId: p.poolId,
          signalingEndpoint: p.signalingEndpoint,
          stunEndpoint: p.stunEndpoint || null,
          connectedWebRtc: false,
        });
      }
      await sendSignalingEnvelope(p.signalingEndpoint, p.instanceId || '', {
        sigType: 'discover',
      });
    }
    notify();
  }

  // 2b. If opened directly via a peer link (not on local UI server), check if user's own local daemon
  // is running on 127.0.0.1:7441 for seamless handoff; otherwise operate directly in-browser via this peer!
  if (!daemonAvailable && window.location.protocol.startsWith('http')) {
    const params = new URLSearchParams(window.location.search);
    if (!params.get('nohandoff') && window.location.host !== '127.0.0.1:7441') {
      try {
        const ctrl = new AbortController();
        const tId = setTimeout(() => ctrl.abort(), 250);
        const ping = await fetch('http://127.0.0.1:7441/api/local/ping', { signal: ctrl.signal });
        clearTimeout(tId);
        if (ping.ok) {
          window.location.replace(
            `http://127.0.0.1:7441/${window.location.search}${window.location.hash}`
          );
          return;
        }
      } catch {
        // Local daemon not running; stay right here in this browser tab signed in as this device!
      }
    }

    try {
      const reg = await fetch('/api/p2p/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          instanceId: state.keyring.instanceId,
          poolId: state.selfPoolId,
          mailboxSecret: guestMailboxSecret,
        }),
      });
      if (reg.ok) {
        peerHostedSignalingAvailable = true;
        state.daemonPeerEndpoint = window.location.host;
        const gResp = await fetch('/api/p2p/gossip');
        if (gResp.ok) {
          const gList = (await gResp.json()) as Array<{
            instanceId: string;
            poolId: string;
            signalingEndpoint: string;
            stunEndpoint: string;
          }>;
          if (gList[0]?.stunEndpoint) {
            state.daemonStunEndpoint = gList[0].stunEndpoint;
          }
          for (const p of gList) {
            if (p.instanceId && p.instanceId !== state.keyring.instanceId) {
              if (!state.peers.some((x) => x.instanceId === p.instanceId)) {
                state.peers.push({
                  instanceId: p.instanceId,
                  poolId: p.poolId,
                  signalingEndpoint: p.signalingEndpoint,
                  stunEndpoint: p.stunEndpoint || null,
                  connectedWebRtc: false,
                });
              }
              await sendSignalingEnvelope(p.signalingEndpoint, p.instanceId, {
                sigType: 'discover',
              });
            }
          }
          notify();
        }
      }
    } catch {
      peerHostedSignalingAvailable = false;
    }
  }

  // 3. Parse URL hash bootstrap peers if opened with #bootstrap=...
  if (window.location.hash.includes('bootstrap=')) {
    const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    const bootList = (hashParams.get('bootstrap') || '').split(',');
    for (const ep of bootList) {
      const cleanEp = ep.trim();
      if (cleanEp && cleanEp !== state.daemonPeerEndpoint) {
        await sendSignalingEnvelope(cleanEp, '', { sigType: 'discover' });
      }
    }
  }

  // 4. Poll signaling inbox (either local daemon or peer-hosted guest mailbox)
  if (daemonAvailable || peerHostedSignalingAvailable) {
    setInterval(async () => {
      try {
        const r = daemonAvailable
          ? await fetch(
              `/api/local/signal/poll?instanceId=${encodeURIComponent(state.keyring.instanceId)}&secret=${encodeURIComponent(guestMailboxSecret)}`,
              { headers: { 'X-Saymore-Local': '1' } }
            )
          : await fetch('/api/p2p/poll', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                instanceId: state.keyring.instanceId,
                mailboxSecret: guestMailboxSecret,
              }),
            });
        if (r.ok) {
          const list = (await r.json()) as Array<Record<string, unknown>>;
          for (const item of list) {
            await handleSignalingEnvelope(item);
          }
        }
      } catch {
        // Ignore transient poll error
      }
    }, 350);
  }
}

export function toggleCallAudioTrack(enabled: boolean): void {
  const s = getLocalCallMedia();
  if (s) {
    for (const t of s.getAudioTracks()) t.enabled = enabled;
  }
}

export function toggleCallVideoTrack(enabled: boolean): void {
  const s = getLocalCallMedia();
  if (s) {
    for (const t of s.getVideoTracks()) t.enabled = enabled;
  }
}
