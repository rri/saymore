// SPDX-License-Identifier: AGPL-3.0-only
import type {
  AppState,
  ChannelInvite,
  IdentityPool,
  LocalKeyring,
  MediaAttachment,
  Message,
  PersistedSnapshot,
  PoolKey,
  SurfaceMode,
  ThemeSetting,
  Thread,
} from './types.ts';
import {
  bytesToHex,
  hexToBytes,
  wasmBlake3Hex,
  wasmEd25519KeypairFromSeed,
  wasmEd25519Sign,
  wasmEd25519Verify,
  wasmIsKeyAccepted,
  wasmQuorumRequired,
  wasmX25519Pubkey,
} from './wasm.ts';
import { friendlyCode, randomHex, resolvePoolDisplay, shortId } from './sigil.ts';
import { loadPersistedSnapshot, savePersistedSnapshot } from './storage.ts';
import { hydrateAttachmentUrl } from './media.ts';

export const GRACE_WINDOW_MS = 3_600_000; // 1 hour (3,600s)

type Listener = () => void;
const listeners: Set<Listener> = new Set();

let networkHooks: {
  broadcastPoolManifest: (pool: IdentityPool) => void;
  broadcastChatMessage: (msg: Message, recipientPools: string[]) => void;
  connectToEndpoint: (endpoint: string) => Promise<void>;
  sendPoolLinkRequest: (targetEndpoint: string, targetPoolId: string, linkToken: string) => void;
  sendChannelInviteRedeem: (
    endpoint: string,
    channelId: string,
    inviteId: string,
    inviteSigHex: string
  ) => void;
  broadcastChannelState: (thread: Thread) => void;
  syncDaemonRegistration: () => void;
} | null = null;

export function registerNetworkHooks(hooks: typeof networkHooks): void {
  networkHooks = hooks;
}

function lp(s: string): string {
  return `${s.length}:${s}`;
}

export function canonicalManifestPreimage(
  poolId: string,
  epoch: number,
  activeKeys: PoolKey[],
  mergedFrom: string[]
): string {
  const keysPart = [...activeKeys]
    .map((k) => `${lp(k.keyId)}@${lp(k.x25519PubHex)}`)
    .sort()
    .join(',');
  const mergedPart = [...mergedFrom].map(lp).sort().join(',');
  return `saymore-v1-manifest|${lp(poolId)}|${epoch}|${lp(keysPart)}|${lp(mergedPart)}`;
}

export function canonicalMessagePreimage(
  id: string,
  threadId: string,
  authorPoolId: string,
  timestampMs: number,
  text: string,
  blobId: string
): string {
  return `saymore-v1-msg|${lp(id)}|${lp(threadId)}|${lp(authorPoolId)}|${timestampMs}|${lp(text)}|${lp(blobId)}`;
}

const POOL_LINK_TOKEN_TTL_MS = 15 * 60 * 1000;
const issuedPoolLinkTokens: Map<string, number> = new Map();
const pendingChannelRedeems: Map<string, number> = new Map();
let pendingOutboundPoolLinkTarget: string | null = null;
let pendingRotationKeyring: LocalKeyring | null = null;

export function consumeIssuedPoolLinkToken(token: string): boolean {
  const exp = issuedPoolLinkTokens.get(token);
  if (!exp) return false;
  issuedPoolLinkTokens.delete(token);
  return state.nowMs < exp;
}

export function consumePendingChannelRedeem(channelId: string): boolean {
  const exp = pendingChannelRedeems.get(channelId);
  if (!exp) return false;
  pendingChannelRedeems.delete(channelId);
  return state.nowMs < exp;
}

export function getPendingOutboundPoolLinkTarget(): string | null {
  return pendingOutboundPoolLinkTarget;
}

export function clearPendingOutboundPoolLinkTarget(): void {
  pendingOutboundPoolLinkTarget = null;
}

function createFreshKeyring(): LocalKeyring {
  const edSeed = new Uint8Array(32);
  crypto.getRandomValues(edSeed);
  const xSec = new Uint8Array(32);
  crypto.getRandomValues(xSec);

  const { seedHex, pubHex } = wasmEd25519KeypairFromSeed(edSeed);
  const xPubHex = wasmX25519Pubkey(xSec);
  const poolId = wasmBlake3Hex(hexToBytes(pubHex));

  return {
    instanceId: `inst_${pubHex.slice(0, 16)}`,
    ed25519SeedHex: seedHex,
    ed25519PubHex: pubHex,
    x25519SecHex: bytesToHex(xSec),
    x25519PubHex: xPubHex,
    selfPoolId: poolId,
  };
}

function createPlaceholderState(): AppState {
  return {
    ready: false,
    surface: 'app',
    widgetView: 'directory',
    theme: 'system',
    nowMs: Date.now(),
    keyring: {
      instanceId: '',
      ed25519SeedHex: '',
      ed25519PubHex: '',
      x25519SecHex: '',
      x25519PubHex: '',
      selfPoolId: '0'.repeat(64),
    },
    selfPoolId: '0'.repeat(64),
    daemonPeerEndpoint: `${window.location.hostname || '127.0.0.1'}:7440`,
    daemonStunEndpoint: `stun:${window.location.hostname || '127.0.0.1'}:3478`,
    bundleHashHex: '',
    pools: {},
    localPetnames: {},
    threads: [],
    messagesByThread: {},
    activeThreadId: '',
    activeCall: null,
    incomingCall: null,
    peers: [],
    activeModal: 'none',
    sharedAppLink: null,
    sharedContactLink: null,
    poolLinkUri: null,
    qrInviteId: null,
    lastQrCopiedOk: false,
    inspectedPoolId: null,
    lightboxUrl: null,
    lightboxCaption: null,
    recordingMode: 'none',
    recordingSeconds: 0,
    toasts: [],
  };
}

export const state: AppState = createPlaceholderState();

export function initDefaultMemoryStateSync(): void {
  const urlParams = new URLSearchParams(window.location.search);
  state.surface = urlParams.get('surface') === 'bootstrap' ? 'bootstrap' : 'app';
  const now = Date.now();
  const kr = createFreshKeyring();
  state.keyring = kr;
  state.selfPoolId = kr.selfPoolId;
  const selfKey: PoolKey = {
    keyId: kr.ed25519PubHex,
    x25519PubHex: kr.x25519PubHex,
    label: 'This Browser',
    isCurrentInstance: true,
    verifiedEvents: 1,
    lastActiveTs: now,
  };
  const preimage = canonicalManifestPreimage(kr.selfPoolId, 1, [selfKey], []);
  const sig = wasmEd25519Sign(kr.ed25519SeedHex, preimage);
  state.pools[kr.selfPoolId] = {
    poolId: kr.selfPoolId,
    mergedFrom: [],
    epoch: 1,
    activeKeys: [selfKey],
    retiringKeys: [],
    forgottenKeyIds: [],
    signatures: { [kr.ed25519PubHex]: sig },
    pendingProposal: null,
  };
  state.nowMs = now;
  state.ready = true;
}

export async function initializeAppState(): Promise<void> {
  const urlParams = new URLSearchParams(window.location.search);
  const initialSurface: SurfaceMode =
    urlParams.get('surface') === 'bootstrap' ? 'bootstrap' : 'app';

  const loaded = await loadPersistedSnapshot();
  if (!loaded.ok) {
    // Never fall through to creating (and saving) a fresh identity when the saved one could
    // not be read: that would overwrite it. Keep running in memory without saving.
    storageUnavailable = true;
    console.warn('saymore: saved data could not be read; changes in this session will not be saved');
  }
  const saved = loaded.ok ? loaded.snapshot : null;
  const now = Date.now();

  if (saved && saved.keyring && saved.keyring.ed25519PubHex) {
    state.keyring = saved.keyring;
    pendingRotationKeyring = saved.pendingRotationKeyring || null;
    state.selfPoolId = saved.keyring.selfPoolId;
    state.pools = saved.pools || {};
    state.localPetnames = saved.localPetnames || {};
    state.threads = saved.threads || [];
    state.messagesByThread = saved.messagesByThread || {};
    state.theme = saved.theme || 'system';

    for (const msgs of Object.values(state.messagesByThread)) {
      for (const m of msgs) {
        if (m.attachment) {
          await hydrateAttachmentUrl(m.attachment);
        }
      }
    }
  } else if (!state.ready) {
    const kr = createFreshKeyring();
    state.keyring = kr;
    state.selfPoolId = kr.selfPoolId;
    const selfKey: PoolKey = {
      keyId: kr.ed25519PubHex,
      x25519PubHex: kr.x25519PubHex,
      label: 'This Browser',
      isCurrentInstance: true,
      verifiedEvents: 1,
      lastActiveTs: now,
    };
    const preimage = canonicalManifestPreimage(kr.selfPoolId, 1, [selfKey], []);
    const sig = wasmEd25519Sign(kr.ed25519SeedHex, preimage);

    state.pools[kr.selfPoolId] = {
      poolId: kr.selfPoolId,
      mergedFrom: [],
      epoch: 1,
      activeKeys: [selfKey],
      retiringKeys: [],
      forgottenKeyIds: [],
      signatures: { [kr.ed25519PubHex]: sig },
      pendingProposal: null,
    };
  }

  // Ensure local instance flag is accurate on load
  const selfPool = state.pools[state.selfPoolId];
  if (selfPool) {
    for (const k of selfPool.activeKeys) {
      k.isCurrentInstance = k.keyId === state.keyring.ed25519PubHex;
    }
  }

  setTheme(state.theme, false);
  state.surface = initialSurface;
  state.nowMs = now;
  if (state.threads.length > 0 && !state.activeThreadId) {
    state.activeThreadId = state.threads[0].id;
  }
  state.ready = true;
  await persistNow();
  notify();
}

let storageUnavailable = false;

export async function persistNow(): Promise<void> {
  if (!state.ready || storageUnavailable) return;
  const snap: PersistedSnapshot = {
    keyring: state.keyring,
    pendingRotationKeyring,
    pools: state.pools,
    localPetnames: state.localPetnames,
    threads: state.threads,
    messagesByThread: state.messagesByThread,
    theme: state.theme,
  };
  await savePersistedSnapshot(snap);
}

export function subscribe(fn: Listener): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function notify(): void {
  for (const fn of listeners) fn();
}

export function pushToast(
  tone: 'info' | 'ok' | 'warn' | 'reject',
  title: string,
  detail: string
): void {
  const id = `t_${randomHex(6)}`;
  // Keep at most 1 concise active toast so stacked banners never obscure headers or call controls
  state.toasts = [{ id, tone, title, detail }];
  notify();
  setTimeout(() => {
    const idx = state.toasts.findIndex((t) => t.id === id);
    if (idx !== -1) {
      state.toasts.splice(idx, 1);
      notify();
    }
  }, 3200);
}

export function dismissToast(id: string): void {
  const idx = state.toasts.findIndex((t) => t.id === id);
  if (idx !== -1) {
    state.toasts.splice(idx, 1);
    notify();
  }
}

export function getMostActiveKey(pool: IdentityPool): PoolKey | null {
  if (pool.activeKeys.length === 0) return null;
  const sorted = [...pool.activeKeys].sort((a, b) => {
    if (b.verifiedEvents !== a.verifiedEvents) return b.verifiedEvents - a.verifiedEvents;
    if (b.lastActiveTs !== a.lastActiveTs) return b.lastActiveTs - a.lastActiveTs;
    const ha = wasmBlake3Hex(hexToBytes(a.keyId));
    const hb = wasmBlake3Hex(hexToBytes(b.keyId));
    return ha.localeCompare(hb);
  });
  return sorted[0];
}

export function tickClock(syntheticDeltaMs?: number): void {
  const prevNow = state.nowMs;
  state.nowMs =
    syntheticDeltaMs !== undefined
      ? state.nowMs + syntheticDeltaMs
      : Math.max(state.nowMs, Date.now());
  const elapsedMs = Math.max(0, state.nowMs - prevNow);
  let changed = false;

  for (const pool of Object.values(state.pools)) {
    const stillRetiring = [];
    for (const rk of pool.retiringKeys) {
      if (!wasmIsKeyAccepted(false, rk.omittedAtMs, state.nowMs)) {
        if (!pool.forgottenKeyIds.includes(rk.keyId)) {
          pool.forgottenKeyIds.push(rk.keyId);
        }
        changed = true;
        pushToast(
          'info',
          'Old Device Finished Phasing Out',
          'The 1-hour transition ended. Messages from that old device key are now ignored.'
        );
      } else {
        stillRetiring.push(rk);
      }
    }
    pool.retiringKeys = stillRetiring;
  }

  for (const th of state.threads) {
    for (const inv of th.invites) {
      if (inv.status === 'active' && state.nowMs >= inv.expiresAtMs) {
        inv.status = 'expired';
        changed = true;
      }
    }
  }

  if (state.recordingMode !== 'none') {
    state.recordingSeconds += Math.max(1, Math.round(elapsedMs / 1000));
  }

  if (changed) {
    void persistNow();
    notify();
  }
}

export function setSurface(surface: SurfaceMode): void {
  state.surface = surface;
  notify();
}

export function setTheme(theme: ThemeSetting, shouldPersist: boolean = true): void {
  state.theme = theme;
  if (theme === 'system') {
    document.documentElement.removeAttribute('data-theme');
  } else {
    document.documentElement.setAttribute('data-theme', theme);
  }
  if (shouldPersist) {
    void persistNow();
    notify();
  }
}

export function selectThread(threadId: string): void {
  state.activeThreadId = threadId;
  state.widgetView = 'thread';
  state.toasts = [];
  const th = state.threads.find((t) => t.id === threadId);
  if (th) {
    th.unreadCount = 0;
    void persistNow();
  }
  notify();
}

export function showDirectory(): void {
  state.widgetView = 'directory';
  notify();
}

export function setLocalPetname(poolId: string, rawName: string): void {
  const trimmed = rawName.trim().slice(0, 48);
  if (!trimmed) {
    delete state.localPetnames[poolId];
    pushToast('info', 'Nickname Removed', `Showing Contact ${friendlyCode(poolId)}.`);
  } else {
    state.localPetnames[poolId] = trimmed;
    pushToast('ok', 'Nickname Saved', `Saved "${trimmed}" privately on your device.`);
  }
  void persistNow();
  notify();
}

export function resolveCanonicalPoolId(poolId: string): string {
  if (state.pools[poolId]) return poolId;
  for (const p of Object.values(state.pools)) {
    if (p.mergedFrom.includes(poolId)) return p.poolId;
  }
  return poolId;
}

export function verifyMessageSignatureForPool(
  pool: IdentityPool,
  msg: Message,
  nowMs: number
): boolean {
  const inActive = pool.activeKeys.some((k) => k.keyId === msg.signerKeyId);
  const ret = pool.retiringKeys.find((rk) => rk.keyId === msg.signerKeyId);
  if (!wasmIsKeyAccepted(inActive, ret ? ret.omittedAtMs : null, nowMs)) {
    return false;
  }
  const blobId = msg.attachment ? msg.attachment.blobId : '';
  const preimage = canonicalMessagePreimage(
    msg.id,
    msg.threadId,
    msg.authorPoolId,
    msg.timestampMs,
    msg.text,
    blobId
  );
  return wasmEd25519Verify(msg.signerKeyId, preimage, msg.sigHex);
}

export function sendChatMessage(
  threadId: string,
  text: string,
  attachment: MediaAttachment | null = null
): void {
  const clean = text.trim();
  if (!clean && !attachment) return;
  const th = state.threads.find((t) => t.id === threadId);
  if (!th) return;

  const selfPool = state.pools[state.selfPoolId];
  const localKey = selfPool.activeKeys.find((k) => k.keyId === state.keyring.ed25519PubHex);
  if (localKey) {
    localKey.verifiedEvents += 1;
    localKey.lastActiveTs = state.nowMs;
  }

  const msgId = `msg_${randomHex(10)}`;
  const ts = state.nowMs;
  const blobId = attachment ? attachment.blobId : '';
  const preimage = canonicalMessagePreimage(
    msgId,
    threadId,
    state.selfPoolId,
    ts,
    clean,
    blobId
  );
  const sigHex = wasmEd25519Sign(state.keyring.ed25519SeedHex, preimage);

  const msg: Message = {
    id: msgId,
    threadId,
    kind: 'chat',
    authorPoolId: state.selfPoolId,
    signerKeyId: state.keyring.ed25519PubHex,
    sigHex,
    verifiedAtEpoch: selfPool.epoch,
    timestampMs: ts,
    text: clean,
    attachment,
  };

  if (!state.messagesByThread[threadId]) state.messagesByThread[threadId] = [];
  state.messagesByThread[threadId].push(msg);
  void persistNow();
  notify();

  networkHooks?.broadcastChatMessage(msg, th.memberPoolIds);
}

export function appendSystemEvent(threadId: string, authorPoolId: string, text: string): void {
  const ts = state.nowMs;
  const id = `sys_${randomHex(8)}`;
  const pre = canonicalMessagePreimage(id, threadId, authorPoolId, ts, text, '');
  const sigHex =
    authorPoolId === state.selfPoolId
      ? wasmEd25519Sign(state.keyring.ed25519SeedHex, pre)
      : '';
  if (!state.messagesByThread[threadId]) state.messagesByThread[threadId] = [];
  state.messagesByThread[threadId].push({
    id,
    threadId,
    kind: 'system',
    authorPoolId,
    signerKeyId: state.keyring.ed25519PubHex,
    sigHex,
    verifiedAtEpoch: state.pools[authorPoolId]?.epoch || 1,
    timestampMs: ts,
    text,
    attachment: null,
  });
}

// ---- Identity Pool Quorum Rotation, Device Removal & Bilateral Pool Linking ----

export function initiateKeyTransition(kind: 'rotate' | 'prune', targetKeyId: string): void {
  const pool = state.pools[state.selfPoolId];
  if (!pool) return;
  const reqQuorum = wasmQuorumRequired(pool.activeKeys.length);

  let replacementKey: PoolKey | null = null;
  let newKeyring: LocalKeyring | null = null;

  if (kind === 'rotate' && targetKeyId === state.keyring.ed25519PubHex) {
    const edSeed = new Uint8Array(32);
    crypto.getRandomValues(edSeed);
    const xSec = new Uint8Array(32);
    crypto.getRandomValues(xSec);
    const { seedHex, pubHex } = wasmEd25519KeypairFromSeed(edSeed);
    const xPubHex = wasmX25519Pubkey(xSec);

    replacementKey = {
      keyId: pubHex,
      x25519PubHex: xPubHex,
      label: 'This Browser',
      isCurrentInstance: true,
      verifiedEvents: 1,
      lastActiveTs: state.nowMs,
    };
    newKeyring = {
      instanceId: `inst_${pubHex.slice(0, 16)}`,
      ed25519SeedHex: seedHex,
      ed25519PubHex: pubHex,
      x25519SecHex: bytesToHex(xSec),
      x25519PubHex: xPubHex,
      selfPoolId: state.selfPoolId,
    };
  }

  const nextKeys = pool.activeKeys.filter((k) => k.keyId !== targetKeyId);
  if (replacementKey) nextKeys.unshift(replacementKey);
  const nextEpoch = pool.epoch + 1;
  const preimage = canonicalManifestPreimage(
    pool.poolId,
    nextEpoch,
    nextKeys,
    pool.mergedFrom
  );
  const mySig = wasmEd25519Sign(state.keyring.ed25519SeedHex, preimage);
  const sigs: Record<string, string> = { [state.keyring.ed25519PubHex]: mySig };
  if (newKeyring && replacementKey) {
    sigs[replacementKey.keyId] = wasmEd25519Sign(newKeyring.ed25519SeedHex, preimage);
  }

  if (reqQuorum <= 1) {
    if (newKeyring) pendingRotationKeyring = newKeyring;
    commitManifestUpdate(pool, nextEpoch, nextKeys, targetKeyId, sigs);
    void persistNow();
    notify();
    networkHooks?.broadcastPoolManifest(pool);
    return;
  }

  // Keep current state.keyring active until quorum commits so outbound messages continue signing validly!
  if (newKeyring) pendingRotationKeyring = newKeyring;
  pool.pendingProposal = {
    proposalId: `prop_${randomHex(6)}`,
    targetEpoch: nextEpoch,
    kind,
    omittedKeyId: targetKeyId,
    replacementKey,
    signatures: sigs,
    requiredQuorum: reqQuorum,
    createdAtMs: state.nowMs,
  };

  pushToast(
    'info',
    'Confirm on Another Linked Device',
    `Approved on 1 of ${reqQuorum} devices. Approve on ${reqQuorum - 1} more device to complete.`
  );
  void persistNow();
  notify();
  networkHooks?.broadcastPoolManifest(pool);
}

export function approvePendingProposal(): void {
  const pool = state.pools[state.selfPoolId];
  const prop = pool?.pendingProposal;
  if (!pool || !prop) return;

  const nextKeys = pool.activeKeys.filter((k) => k.keyId !== prop.omittedKeyId);
  if (prop.replacementKey) nextKeys.unshift(prop.replacementKey);
  const preimage = canonicalManifestPreimage(
    pool.poolId,
    prop.targetEpoch,
    nextKeys,
    pool.mergedFrom
  );
  prop.signatures[state.keyring.ed25519PubHex] = wasmEd25519Sign(
    state.keyring.ed25519SeedHex,
    preimage
  );

  // Count distinct valid active-key signers from current epoch
  let validPrevSigners = 0;
  for (const ak of pool.activeKeys) {
    const s = prop.signatures[ak.keyId];
    if (s && wasmEd25519Verify(ak.keyId, preimage, s)) {
      validPrevSigners++;
    }
  }

  if (validPrevSigners >= prop.requiredQuorum) {
    commitManifestUpdate(pool, prop.targetEpoch, nextKeys, prop.omittedKeyId, prop.signatures);
  } else {
    pushToast(
      'info',
      `Approved (${validPrevSigners} of ${prop.requiredQuorum})`,
      'Synced signature to your other devices.'
    );
  }
  void persistNow();
  notify();
  networkHooks?.broadcastPoolManifest(pool);
}

function commitManifestUpdate(
  pool: IdentityPool,
  nextEpoch: number,
  nextKeys: PoolKey[],
  omittedKeyId: string,
  sigs: Record<string, string>
): void {
  const oldKey = pool.activeKeys.find((k) => k.keyId === omittedKeyId);
  let rotatedKeyring = false;
  if (
    pendingRotationKeyring &&
    nextKeys.some((k) => k.keyId === pendingRotationKeyring?.ed25519PubHex)
  ) {
    state.keyring = pendingRotationKeyring;
    pendingRotationKeyring = null;
    rotatedKeyring = true;
  }
  pool.activeKeys = nextKeys.map((k) => ({
    ...k,
    isCurrentInstance: k.keyId === state.keyring.ed25519PubHex,
  }));
  pool.epoch = nextEpoch;
  pool.signatures = sigs;
  pool.pendingProposal = null;
  if (oldKey) {
    pool.retiringKeys.unshift({
      keyId: oldKey.keyId,
      omittedAtEpoch: nextEpoch,
      omittedAtMs: state.nowMs,
      forgottenAtMs: state.nowMs + GRACE_WINDOW_MS,
      verifiedEvents: oldKey.verifiedEvents,
    });
  }
  if (rotatedKeyring) {
    networkHooks?.syncDaemonRegistration();
  }
  pushToast(
    'ok',
    'Account Security Updated',
    'The old device key will stop being accepted after the 1-hour transition window.'
  );
}

function canonicalizeMergedPoolReferences(pool: IdentityPool): void {
  if (!pool.mergedFrom || pool.mergedFrom.length === 0) return;
  for (const oldPid of pool.mergedFrom) {
    if (state.localPetnames[oldPid] && !state.localPetnames[pool.poolId]) {
      state.localPetnames[pool.poolId] = state.localPetnames[oldPid];
    }
    for (const th of state.threads) {
      if (th.kind === 'direct' && th.peerPoolId === oldPid) {
        th.peerPoolId = pool.poolId;
      }
      const idx = th.memberPoolIds.indexOf(oldPid);
      if (idx !== -1) {
        if (!th.memberPoolIds.includes(pool.poolId)) {
          th.memberPoolIds[idx] = pool.poolId;
        } else {
          th.memberPoolIds.splice(idx, 1);
        }
      }
    }
  }
}

export function applyIncomingPoolManifest(incoming: IdentityPool): boolean {
  if (
    !incoming ||
    !/^[0-9a-f]{64}$/.test(incoming.poolId) ||
    !Array.isArray(incoming.activeKeys) ||
    incoming.activeKeys.length === 0 ||
    incoming.activeKeys.length > 32 ||
    !incoming.signatures ||
    typeof incoming.signatures !== 'object'
  ) {
    return false;
  }

  const existing = state.pools[incoming.poolId];
  const isUnverifiedStub =
    Boolean(existing) && Object.keys(existing.signatures || {}).length === 0;
  const preimage = canonicalManifestPreimage(
    incoming.poolId,
    incoming.epoch,
    incoming.activeKeys,
    incoming.mergedFrom
  );

  if (!existing || isUnverifiedStub) {
    // Genesis single-key manifest must derive poolId from BLAKE3(ed25519Pub)
    if (incoming.epoch === 1 && incoming.mergedFrom.length === 0) {
      if (incoming.activeKeys.length !== 1) return false;
      const derivedId = wasmBlake3Hex(hexToBytes(incoming.activeKeys[0].keyId));
      if (derivedId !== incoming.poolId) return false;
    }
    // Every active key in a newly learned manifest must hold a valid self-signature (proof of possession)
    const allSigned = incoming.activeKeys.every((k) => {
      const s = incoming.signatures[k.keyId];
      return Boolean(s && wasmEd25519Verify(k.keyId, preimage, s));
    });
    if (!allSigned) return false;
    state.pools[incoming.poolId] = incoming;
    canonicalizeMergedPoolReferences(incoming);
    void persistNow();
    notify();
    return true;
  }

  if (incoming.epoch < existing.epoch) return false;

  // Every newly introduced key MUST sign the manifest to prove private key possession
  for (const nk of incoming.activeKeys) {
    if (!existing.activeKeys.some((ek) => ek.keyId === nk.keyId)) {
      const newSig = incoming.signatures[nk.keyId];
      if (!newSig || !wasmEd25519Verify(nk.keyId, preimage, newSig)) {
        return false;
      }
    }
  }

  // Quorum check: 1-key merge is allowed ONLY when zero existing keys are omitted!
  const allExistingRetained = existing.activeKeys.every((ek) =>
    incoming.activeKeys.some((nk) => nk.keyId === ek.keyId)
  );
  const hasNewMerge = incoming.mergedFrom.some((m) => !existing.mergedFrom.includes(m));
  const reqQ =
    allExistingRetained && hasNewMerge
      ? 1
      : wasmQuorumRequired(existing.activeKeys.length);

  let validCount = 0;
  for (const ak of existing.activeKeys) {
    const s = incoming.signatures[ak.keyId];
    if (s && wasmEd25519Verify(ak.keyId, preimage, s)) {
      validCount++;
    }
  }
  if (validCount < reqQ) {
    // May carry a pending multi-device proposal to co-sign!
    if (incoming.pendingProposal && !existing.pendingProposal) {
      existing.pendingProposal = incoming.pendingProposal;
      void persistNow();
      notify();
    }
    return false;
  }

  // Fork tie-breaker at identical epoch: most active key wins (Locked Decision 7.3c)
  if (incoming.epoch === existing.epoch) {
    const mostActive = getMostActiveKey(existing);
    if (mostActive && existing.signatures[mostActive.keyId] && !incoming.signatures[mostActive.keyId]) {
      return false;
    }
  }

  // Detect newly omitted keys -> place into 1-hour grace window
  for (const prevKey of existing.activeKeys) {
    if (!incoming.activeKeys.some((nk) => nk.keyId === prevKey.keyId)) {
      if (!existing.retiringKeys.some((rk) => rk.keyId === prevKey.keyId)) {
        existing.retiringKeys.unshift({
          keyId: prevKey.keyId,
          omittedAtEpoch: incoming.epoch,
          omittedAtMs: state.nowMs,
          forgottenAtMs: state.nowMs + GRACE_WINDOW_MS,
          verifiedEvents: prevKey.verifiedEvents,
        });
      }
    }
  }

  let rotatedSelf = false;
  if (
    incoming.poolId === state.selfPoolId &&
    pendingRotationKeyring &&
    incoming.activeKeys.some((k) => k.keyId === pendingRotationKeyring?.ed25519PubHex)
  ) {
    state.keyring = pendingRotationKeyring;
    pendingRotationKeyring = null;
    rotatedSelf = true;
  }

  existing.epoch = incoming.epoch;
  existing.mergedFrom = incoming.mergedFrom;
  existing.activeKeys = incoming.activeKeys.map((k) => ({
    ...k,
    isCurrentInstance: k.keyId === state.keyring.ed25519PubHex,
  }));
  existing.signatures = incoming.signatures;
  existing.pendingProposal = incoming.pendingProposal;
  canonicalizeMergedPoolReferences(existing);
  if (rotatedSelf) {
    networkHooks?.syncDaemonRegistration();
  }
  void persistNow();
  notify();
  return true;
}

// ---- Share Links & Contact / Channel Creation ----

export function deterministicDirectThreadId(poolA: string, poolB: string): string {
  const [first, second] = [poolA, poolB].sort();
  return `dm_${first.slice(0, 16)}_${second.slice(0, 16)}`;
}

function pickRandomPeerOrigin(): string {
  const candidates = [
    state.daemonPeerEndpoint,
    ...state.peers.map((p) => p.signalingEndpoint),
  ].filter(Boolean);
  const shuffled = [...new Set(candidates)].sort(() => Math.random() - 0.5);
  const primary = shuffled[0] || window.location.host || '127.0.0.1:7440';
  return `http://${primary}`;
}

function extractUrlParams(raw: string): URLSearchParams {
  const text = raw.trim();
  const hIdx = text.indexOf('#');
  if (hIdx >= 0) {
    return new URLSearchParams(text.slice(hIdx + 1));
  }
  const qIdx = text.indexOf('?');
  if (qIdx >= 0) {
    return new URLSearchParams(text.slice(qIdx + 1));
  }
  return new URLSearchParams(text);
}

export function generateRandomDistributionLink(): string {
  const candidates = [
    state.daemonPeerEndpoint,
    ...state.peers.map((p) => p.signalingEndpoint),
  ].filter(Boolean);
  const shuffled = [...new Set(candidates)].sort(() => Math.random() - 0.5);
  const primary = shuffled[0] || window.location.host || '127.0.0.1:7440';
  const boot = shuffled.slice(0, 3).join(',');
  const hashPart = (state.bundleHashHex || '9f4ce821d07a4b19').slice(0, 16);
  return `http://${primary}/#hash=${hashPart}&bootstrap=${boot}`;
}

export function generateMyContactLink(): string {
  const origin = pickRandomPeerOrigin();
  const ep = state.daemonPeerEndpoint;
  return `${origin}/#mode=contact&pool=${state.selfPoolId}&ed=${state.keyring.ed25519PubHex}&x=${state.keyring.x25519PubHex}&peer=${encodeURIComponent(ep)}`;
}

export function generatePoolLinkUri(): string {
  const origin = pickRandomPeerOrigin();
  const token = randomHex(24);
  issuedPoolLinkTokens.set(token, state.nowMs + POOL_LINK_TOKEN_TTL_MS);
  const sig = wasmEd25519Sign(
    state.keyring.ed25519SeedHex,
    `saymore-v1-link|${lp(state.selfPoolId)}|${lp(token)}`
  );
  return `${origin}/#mode=link-pool&pool=${state.selfPoolId}&peer=${encodeURIComponent(state.daemonPeerEndpoint)}&tok=${token}&sig=${sig.slice(0, 32)}`;
}

export async function addContactFromLink(rawInput: string, petname: string): Promise<void> {
  const text = rawInput.trim();
  let poolId = '';
  let edPub = '';
  let xPub = '';
  let peerEp = '';

  if (text.includes('pool=')) {
    const params = extractUrlParams(text);
    poolId = (params.get('pool') || '').toLowerCase();
    edPub = (params.get('ed') || '').toLowerCase();
    xPub = (params.get('x') || '').toLowerCase();
    peerEp = params.get('peer') || '';
  } else if (/^[0-9a-f]{64}$/i.test(text)) {
    poolId = text.toLowerCase();
  }

  if (!/^[0-9a-f]{64}$/.test(poolId)) {
    pushToast('warn', 'Invalid Contact Link', 'Please paste a complete saymore contact link.');
    return;
  }
  if (poolId === state.selfPoolId) {
    pushToast('info', 'That Is Your Own Contact Link', 'Send this link to a friend so they can add you.');
    return;
  }

  if (!state.pools[poolId]) {
    const activeKeys: PoolKey[] =
      /^[0-9a-f]{64}$/.test(edPub) && /^[0-9a-f]{64}$/.test(xPub)
        ? [
            {
              keyId: edPub,
              x25519PubHex: xPub,
              label: '',
              isCurrentInstance: false,
              verifiedEvents: 0,
              lastActiveTs: state.nowMs,
            },
          ]
        : [];
    state.pools[poolId] = {
      poolId,
      mergedFrom: [],
      epoch: 1,
      activeKeys,
      retiringKeys: [],
      forgottenKeyIds: [],
      signatures: {},
      pendingProposal: null,
    };
  }

  if (petname.trim()) {
    state.localPetnames[poolId] = petname.trim().slice(0, 48);
  }

  const thId = deterministicDirectThreadId(state.selfPoolId, poolId);
  let th = state.threads.find((t) => t.id === thId);
  if (!th) {
    th = {
      id: thId,
      kind: 'direct',
      peerPoolId: poolId,
      channelName: null,
      channelKeyHex: null,
      memberPoolIds: [state.selfPoolId, poolId],
      unreadCount: 0,
      hasRemoteLiveCall: false,
      invites: [],
    };
    state.threads.unshift(th);
    state.messagesByThread[thId] = [];
  }

  state.activeThreadId = th.id;
  state.widgetView = 'thread';
  state.activeModal = 'none';
  await persistNow();
  notify();

  if (peerEp) {
    await networkHooks?.connectToEndpoint(peerEp);
  }
  const lbl = resolvePoolDisplay(poolId, state.localPetnames, state.selfPoolId);
  pushToast('ok', 'Contact Added', `Ready to chat with ${lbl.primary}.`);
}

export async function connectDeviceWithPoolUri(rawUri: string): Promise<void> {
  const text = rawUri.trim();
  if (!text.includes('pool=')) {
    pushToast('warn', 'Invalid Device Link', 'Paste the link copied from your other device.');
    return;
  }
  const params = extractUrlParams(text);
  const targetPoolId = (params.get('pool') || '').toLowerCase();
  const peerEp = params.get('peer') || '';
  const tok = params.get('tok') || '';

  if (!/^[0-9a-f]{64}$/.test(targetPoolId)) {
    pushToast('warn', 'Invalid Device Link', 'Could not read the account ID in that link.');
    return;
  }
  if (targetPoolId === state.selfPoolId) {
    pushToast('info', 'Same Device Pool', 'This browser is already linked to that account.');
    return;
  }

  pendingOutboundPoolLinkTarget = targetPoolId;
  state.activeModal = 'none';
  notify();

  if (peerEp) {
    await networkHooks?.connectToEndpoint(peerEp);
  }
  networkHooks?.sendPoolLinkRequest(peerEp, targetPoolId, tok);
  pushToast('info', 'Connecting Devices…', 'Exchanging bilateral pool signatures over WebRTC.');
}

export function createNewChannel(rawName: string): void {
  const cleanName = rawName.trim().slice(0, 48);
  if (!cleanName) {
    pushToast('warn', 'Enter a Channel Name', 'Please type a name for your new channel.');
    return;
  }
  const chKey = new Uint8Array(32);
  crypto.getRandomValues(chKey);
  const id = `chan_${randomHex(12)}`;

  const ch: Thread = {
    id,
    kind: 'channel',
    peerPoolId: null,
    channelName: cleanName,
    channelKeyHex: bytesToHex(chKey),
    memberPoolIds: [state.selfPoolId],
    unreadCount: 0,
    hasRemoteLiveCall: false,
    invites: [],
  };
  state.threads.unshift(ch);
  state.messagesByThread[id] = [];
  appendSystemEvent(id, state.selfPoolId, `You created "${cleanName}". Tap Invite to add people.`);
  state.activeThreadId = id;
  state.widgetView = 'thread';
  state.activeModal = 'none';
  void persistNow();
  notify();
}

export function createSingleUseInvite(channelId: string, ttlSeconds: number): ChannelInvite | null {
  const th = state.threads.find((t) => t.id === channelId && t.kind === 'channel');
  if (!th) return null;

  const invSeed = new Uint8Array(32);
  crypto.getRandomValues(invSeed);
  const { seedHex, pubHex } = wasmEd25519KeypairFromSeed(invSeed);

  const inviteId = `inv_${randomHex(6)}`;
  const origin = pickRandomPeerOrigin();
  const ep = state.daemonPeerEndpoint;
  const oobLink = `${origin}/#mode=channel-invite&chan=${encodeURIComponent(th.id)}&id=${inviteId}&sec=${seedHex}&peer=${encodeURIComponent(ep)}`;

  const inv: ChannelInvite = {
    inviteId,
    channelId: th.id,
    channelName: th.channelName || 'Channel',
    invitePubHex: pubHex,
    invitePrivHex: seedHex,
    oobLink,
    createdByPoolId: state.selfPoolId,
    createdAtMs: state.nowMs,
    expiresAtMs: state.nowMs + ttlSeconds * 1000,
    status: 'active',
    validatedByPoolId: null,
    redeemedByPoolId: null,
  };

  th.invites.unshift(inv);
  appendSystemEvent(th.id, state.selfPoolId, 'Created a one-time invite link.');
  void persistNow();
  notify();
  networkHooks?.broadcastChannelState(th);
  return inv;
}

export function revokeChannelInvite(channelId: string, inviteId: string): void {
  const th = state.threads.find((t) => t.id === channelId && t.kind === 'channel');
  if (!th) return;
  const inv = th.invites.find((i) => i.inviteId === inviteId);
  if (!inv || inv.status !== 'active') return;

  inv.status = 'revoked';
  inv.invitePrivHex = null;
  appendSystemEvent(th.id, state.selfPoolId, 'Cancelled an unused invite link.');
  pushToast('info', 'Invite Cancelled', 'That invite link can no longer be used.');
  void persistNow();
  notify();
  networkHooks?.broadcastChannelState(th);
}

export async function redeemChannelInviteLink(rawLink: string): Promise<void> {
  const text = rawLink.trim();
  if (!text.includes('chan=')) {
    pushToast('warn', 'Invalid Invite Link', 'Please paste a valid saymore channel invite link.');
    return;
  }
  const params = extractUrlParams(text);
  const chanId = params.get('chan') || '';
  const invId = params.get('id') || '';
  const secHex = (params.get('sec') || '').toLowerCase();
  const peerEp = params.get('peer') || '';

  if (!chanId || !invId || !/^[0-9a-f]{64}$/.test(secHex)) {
    pushToast('warn', 'Invalid Invite Link', 'Invite link is incomplete.');
    return;
  }

  // Prove possession of one-time secret without transmitting secHex!
  const proofMsg = `saymore-v1-redeem|${chanId}|${invId}|${state.selfPoolId}`;
  const sigHex = wasmEd25519Sign(secHex, proofMsg);
  pendingChannelRedeems.set(chanId, state.nowMs + POOL_LINK_TOKEN_TTL_MS);

  state.activeModal = 'none';
  notify();

  if (peerEp) {
    await networkHooks?.connectToEndpoint(peerEp);
  }
  networkHooks?.sendChannelInviteRedeem(peerEp, chanId, invId, sigHex);
  pushToast('info', 'Joining Channel…', 'Waiting for an online channel member to verify your one-time invite.');
}

export async function processUrlHashActionOnBoot(): Promise<void> {
  const rawHash = window.location.hash || '';
  if (!rawHash || rawHash.length < 3) return;
  const params = extractUrlParams(rawHash);
  const mode = params.get('mode') || '';

  if (mode === 'contact') {
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
    await addContactFromLink(rawHash, '');
  } else if (mode === 'link-pool') {
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
    await connectDeviceWithPoolUri(rawHash);
  } else if (mode === 'channel-invite') {
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
    await redeemChannelInviteLink(rawHash);
  }
}
