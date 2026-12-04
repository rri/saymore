// SPDX-License-Identifier: AGPL-3.0-only
export type SurfaceMode = 'app' | 'bootstrap';
export type WidgetView = 'directory' | 'thread';
export type ThemeSetting = 'system' | 'light' | 'dark';
export type ThreadKind = 'direct' | 'channel';
export type AttachmentKind = 'image' | 'audio' | 'video';
export type InviteStatus = 'active' | 'used' | 'revoked' | 'expired';

export interface LocalKeyring {
  instanceId: string;
  ed25519SeedHex: string;
  ed25519PubHex: string;
  x25519SecHex: string;
  x25519PubHex: string;
  selfPoolId: string;
}

export interface PoolKey {
  keyId: string; // 64-char Ed25519 public key hex
  x25519PubHex: string; // 64-char X25519 public key hex
  label: string;
  isCurrentInstance: boolean;
  verifiedEvents: number;
  lastActiveTs: number;
}

export interface RetiringKey {
  keyId: string;
  omittedAtEpoch: number;
  omittedAtMs: number;
  forgottenAtMs: number;
  verifiedEvents: number;
}

export interface ManifestProposal {
  proposalId: string;
  targetEpoch: number;
  kind: 'rotate' | 'prune';
  omittedKeyId: string;
  replacementKey: PoolKey | null;
  signatures: Record<string, string>; // keyId -> ed25519 sig hex
  requiredQuorum: number;
  createdAtMs: number;
}

export interface IdentityPool {
  poolId: string; // 64-char BLAKE3 genesis ID
  mergedFrom: string[];
  epoch: number;
  activeKeys: PoolKey[];
  retiringKeys: RetiringKey[];
  forgottenKeyIds: string[];
  signatures: Record<string, string>; // keyId -> ed25519 sig over canonical manifest string
  pendingProposal: ManifestProposal | null;
}

export interface ChannelInvite {
  inviteId: string;
  channelId: string;
  channelName: string;
  invitePubHex: string;
  invitePrivHex: string | null; // held only by creator for copying OOB link
  oobLink: string;
  createdByPoolId: string;
  createdAtMs: number;
  expiresAtMs: number;
  status: InviteStatus;
  validatedByPoolId: string | null;
  redeemedByPoolId: string | null;
}

export interface MediaAttachment {
  blobId: string; // 64-char BLAKE3 hex of raw media bytes
  keyHex?: string; // 64-char symmetric ChaCha20-Poly1305 chunk key (sealed inside CHAT_SEALED)
  kind: AttachmentKind;
  name: string;
  mimeType: string;
  sizeBytes: number;
  chunksCount: number;
  url: string;
  durationSec: number | null;
}

export interface Message {
  id: string;
  threadId: string;
  kind: 'chat' | 'system';
  authorPoolId: string;
  signerKeyId: string;
  sigHex: string;
  verifiedAtEpoch: number;
  timestampMs: number;
  text: string;
  attachment: MediaAttachment | null;
}

export interface Thread {
  id: string;
  kind: ThreadKind;
  peerPoolId: string | null;
  channelName: string | null;
  channelKeyHex: string | null; // 64-char symmetric ChaCha20-Poly1305 channel key
  memberPoolIds: string[];
  unreadCount: number;
  hasRemoteLiveCall: boolean;
  invites: ChannelInvite[];
}

export interface LiveParticipant {
  poolId: string;
  instanceId: string;
  isSelf: boolean;
  micOn: boolean;
  camOn: boolean;
  stream: MediaStream | null;
}

export interface ActiveCall {
  callId: string;
  threadId: string;
  startedAtMs: number;
  collapsed: boolean;
  fullscreen: boolean;
  selfMicOn: boolean;
  selfCamOn: boolean;
  participants: LiveParticipant[];
}

export interface IncomingCallBanner {
  callId: string;
  threadId: string;
  callerPoolId: string;
  callerInstanceId: string;
  withVideo: boolean;
}

export interface ToastNotice {
  id: string;
  tone: 'info' | 'ok' | 'warn' | 'reject';
  title: string;
  detail: string;
}

export interface PeerNodeInfo {
  instanceId: string;
  poolId: string;
  signalingEndpoint: string;
  stunEndpoint: string | null;
  connectedWebRtc: boolean;
}

export interface PersistedSnapshot {
  keyring: LocalKeyring;
  pendingRotationKeyring?: LocalKeyring | null;
  pools: Record<string, IdentityPool>;
  localPetnames: Record<string, string>;
  threads: Thread[];
  messagesByThread: Record<string, Message[]>;
  theme: ThemeSetting;
}

export interface AppState {
  ready: boolean;
  surface: SurfaceMode;
  widgetView: WidgetView;
  theme: ThemeSetting;
  nowMs: number;
  keyring: LocalKeyring;
  selfPoolId: string;
  daemonPeerEndpoint: string;
  daemonStunEndpoint: string;
  bundleHashHex: string;
  pools: Record<string, IdentityPool>;
  localPetnames: Record<string, string>;
  threads: Thread[];
  messagesByThread: Record<string, Message[]>;
  activeThreadId: string;
  activeCall: ActiveCall | null;
  incomingCall: IncomingCallBanner | null;
  peers: PeerNodeInfo[];
  activeModal:
    | 'none'
    | 'share-app'
    | 'share-contact'
    | 'link-device'
    | 'self-pool'
    | 'contact-pool'
    | 'new-dialog'
    | 'channel-invites'
    | 'lightbox';
  sharedAppLink: string | null;
  sharedContactLink: string | null;
  poolLinkUri: string | null;
  qrInviteId: string | null;
  lastQrCopiedOk: boolean;
  inspectedPoolId: string | null;
  lightboxUrl: string | null;
  lightboxCaption: string | null;
  recordingMode: 'none' | 'audio' | 'video';
  recordingSeconds: number;
  toasts: ToastNotice[];
}
