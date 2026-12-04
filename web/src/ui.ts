// SPDX-License-Identifier: AGPL-3.0-only
import type { Message, Thread } from './types.ts';
import {
  addContactFromLink,
  approvePendingProposal,
  connectDeviceWithPoolUri,
  createNewChannel,
  createSingleUseInvite,
  dismissToast,
  generateMyContactLink,
  generatePoolLinkUri,
  generateRandomDistributionLink,
  getMostActiveKey,
  initiateKeyTransition,
  notify,
  pushToast,
  redeemChannelInviteLink,
  revokeChannelInvite,
  selectThread,
  sendChatMessage,
  setLocalPetname,
  setSurface,
  setTheme,
  showDirectory,
  state,
} from './state.ts';
import {
  acceptIncomingMeshCall,
  declineIncomingMeshCall,
  endMeshCall,
  startOrJoinMeshCall,
  toggleCallAudioTrack,
  toggleCallVideoTrack,
} from './webrtc.ts';
import {
  formatBytes,
  formatClock,
  formatCountdown,
  renderSigilSvg,
  resolvePoolDisplay,
  shortId,
} from './sigil.ts';
import { renderQrCodeSvg } from './qr.ts';
import { wasmQuorumRequired } from './wasm.ts';
import { attachmentFromFile, startInlineCapture, stopInlineCapture } from './media.ts';

let composerDraft = '';
let newDialogTab: 'contact' | 'create-chan' | 'join-chan' = 'contact';
let activeRecStream: MediaStream | null = null;
let lastRenderedModal = 'none';
let lastRenderedThreadId = '';
let lastRenderedMsgCount = 0;

function clearComposerDom(): void {
  composerDraft = '';
  const el = document.getElementById('composer-input') as HTMLTextAreaElement | null;
  if (el) el.value = '';
}

function esc(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function isSafeMediaUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  return (
    url.startsWith('blob:') ||
    url.startsWith('data:image/') ||
    url.startsWith('data:audio/') ||
    url.startsWith('data:video/')
  );
}

async function tryCopyClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to execCommand fallback
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

async function copyText(text: string, label: string): Promise<void> {
  const ok = await tryCopyClipboard(text);
  if (ok) {
    pushToast('ok', `${label} Copied`, 'Ready to paste into an email or message.');
  } else {
    pushToast('info', label, 'Open Link Details below to select and copy manually.');
  }
}

export function updateLiveTimersInPlace(): void {
  const nodes = document.querySelectorAll<HTMLElement>('[data-countdown-until]');
  for (const el of nodes) {
    const until = Number(el.dataset.countdownUntil || '0');
    el.textContent = formatCountdown(until - state.nowMs);
  }
  const recEl = document.getElementById('rec-timer');
  if (recEl && state.recordingMode !== 'none') {
    const m = String(Math.floor(state.recordingSeconds / 60)).padStart(2, '0');
    const s = String(state.recordingSeconds % 60).padStart(2, '0');
    recEl.textContent = `${m}:${s}`;
  }
}

function renderIncomingBanner(): string {
  if (!state.incomingCall) return '';
  const callerLbl = resolvePoolDisplay(
    state.incomingCall.callerPoolId,
    state.localPetnames,
    state.selfPoolId
  );
  return `
    <div class="incoming-banner">
      <div style="display:flex;align-items:center;gap:10px;font-size:16px;font-weight:600">
        ${renderSigilSvg(state.incomingCall.callerPoolId, 34)}
        <span>${esc(callerLbl.primary)} is ${state.incomingCall.withVideo ? 'video' : 'voice'} calling…</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
        <button class="btn btn-ok" data-action="incoming-answer">Answer Call</button>
        <button class="btn btn-danger" data-action="incoming-decline">Decline</button>
      </div>
    </div>
  `;
}

function renderBootstrapInsideWidget(): string {
  const sampleLink = generateRandomDistributionLink();
  const stunCount = state.peers.filter((p) => Boolean(p.stunEndpoint)).length + 1;
  const ua = navigator.userAgent.toLowerCase();
  const osLabel = ua.includes('mac') ? 'Mac' : ua.includes('win') ? 'Windows' : 'Linux';

  return `
    <div class="boot-inner">
      <div style="text-align:center;margin-bottom:16px">
        <div style="font-size:24px;font-weight:800;color:var(--accent)">saymore</div>
        <div style="font-size:18px;font-weight:700;margin-top:6px">
          You have been invited to connect
        </div>
        <p class="muted" style="margin:8px 0 0;font-size:15.5px">
          Private messages, voice, and video directly with friends and family — no sign-up or central servers.
        </p>
      </div>

      <div style="display:flex;flex-direction:column;gap:10px;margin-top:10px">
        <a class="btn btn-primary" style="min-height:46px;font-size:16px;text-decoration:none" href="/download/saymore-daemon">
          Download saymore for ${osLabel}
        </a>
        <button class="btn" style="min-height:44px;font-size:15.5px" data-action="boot-open-local">
          Open saymore Widget Here
        </button>
      </div>

      <details class="adv-box">
        <summary>Technical &amp; Security Details</summary>
        <div class="adv-body">
          <div>Peer source: <span class="mono">${esc(state.daemonPeerEndpoint)}</span></div>
          <div>Known peers: ${state.peers.length + 1} (${stunCount} peer STUN active)</div>
          <div>Bundle BLAKE3: <span class="mono">${esc((state.bundleHashHex || 'verified').slice(0, 16))}</span></div>
          <div class="mono" style="margin-top:8px;word-break:break-all;font-size:12px">
            $ ./saymore-daemon --bootstrap "${esc(sampleLink)}"
          </div>
        </div>
      </details>
    </div>
  `;
}

function getLastPreview(threadId: string): { text: string; time: string } {
  const list = state.messagesByThread[threadId] || [];
  if (list.length === 0) return { text: 'Tap to send a message', time: '' };
  const last = list[list.length - 1];
  if (last.attachment) {
    const kindWord =
      last.attachment.kind === 'image'
        ? 'Photo'
        : last.attachment.kind === 'audio'
          ? 'Voice message'
          : 'Video';
    return {
      text: last.text ? `${kindWord}: ${last.text}` : `Shared a ${kindWord.toLowerCase()}`,
      time: formatClock(last.timestampMs),
    };
  }
  return { text: last.text, time: formatClock(last.timestampMs) };
}

function renderDirectoryView(): string {
  const selfPool = state.pools[state.selfPoolId];
  const deviceCount = selfPool ? selfPool.activeKeys.length : 1;
  const selfLabel = resolvePoolDisplay(state.selfPoolId, state.localPetnames, state.selfPoolId);
  const connectedCount = state.peers.filter((p) => p.connectedWebRtc).length;

  const individuals = state.threads.filter((t) => t.kind === 'direct');
  const channels = state.threads.filter((t) => t.kind === 'channel');

  const ongoingCallThread = state.activeCall
    ? state.threads.find((t) => t.id === state.activeCall?.threadId)
    : null;

  const returnCallBanner = ongoingCallThread
    ? `
      <div class="active-call-return" data-action="select-thread" data-thread-id="${esc(ongoingCallThread.id)}">
        <span>In Call: ${
          ongoingCallThread.kind === 'channel'
            ? esc(ongoingCallThread.channelName || '')
            : esc(
                resolvePoolDisplay(
                  ongoingCallThread.peerPoolId || '',
                  state.localPetnames,
                  state.selfPoolId
                ).primary
              )
        }</span>
        <span>Return to Call &rarr;</span>
      </div>
    `
    : '';

  const renderDirectItem = (th: Thread): string => {
    const pid = th.peerPoolId || '';
    const lbl = resolvePoolDisplay(pid, state.localPetnames, state.selfPoolId);
    const prev = getLastPreview(th.id);
    const isLive = Boolean(state.activeCall && state.activeCall.threadId === th.id);

    return `
      <button class="dir-row" data-action="select-thread" data-thread-id="${esc(th.id)}">
        <div class="dir-row-main">
          ${renderSigilSvg(pid, 42)}
          <div class="dir-row-text">
            <div style="display:flex;align-items:center;gap:8px">
              <span class="dir-title">${esc(lbl.primary)}</span>
              ${isLive ? '<span class="badge badge-live">In Call</span>' : ''}
            </div>
            <div class="dir-preview">${esc(prev.text)}</div>
          </div>
        </div>
        <div class="dir-row-right">
          <span class="dir-time">${prev.time}</span>
          ${th.unreadCount > 0 ? `<span class="badge-unread">${th.unreadCount}</span>` : ''}
        </div>
      </button>
    `;
  };

  const renderChannelItem = (th: Thread): string => {
    const prev = getLastPreview(th.id);
    const isLive = Boolean(state.activeCall && state.activeCall.threadId === th.id);
    const initial = (th.channelName || 'C')[0].toUpperCase();

    return `
      <button class="dir-row" data-action="select-thread" data-thread-id="${esc(th.id)}">
        <div class="dir-row-main">
          <div class="group-avatar">${esc(initial)}</div>
          <div class="dir-row-text">
            <div style="display:flex;align-items:center;gap:8px">
              <span class="dir-title">${esc(th.channelName || th.id)}</span>
              ${isLive ? '<span class="badge badge-live">In Call</span>' : ''}
            </div>
            <div class="dir-preview">${esc(prev.text)}</div>
          </div>
        </div>
        <div class="dir-row-right">
          <span class="dir-time">${prev.time}</span>
          ${th.unreadCount > 0 ? `<span class="badge-unread">${th.unreadCount}</span>` : ''}
        </div>
      </button>
    `;
  };

  const emptyHint = (msg: string) =>
    `<div class="muted" style="padding:10px 16px 6px;font-size:15px">${msg}</div>`;

  return `
    <header class="dir-hdr">
      <div class="dir-top-row">
        <button class="self-id-btn" data-action="open-self-pool" title="Open My Account &amp; Devices">
          ${renderSigilSvg(state.selfPoolId, 38)}
          <div style="min-width:0">
            <div style="font-size:17px;font-weight:700">${esc(selfLabel.primary)}</div>
            <div class="muted" style="font-size:13.5px">
              <span class="online-dot"></span>${connectedCount > 0 ? `${connectedCount} peer${connectedCount === 1 ? '' : 's'} online` : 'Ready'} · ${deviceCount} device${deviceCount === 1 ? '' : 's'}
            </div>
          </div>
        </button>
        <button class="btn btn-compact" data-action="open-self-pool">My Account</button>
      </div>
      <div class="dir-action-row">
        <button class="btn btn-soft" data-action="share-app-link">Share App</button>
        <button class="btn btn-primary" data-action="open-new-dialog">+ New Chat</button>
      </div>
    </header>
    ${renderIncomingBanner()}
    ${returnCallBanner}
    <div class="dir-lists">
      <div class="section-hdr">People</div>
      ${
        individuals.length > 0
          ? individuals.map(renderDirectItem).join('')
          : emptyHint('No conversations yet. Tap "+ New Chat" to add a friend or open "My Account" to share your contact link.')
      }

      <div class="section-hdr">Channels</div>
      ${
        channels.length > 0
          ? channels.map(renderChannelItem).join('')
          : emptyHint('No channels yet. Tap "+ New Chat" to start a private channel or paste an invite link.')
      }
    </div>
  `;
}

function renderCallStrip(activeThread: Thread): string {
  const call = state.activeCall;
  if (!call || call.threadId !== activeThread.id) return '';

  const tilesHtml = call.participants
    .map((p, idx) => {
      const lbl = resolvePoolDisplay(p.poolId, state.localPetnames, state.selfPoolId);
      const hasVideo = Boolean(p.stream && p.stream.getVideoTracks().length > 0 && p.camOn);
      return `
        <div class="call-tile">
          ${
            hasVideo
              ? `<video data-call-tile-idx="${idx}" autoplay ${p.isSelf ? 'muted' : ''} playsinline></video>`
              : renderSigilSvg(p.poolId, 36)
          }
          ${
            !p.isSelf && p.stream
              ? `<audio data-call-audio-idx="${idx}" autoplay></audio>`
              : ''
          }
          <div class="call-tile-footer">
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
              ${esc(p.isSelf ? 'You' : lbl.primary)}
            </span>
            <span>${p.micOn ? '' : 'Muted'}</span>
          </div>
        </div>
      `;
    })
    .join('');

  return `
    <div class="call-strip ${call.collapsed ? 'collapsed' : ''} ${call.fullscreen ? 'fullscreen' : ''}">
      ${call.collapsed ? '' : `<div class="call-grid">${tilesHtml}</div>`}
      <div class="call-strip-controls">
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <button class="btn btn-compact ${call.selfMicOn ? '' : 'btn-danger'}" data-action="call-toggle-mic">
            ${call.selfMicOn ? 'Mute' : 'Unmute'}
          </button>
          <button class="btn btn-compact ${call.selfCamOn ? 'btn-soft' : ''}" data-action="call-toggle-cam">
            ${call.selfCamOn ? 'Camera On' : 'Camera Off'}
          </button>
          <button class="btn btn-compact" data-action="call-toggle-collapse">
            ${call.collapsed ? 'Show Video' : 'Hide Video'}
          </button>
          <button class="btn btn-compact" data-action="call-toggle-fullscreen">
            ${call.fullscreen ? 'Smaller' : 'Larger'}
          </button>
        </div>
        <button class="btn btn-compact btn-danger" data-action="call-leave">End Call</button>
      </div>
    </div>
  `;
}

function renderMessageRow(m: Message): string {
  if (m.kind === 'system') {
    return `
      <div class="msg-sys">
        <span>${esc(m.text)}</span>
        <span style="flex-shrink:0">${formatClock(m.timestampMs)}</span>
      </div>
    `;
  }

  const lbl = resolvePoolDisplay(m.authorPoolId, state.localPetnames, state.selfPoolId);
  const displayAuthor = m.authorPoolId === state.selfPoolId ? 'You' : lbl.primary;

  let attHtml = '';
  if (m.attachment && isSafeMediaUrl(m.attachment.url)) {
    const a = m.attachment;
    if (a.kind === 'image') {
      attHtml = `
        <div class="att-box">
          <img class="att-img" src="${esc(a.url)}" alt="${esc(a.name)}" data-action="open-lightbox" data-url="${esc(a.url)}" data-caption="${esc(a.name)}" />
          <div class="att-caption" style="margin-top:6px;margin-bottom:0">
            <span>Tap photo to enlarge</span>
            <span>${formatBytes(a.sizeBytes)}</span>
          </div>
        </div>
      `;
    } else if (a.kind === 'audio') {
      attHtml = `
        <div class="att-box">
          <div class="att-caption">
            <span>Voice message</span>
            <span>${a.durationSec ? `${a.durationSec} sec` : formatBytes(a.sizeBytes)}</span>
          </div>
          <audio controls preload="metadata" src="${esc(a.url)}"></audio>
        </div>
      `;
    } else if (a.kind === 'video') {
      attHtml = `
        <div class="att-box">
          <video controls preload="metadata" src="${esc(a.url)}"></video>
        </div>
      `;
    }
  }

  return `
    <div class="msg-row">
      <div style="padding-top:3px;cursor:pointer" data-action="inspect-pool" data-pool-id="${esc(m.authorPoolId)}">
        ${renderSigilSvg(m.authorPoolId, 36)}
      </div>
      <div class="msg-body">
        <div class="msg-meta">
          <button class="msg-author" data-action="inspect-pool" data-pool-id="${esc(m.authorPoolId)}">
            ${esc(displayAuthor)}
          </button>
          <span class="msg-time">${formatClock(m.timestampMs)}</span>
        </div>
        ${m.text ? `<div class="msg-text">${esc(m.text)}</div>` : ''}
        ${attHtml}
      </div>
    </div>
  `;
}

function renderThreadView(): string {
  const th = state.threads.find((t) => t.id === state.activeThreadId);
  if (!th) return renderDirectoryView();

  const msgs = state.messagesByThread[th.id] || [];
  const inThisCall = Boolean(state.activeCall && state.activeCall.threadId === th.id);
  const unreadTotal = state.threads
    .filter((t) => t.id !== th.id)
    .reduce((sum, t) => sum + t.unreadCount, 0);

  let titleHtml = '';
  let rightHtml = '';

  if (th.kind === 'direct' && th.peerPoolId) {
    const pid = th.peerPoolId;
    const lbl = resolvePoolDisplay(pid, state.localPetnames, state.selfPoolId);
    titleHtml = `
      <button class="pane-title-btn" data-action="inspect-pool" data-pool-id="${esc(pid)}">
        ${renderSigilSvg(pid, 32)}
        <div style="min-width:0">
          <div class="pane-title">${esc(lbl.primary)}</div>
          ${lbl.hasLocalPetname ? '' : '<div class="pane-sub">Tap to set nickname</div>'}
        </div>
      </button>
    `;
    rightHtml = inThisCall
      ? ''
      : `
        <button class="btn btn-compact" data-action="start-audio-call">Voice</button>
        <button class="btn btn-compact btn-primary" data-action="start-video-call">Video</button>
      `;
  } else {
    titleHtml = `
      <div style="min-width:0;padding-left:2px">
        <div class="pane-title">${esc(th.channelName || th.id)}</div>
        <div class="muted" style="font-size:13px">${th.memberPoolIds.length} member${th.memberPoolIds.length === 1 ? '' : 's'}</div>
      </div>
    `;
    rightHtml = `
      <button class="btn btn-compact" data-action="open-channel-invites">Invite</button>
      ${
        inThisCall
          ? ''
          : `<button class="btn btn-compact btn-primary" data-action="start-video-call">Call</button>`
      }
    `;
  }

  const hideStreamForFullscreen = Boolean(
    state.activeCall && state.activeCall.threadId === th.id && state.activeCall.fullscreen
  );

  const recBarHtml =
    state.recordingMode !== 'none'
      ? `
        <div class="rec-bar">
          <div style="display:flex;align-items:center;gap:10px">
            <span class="badge badge-live">Recording</span>
            <strong id="rec-timer" style="font-size:15px">00:${String(state.recordingSeconds).padStart(2, '0')}</strong>
            ${
              state.recordingMode === 'video'
                ? '<video id="rec-live-video" class="rec-preview-video" autoplay muted playsinline></video>'
                : ''
            }
          </div>
          <div style="display:flex;gap:6px">
            <button class="btn btn-compact" data-action="rec-cancel">Cancel</button>
            <button class="btn btn-compact btn-primary" data-action="rec-finish">Send Clip</button>
          </div>
        </div>
      `
      : '';

  return `
    <header class="pane-hdr">
      <div class="pane-hdr-left">
        <button class="btn btn-compact" data-action="back-directory">
          &larr; Back${unreadTotal > 0 ? ` (${unreadTotal})` : ''}
        </button>
        ${titleHtml}
      </div>
      <div class="pane-hdr-right">${rightHtml}</div>
    </header>
    ${renderIncomingBanner()}
    ${renderCallStrip(th)}
    ${
      hideStreamForFullscreen
        ? ''
        : `<section id="msg-stream" class="stream">${
            msgs.length > 0
              ? msgs.map(renderMessageRow).join('')
              : '<div class="muted" style="padding:20px 16px;text-align:center">Send a message, photo, voice note, or start a call above.</div>'
          }</section>`
    }
    ${recBarHtml}
    <footer class="composer-wrap">
      <div class="composer-top">
        <textarea id="composer-input" rows="1" placeholder="Write a message…">${esc(composerDraft)}</textarea>
        <button class="btn btn-primary" style="min-height:42px;padding:0 16px" data-action="send-msg">Send</button>
      </div>
      <div class="composer-tools">
        <button class="btn btn-compact" data-action="attach-file">Attach Photo/File</button>
        <button class="btn btn-compact" data-action="rec-start-audio">Voice Note</button>
        <button class="btn btn-compact" data-action="rec-start-video">Video Clip</button>
      </div>
    </footer>
  `;
}

function renderInWidgetSheets(): string {
  if (state.activeModal === 'none') return '';

  if (state.activeModal === 'share-app' && state.sharedAppLink) {
    const link = state.sharedAppLink;
    return `
      <div class="backdrop js-backdrop">
        <div class="modal" role="dialog" aria-label="Share saymore">
          <div class="modal-hdr">
            <span class="modal-title">Share saymore</span>
            <button class="btn btn-compact" data-action="close-modal">Done</button>
          </div>

          <div class="qr-card">
            <span class="badge ${state.lastQrCopiedOk ? 'badge-live' : ''}">
              ${state.lastQrCopiedOk ? '&#10003; Link copied to clipboard' : 'Scan QR or tap Copy below'}
            </span>
            ${renderQrCodeSvg(link, 212)}
            <div class="muted" style="text-align:center;font-size:14.5px">
              Scan with a phone camera, or paste the copied link into an email or text message.
            </div>
          </div>

          <div class="field-row" style="margin-top:12px">
            <button class="btn btn-primary" style="flex:1;min-height:44px" data-action="copy-shared-app-link">
              Copy Link Again
            </button>
            <button class="btn" style="min-height:44px" data-action="share-app-link">
              New Peer Link
            </button>
          </div>

          <details class="adv-box">
            <summary>Link Details</summary>
            <div class="adv-body mono" style="word-break:break-all;font-size:12px">
              ${esc(link)}
            </div>
          </details>
        </div>
      </div>
    `;
  }

  if (state.activeModal === 'share-contact' && state.sharedContactLink) {
    const link = state.sharedContactLink;
    return `
      <div class="backdrop js-backdrop">
        <div class="modal" role="dialog" aria-label="My Contact Link">
          <div class="modal-hdr">
            <div style="display:flex;align-items:center;gap:8px">
              <button class="btn btn-compact" data-action="open-self-pool">&larr; Back</button>
              <span class="modal-title">My Contact Link</span>
            </div>
            <button class="btn btn-compact" data-action="close-modal">Done</button>
          </div>

          <div class="qr-card">
            <span class="badge ${state.lastQrCopiedOk ? 'badge-live' : ''}">
              ${state.lastQrCopiedOk ? '&#10003; Link copied to clipboard' : 'Scan QR or tap Copy below'}
            </span>
            ${renderQrCodeSvg(link, 212)}
            <div class="muted" style="text-align:center;font-size:14.5px">
              Share this with a friend by email, text, or camera scan so they can message you directly.
            </div>
          </div>

          <button class="btn btn-primary" style="width:100%;min-height:44px;margin-top:12px" data-action="copy-contact-link">
            Copy Contact Link Again
          </button>

          <details class="adv-box">
            <summary>Technical Contact URI</summary>
            <div class="adv-body mono" style="word-break:break-all;font-size:12px">
              ${esc(link)}
            </div>
          </details>
        </div>
      </div>
    `;
  }

  if (state.activeModal === 'link-device' && state.poolLinkUri) {
    const uri = state.poolLinkUri;
    return `
      <div class="backdrop js-backdrop">
        <div class="modal" role="dialog" aria-label="Link Another Device">
          <div class="modal-hdr">
            <div style="display:flex;align-items:center;gap:8px">
              <button class="btn btn-compact" data-action="open-self-pool">&larr; Back</button>
              <span class="modal-title">Link Another Device</span>
            </div>
            <button class="btn btn-compact" data-action="close-modal">Done</button>
          </div>

          <div class="qr-card">
            <span class="badge ${state.lastQrCopiedOk ? 'badge-live' : ''}">
              ${state.lastQrCopiedOk ? '&#10003; Link copied to clipboard' : 'Scan QR or tap Copy below'}
            </span>
            ${renderQrCodeSvg(uri, 212)}
            <div class="muted" style="text-align:center;font-size:14.5px">
              Scan from saymore on your other phone or computer, or paste the copied link there to unite both devices.
            </div>
          </div>

          <div class="field-row" style="margin-top:12px">
            <button class="btn btn-primary" style="flex:1;min-height:44px" data-action="copy-pool-link-uri">
              Copy Link Again
            </button>
            <button class="btn" style="min-height:44px" data-action="open-link-device">
              New Code
            </button>
          </div>

          <div class="modal-sec">
            <label class="field-label" for="pool-link-input">Have a link from your other device?</label>
            <div class="field-row">
              <input id="pool-link-input" class="input" placeholder="Paste device link here…" />
              <button class="btn btn-soft" data-action="merge-pool-token">Connect</button>
            </div>
          </div>

          <details class="adv-box">
            <summary>Technical Link Details</summary>
            <div class="adv-body mono" style="word-break:break-all;font-size:12px">
              ${esc(uri)}
            </div>
          </details>
        </div>
      </div>
    `;
  }

  if (state.activeModal === 'lightbox' && isSafeMediaUrl(state.lightboxUrl)) {
    return `
      <div class="backdrop js-backdrop">
        <div class="modal" role="dialog" aria-label="Photo Preview">
          <div class="modal-hdr">
            <span class="modal-title">${esc(state.lightboxCaption || 'Photo')}</span>
            <button class="btn btn-compact" data-action="close-modal">Done</button>
          </div>
          <img src="${esc(state.lightboxUrl)}" alt="Full size preview" style="width:100%;border-radius:10px" />
        </div>
      </div>
    `;
  }

  if (state.activeModal === 'self-pool') {
    const pool = state.pools[state.selfPoolId];
    if (!pool) return '';
    const reqQ = wasmQuorumRequired(pool.activeKeys.length);
    const mostActive = getMostActiveKey(pool);
    const selfPetname = state.localPetnames[state.selfPoolId] || '';

    const propHtml = pool.pendingProposal
      ? `
        <div class="card-row" style="border-color:var(--accent);background:var(--accent-soft)">
          <div>
            <strong>Confirm device change</strong>
            <div class="muted" style="font-size:14px">
              ${Object.keys(pool.pendingProposal.signatures).length} of ${pool.pendingProposal.requiredQuorum} devices confirmed
            </div>
          </div>
          <button class="btn btn-compact btn-primary" data-action="approve-proposal">Approve</button>
        </div>
      `
      : '';

    const deviceRows = pool.activeKeys
      .map(
        (k, idx) => `
          <div class="card-row">
            <div>
              <div style="font-weight:600">${esc(k.label || `Device #${idx + 1}`)}</div>
              <div class="muted" style="font-size:13.5px">
                ${k.isCurrentInstance ? 'Active right now' : 'Synced with your account'}
              </div>
            </div>
            ${
              pool.activeKeys.length > 1 && !k.isCurrentInstance
                ? `<button class="btn btn-compact btn-danger" data-action="pool-prune-key" data-key-id="${esc(k.keyId)}">Remove</button>`
                : ''
            }
          </div>
        `
      )
      .join('');

    return `
      <div class="backdrop js-backdrop">
        <div class="modal" role="dialog" aria-label="My Account and Devices">
          <div class="modal-hdr">
            <span class="modal-title">My Account &amp; Devices</span>
            <button class="btn btn-compact" data-action="close-modal">Done</button>
          </div>

          <button class="btn btn-primary" style="width:100%;min-height:44px" data-action="open-share-contact">
            Share My Contact Link (QR &amp; Copy)
          </button>

          <div class="modal-sec">
            <label class="field-label" for="self-petname-input">My Display Label (on my devices)</label>
            <div class="field-row">
              <input id="self-petname-input" class="input" placeholder="Me" value="${esc(selfPetname)}" />
              <button class="btn" data-action="save-self-petname">Save</button>
            </div>
          </div>

          ${propHtml}

          <div class="modal-sec">
            <div style="font-size:16px;font-weight:700">My Linked Devices (${pool.activeKeys.length})</div>
            ${deviceRows}

            <button class="btn btn-soft" style="width:100%;min-height:44px;margin-top:12px" data-action="open-link-device">
              + Link Another Device (QR &amp; Copy Link)
            </button>
          </div>

          <div class="modal-sec">
            <div style="display:flex;align-items:center;justify-content:space-between">
              <span style="font-weight:600">Appearance</span>
              <button class="btn btn-compact" data-action="cycle-theme">
                Theme: ${state.theme === 'system' ? 'Auto (System)' : state.theme === 'light' ? 'Light' : 'Dark'}
              </button>
            </div>
          </div>

          <details class="adv-box">
            <summary>Advanced Security &amp; Key Details</summary>
            <div class="adv-body">
              <div>Identity Pool ID: <span class="mono">${esc(shortId(pool.poolId))}</span> (Epoch ${pool.epoch})</div>
              <div>This Browser Key: <span class="mono">${esc(shortId(state.keyring.ed25519PubHex))}</span></div>
              <div>Approval rule: ${reqQ} of ${pool.activeKeys.length} devices required (max 3)</div>
              <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">
                <button class="btn btn-compact" data-action="pool-rotate-key" data-key-id="${esc(state.keyring.ed25519PubHex)}">
                  Rotate This Browser's Security Key
                </button>
                <a class="btn btn-compact" style="text-decoration:none" href="/download/saymore-daemon">
                  Download Standalone Peer App
                </a>
              </div>
              ${
                pool.retiringKeys.length > 0
                  ? `<div style="margin-top:10px">
                      <strong>Phasing out (${pool.retiringKeys.length}):</strong>
                      ${pool.retiringKeys
                        .map(
                          (rk) =>
                            `<div>Old key <span class="mono">${esc(shortId(rk.keyId))}</span> forgotten in <span data-countdown-until="${rk.forgottenAtMs}">${formatCountdown(rk.forgottenAtMs - state.nowMs)}</span></div>`
                        )
                        .join('')}
                    </div>`
                  : ''
              }
              <div style="margin-top:8px">
                Most-active tie-breaker key: <span class="mono">${esc(mostActive ? shortId(mostActive.keyId) : 'n/a')}</span> (${mostActive?.verifiedEvents || 0} events)
              </div>
            </div>
          </details>
        </div>
      </div>
    `;
  }

  if (state.activeModal === 'contact-pool' && state.inspectedPoolId) {
    const pid = state.inspectedPoolId;
    const pool = state.pools[pid];
    const currentAlias = state.localPetnames[pid] || '';
    const lbl = resolvePoolDisplay(pid, state.localPetnames, state.selfPoolId);

    return `
      <div class="backdrop js-backdrop">
        <div class="modal" role="dialog" aria-label="Contact Details">
          <div class="modal-hdr">
            <div style="display:flex;align-items:center;gap:10px">
              ${renderSigilSvg(pid, 34)}
              <span class="modal-title">${esc(lbl.primary)}</span>
            </div>
            <button class="btn btn-compact" data-action="close-modal">Done</button>
          </div>

          <label class="field-label" for="contact-petname-input">Nickname</label>
          <div class="muted" style="font-size:14px">
            Choose any name that helps you recognize this person. It is saved privately on your devices.
          </div>
          <div class="field-row">
            <input id="contact-petname-input" class="input" placeholder="e.g. Alice, Mom, Dr. Patel…" value="${esc(currentAlias)}" />
            <button class="btn btn-primary" data-action="save-contact-petname" data-pool-id="${esc(pid)}">Save</button>
          </div>
          ${
            currentAlias
              ? `<button class="btn btn-compact btn-danger" style="margin-top:8px" data-action="clear-contact-petname" data-pool-id="${esc(pid)}">Remove Nickname</button>`
              : ''
          }

          ${
            pool
              ? `
                <details class="adv-box">
                  <summary>Security &amp; Device Details</summary>
                  <div class="adv-body">
                    <div>Identity Pool ID: <span class="mono" style="word-break:break-all">${esc(pid)}</span></div>
                    <div style="margin-top:6px">Verified active keys: ${pool.activeKeys.length} · Manifest epoch: ${pool.epoch}</div>
                    ${
                      pool.forgottenKeyIds.length > 0
                        ? `<div style="margin-top:4px">Forgotten old keys ignored: ${pool.forgottenKeyIds.length}</div>`
                        : ''
                    }
                  </div>
                </details>
              `
              : ''
          }
        </div>
      </div>
    `;
  }

  if (state.activeModal === 'new-dialog') {
    return `
      <div class="backdrop js-backdrop">
        <div class="modal" role="dialog" aria-label="Start a Conversation">
          <div class="modal-hdr">
            <span class="modal-title">Start a Conversation</span>
            <button class="btn btn-compact" data-action="close-modal">Done</button>
          </div>

          <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:6px;margin-bottom:14px">
            <button class="btn btn-compact ${newDialogTab === 'contact' ? 'btn-primary' : ''}" data-action="new-tab" data-tab="contact">
              Add Person
            </button>
            <button class="btn btn-compact ${newDialogTab === 'create-chan' ? 'btn-primary' : ''}" data-action="new-tab" data-tab="create-chan">
              New Channel
            </button>
            <button class="btn btn-compact ${newDialogTab === 'join-chan' ? 'btn-primary' : ''}" data-action="new-tab" data-tab="join-chan">
              Use Invite
            </button>
          </div>

          ${
            newDialogTab === 'contact'
              ? `
                <div class="field-col">
                  <label class="field-label" for="oob-petname-input">Friend's Nickname (optional)</label>
                  <input id="oob-petname-input" class="input" placeholder="e.g. Sarah" />
                  <label class="field-label" for="oob-uri-input" style="margin-top:6px">Their Contact Link</label>
                  <input id="oob-uri-input" class="input" placeholder="Paste contact link here…" />
                  <button class="btn btn-primary" style="min-height:44px;margin-top:6px" data-action="submit-add-contact">
                    Add &amp; Open Chat
                  </button>
                </div>
              `
              : newDialogTab === 'create-chan'
                ? `
                  <div class="field-col">
                    <label class="field-label" for="new-chan-name">Channel Name</label>
                    <input id="new-chan-name" class="input" placeholder="e.g. Family &amp; Friends, Book Club" />
                    <button class="btn btn-primary" style="min-height:44px;margin-top:4px" data-action="submit-create-chan">
                      Create Private Channel
                    </button>
                  </div>
                `
                : `
                  <div class="field-col">
                    <label class="field-label" for="join-invite-link">Paste One-Time Invite Link</label>
                    <input id="join-invite-link" class="input" placeholder="Paste one-time invite link here…" />
                    <button class="btn btn-primary" style="min-height:44px;margin-top:4px" data-action="submit-join-chan">
                      Join Channel
                    </button>
                  </div>
                `
          }
        </div>
      </div>
    `;
  }

  if (state.activeModal === 'channel-invites') {
    const th = state.threads.find((t) => t.id === state.activeThreadId && t.kind === 'channel');
    if (!th) return '';

    const activeInvites = th.invites.filter((i) => i.status === 'active');
    const pastInvites = th.invites.filter((i) => i.status !== 'active');

    const activeRows =
      activeInvites.length === 0
        ? `<div class="muted" style="margin-top:8px">No open invite links right now.</div>`
        : activeInvites
            .map((inv) => {
              const creator = resolvePoolDisplay(
                inv.createdByPoolId,
                state.localPetnames,
                state.selfPoolId
              );
              const showQr = Boolean(inv.oobLink && state.qrInviteId === inv.inviteId);
              return `
                <div class="card-row" style="flex-direction:column;align-items:stretch">
                  <div style="display:flex;justify-content:space-between">
                    <strong>Created by ${esc(inv.createdByPoolId === state.selfPoolId ? 'You' : creator.primary)}</strong>
                    <span class="muted" style="font-size:13.5px">
                      <span data-countdown-until="${inv.expiresAtMs}">${formatCountdown(inv.expiresAtMs - state.nowMs)}</span> left
                    </span>
                  </div>
                  ${
                    showQr
                      ? `<div class="qr-card" style="margin-top:8px;padding:10px">${renderQrCodeSvg(inv.oobLink, 184)}</div>`
                      : ''
                  }
                  <div style="display:flex;gap:8px;margin-top:8px">
                    ${
                      inv.oobLink
                        ? `<button class="btn btn-compact" style="flex:1" data-action="copy-invite-link" data-link="${esc(inv.oobLink)}">Copy Link</button>
                           <button class="btn btn-compact" data-action="toggle-invite-qr" data-invite-id="${esc(inv.inviteId)}">${showQr ? 'Hide QR' : 'QR Code'}</button>`
                        : ''
                    }
                    <button class="btn btn-compact btn-danger" data-action="revoke-invite" data-invite-id="${esc(inv.inviteId)}">
                      Cancel Invite
                    </button>
                  </div>
                </div>
              `;
            })
            .join('');

    return `
      <div class="backdrop js-backdrop">
        <div class="modal" role="dialog" aria-label="Channel Invites">
          <div class="modal-hdr">
            <span class="modal-title">Invite to ${esc(th.channelName || '')}</span>
            <button class="btn btn-compact" data-action="close-modal">Done</button>
          </div>
          <div class="muted" style="font-size:14.5px">
            Each invite link works for one person and can be cancelled by any member before it is used.
          </div>
          <div class="field-col" style="margin-top:12px">
            <select id="invite-ttl-select" class="input">
              <option value="900">Link expires in 15 minutes</option>
              <option value="3600">Link expires in 1 hour</option>
              <option value="86400" selected>Link expires in 1 day</option>
              <option value="604800">Link expires in 7 days</option>
            </select>
            <button class="btn btn-primary" style="min-height:44px" data-action="create-chan-invite">
              Create &amp; Copy Invite Link
            </button>
          </div>

          <div class="modal-sec">
            <div style="font-size:16px;font-weight:700">Open Invite Links (${activeInvites.length})</div>
            ${activeRows}
          </div>

          ${
            pastInvites.length > 0
              ? `
                <details class="adv-box">
                  <summary>Used &amp; Cancelled Invites (${pastInvites.length})</summary>
                  <div class="adv-body">
                    ${pastInvites
                      .map(
                        (inv) => `
                          <div style="margin-top:6px">
                            Invite <span class="mono">${esc(inv.inviteId)}</span> · ${esc(inv.status)}
                          </div>
                        `
                      )
                      .join('')}
                  </div>
                </details>
              `
              : ''
          }
        </div>
      </div>
    `;
  }

  return '';
}

function renderToasts(): string {
  if (state.toasts.length === 0) return '';
  return `
    <div class="toast-stack">
      ${state.toasts
        .map(
          (t) => `
            <div class="toast ${t.tone}" data-action="dismiss-toast" data-toast-id="${esc(t.id)}">
              <div style="font-weight:700">${esc(t.title)}</div>
              <div class="muted" style="font-size:13.5px;margin-top:2px">${esc(t.detail)}</div>
            </div>
          `
        )
        .join('')}
    </div>
  `;
}

export function renderApp(): void {
  const root = document.getElementById('app');
  if (!root || !state.ready) return;

  // Snapshot active form controls, focus, open <details>, and scroll offsets so background
  // notifications or timer updates never wipe half-typed modal text or collapse panels!
  const prevComposer = document.getElementById('composer-input') as HTMLTextAreaElement | null;
  if (prevComposer) composerDraft = prevComposer.value;

  const activeEl = document.activeElement as HTMLElement | null;
  const focusedId = activeEl && root.contains(activeEl) ? activeEl.id : '';
  const savedControls = new Map<
    string,
    { value: string; selStart: number | null; selEnd: number | null }
  >();
  if (state.activeModal === lastRenderedModal) {
    const controls = root.querySelectorAll<
      HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
    >('input[id], textarea[id], select[id]');
    for (const el of controls) {
      if (el.id === 'composer-input') continue;
      const selStart = 'selectionStart' in el ? el.selectionStart : null;
      const selEnd = 'selectionEnd' in el ? el.selectionEnd : null;
      savedControls.set(el.id, { value: el.value, selStart, selEnd });
    }
  }

  const openDetailsSummaries = new Set<string>();
  for (const det of root.querySelectorAll<HTMLDetailsElement>('details[open]')) {
    const sum = det.querySelector('summary')?.textContent?.trim();
    if (sum) openDetailsSummaries.add(sum);
  }

  const prevDirScroll = root.querySelector('.dir-lists')?.scrollTop ?? 0;
  const prevModalScroll =
    state.activeModal === lastRenderedModal
      ? (root.querySelector('.modal')?.scrollTop ?? 0)
      : 0;
  const prevStream = document.getElementById('msg-stream');
  const prevStreamScroll = prevStream ? prevStream.scrollTop : 0;
  const wasNearBottom = prevStream
    ? prevStream.scrollHeight - prevStream.scrollTop - prevStream.clientHeight < 64
    : true;
  const curMsgCount = (state.messagesByThread[state.activeThreadId] || []).length;

  const innerWidget =
    state.surface === 'bootstrap'
      ? renderBootstrapInsideWidget()
      : state.widgetView === 'directory'
        ? renderDirectoryView()
        : renderThreadView();

  root.innerHTML = `
    <div class="widget-frame">
      ${innerWidget}
      ${renderInWidgetSheets()}
      ${renderToasts()}
    </div>
  `;

  lastRenderedModal = state.activeModal;

  // Restore saved modal input values & open <details>
  for (const [id, snap] of savedControls.entries()) {
    const nextEl = document.getElementById(id) as
      | HTMLInputElement
      | HTMLTextAreaElement
      | HTMLSelectElement
      | null;
    if (nextEl) {
      nextEl.value = snap.value;
    }
  }
  for (const det of root.querySelectorAll<HTMLDetailsElement>('details')) {
    const sum = det.querySelector('summary')?.textContent?.trim();
    if (sum && openDetailsSummaries.has(sum)) {
      det.open = true;
    }
  }

  // Bind live MediaStreams to video/audio elements
  const recVid = document.getElementById('rec-live-video') as HTMLVideoElement | null;
  if (recVid && activeRecStream) recVid.srcObject = activeRecStream;

  if (state.activeCall) {
    state.activeCall.participants.forEach((p, idx) => {
      if (!p.stream) return;
      const vid = root.querySelector<HTMLVideoElement>(`[data-call-tile-idx="${idx}"]`);
      if (vid && vid.srcObject !== p.stream) vid.srcObject = p.stream;
      const aud = root.querySelector<HTMLAudioElement>(`[data-call-audio-idx="${idx}"]`);
      if (aud && aud.srcObject !== p.stream) aud.srcObject = p.stream;
    });
  }

  const nextDir = root.querySelector('.dir-lists');
  if (nextDir) nextDir.scrollTop = prevDirScroll;
  const nextModal = root.querySelector('.modal');
  if (nextModal && prevModalScroll > 0) nextModal.scrollTop = prevModalScroll;

  const streamEl = document.getElementById('msg-stream');
  if (streamEl) {
    const threadSwitched = state.activeThreadId !== lastRenderedThreadId;
    const msgAdded = curMsgCount > lastRenderedMsgCount;
    if (threadSwitched || msgAdded || wasNearBottom) {
      streamEl.scrollTop = streamEl.scrollHeight;
    } else {
      streamEl.scrollTop = prevStreamScroll;
    }
  }
  lastRenderedThreadId = state.activeThreadId;
  lastRenderedMsgCount = curMsgCount;

  if (focusedId) {
    const nextFocus = document.getElementById(focusedId) as
      | HTMLInputElement
      | HTMLTextAreaElement
      | null;
    if (nextFocus) {
      nextFocus.focus();
      const snap = savedControls.get(focusedId);
      if (focusedId === 'composer-input') {
        nextFocus.selectionStart = nextFocus.value.length;
      } else if (snap && snap.selStart !== null && 'setSelectionRange' in nextFocus) {
        try {
          nextFocus.setSelectionRange(snap.selStart, snap.selEnd ?? snap.selStart);
        } catch {
          // Ignore non-text input types
        }
      }
    }
  }
}

export function bindGlobalEvents(): void {
  const root = document.getElementById('app');
  const fileInput = document.getElementById('hidden-file-input') as HTMLInputElement | null;
  if (!root) return;

  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && state.activeModal !== 'none') {
      state.activeModal = 'none';
      notify();
    }
  });

  root.addEventListener('input', (ev) => {
    const target = ev.target as HTMLElement;
    if (target && target.id === 'composer-input') {
      composerDraft = (target as HTMLTextAreaElement).value;
    }
  });

  root.addEventListener('keydown', (ev) => {
    const target = ev.target as HTMLElement;
    if (!target || ev.key !== 'Enter') return;
    if (target.id === 'composer-input' && !ev.shiftKey) {
      ev.preventDefault();
      const text = (target as HTMLTextAreaElement).value;
      clearComposerDom();
      sendChatMessage(state.activeThreadId, text, null);
    } else if (target.id === 'self-petname-input') {
      ev.preventDefault();
      root.querySelector<HTMLElement>('[data-action="save-self-petname"]')?.click();
    } else if (target.id === 'contact-petname-input') {
      ev.preventDefault();
      root.querySelector<HTMLElement>('[data-action="save-contact-petname"]')?.click();
    } else if (target.id === 'oob-uri-input' || target.id === 'oob-petname-input') {
      ev.preventDefault();
      root.querySelector<HTMLElement>('[data-action="submit-add-contact"]')?.click();
    } else if (target.id === 'new-chan-name') {
      ev.preventDefault();
      root.querySelector<HTMLElement>('[data-action="submit-create-chan"]')?.click();
    } else if (target.id === 'join-invite-link') {
      ev.preventDefault();
      root.querySelector<HTMLElement>('[data-action="submit-join-chan"]')?.click();
    } else if (target.id === 'pool-link-input') {
      ev.preventDefault();
      root.querySelector<HTMLElement>('[data-action="merge-pool-token"]')?.click();
    }
  });

  root.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    document.getElementById('msg-stream')?.classList.add('dragover');
  });
  root.addEventListener('dragleave', () => {
    document.getElementById('msg-stream')?.classList.remove('dragover');
  });
  root.addEventListener('drop', async (ev) => {
    ev.preventDefault();
    document.getElementById('msg-stream')?.classList.remove('dragover');
    const file = ev.dataTransfer?.files?.[0];
    if (file && state.surface === 'app' && state.activeThreadId) {
      try {
        state.widgetView = 'thread';
        const att = await attachmentFromFile(file);
        const text = composerDraft;
        clearComposerDom();
        sendChatMessage(state.activeThreadId, text, att);
      } catch (err) {
        pushToast('warn', 'Could Not Attach File', (err as Error).message);
      }
    }
  });

  window.addEventListener('paste', async (ev) => {
    if (state.surface !== 'app' || state.widgetView !== 'thread' || !state.activeThreadId) return;
    const files = ev.clipboardData?.files;
    if (files && files.length > 0) {
      ev.preventDefault();
      try {
        const att = await attachmentFromFile(files[0]);
        const text = composerDraft;
        clearComposerDom();
        sendChatMessage(state.activeThreadId, text, att);
      } catch (err) {
        pushToast('warn', 'Could Not Paste File', (err as Error).message);
      }
    }
  });

  if (fileInput) {
    fileInput.addEventListener('change', async () => {
      const file = fileInput.files?.[0];
      if (file && state.activeThreadId) {
        try {
          const att = await attachmentFromFile(file);
          const text = composerDraft;
          clearComposerDom();
          sendChatMessage(state.activeThreadId, text, att);
        } catch (err) {
          pushToast('warn', 'Could Not Attach File', (err as Error).message);
        }
        fileInput.value = '';
      }
    });
  }

  root.addEventListener('click', async (ev) => {
    const targetEl = ev.target as HTMLElement;
    // Clicking directly on the dark backdrop outside a sheet closes the sheet cleanly
    if (targetEl.classList.contains('js-backdrop')) {
      state.activeModal = 'none';
      notify();
      return;
    }

    const btn = targetEl.closest<HTMLElement>('[data-action]');
    if (!btn) return;
    const action = btn.dataset.action;

    switch (action) {
      case 'boot-open-local':
        setSurface('app');
        break;
      case 'cycle-theme': {
        const order: Array<'system' | 'light' | 'dark'> = ['system', 'light', 'dark'];
        setTheme(order[(order.indexOf(state.theme) + 1) % order.length]);
        break;
      }
      case 'select-thread':
        if (btn.dataset.threadId) selectThread(btn.dataset.threadId);
        break;
      case 'back-directory':
        showDirectory();
        break;
      case 'share-app-link': {
        const link = generateRandomDistributionLink();
        state.sharedAppLink = link;
        state.activeModal = 'share-app';
        state.lastQrCopiedOk = await tryCopyClipboard(link);
        notify();
        break;
      }
      case 'copy-shared-app-link':
        if (state.sharedAppLink) {
          state.lastQrCopiedOk = await tryCopyClipboard(state.sharedAppLink);
          notify();
          await copyText(state.sharedAppLink, 'App Link');
        }
        break;
      case 'open-share-contact': {
        const link = generateMyContactLink();
        state.sharedContactLink = link;
        state.activeModal = 'share-contact';
        state.lastQrCopiedOk = await tryCopyClipboard(link);
        notify();
        break;
      }
      case 'copy-contact-link':
        if (state.sharedContactLink) {
          state.lastQrCopiedOk = await tryCopyClipboard(state.sharedContactLink);
          notify();
          await copyText(state.sharedContactLink, 'My Contact Link');
        }
        break;
      case 'open-link-device': {
        const uri = generatePoolLinkUri();
        state.poolLinkUri = uri;
        state.activeModal = 'link-device';
        state.lastQrCopiedOk = await tryCopyClipboard(uri);
        notify();
        break;
      }
      case 'copy-pool-link-uri':
        if (state.poolLinkUri) {
          state.lastQrCopiedOk = await tryCopyClipboard(state.poolLinkUri);
          notify();
          await copyText(state.poolLinkUri, 'Device Link');
        }
        break;
      case 'merge-pool-token': {
        const tok = (document.getElementById('pool-link-input') as HTMLInputElement | null)?.value || '';
        await connectDeviceWithPoolUri(tok);
        break;
      }
      case 'open-self-pool':
        state.activeModal = 'self-pool';
        notify();
        break;
      case 'inspect-pool':
        if (btn.dataset.poolId) {
          if (btn.dataset.poolId === state.selfPoolId) {
            state.activeModal = 'self-pool';
          } else {
            state.inspectedPoolId = btn.dataset.poolId;
            state.activeModal = 'contact-pool';
          }
          notify();
        }
        break;
      case 'open-new-dialog':
        state.activeModal = 'new-dialog';
        notify();
        break;
      case 'new-tab':
        if (
          btn.dataset.tab === 'contact' ||
          btn.dataset.tab === 'create-chan' ||
          btn.dataset.tab === 'join-chan'
        ) {
          newDialogTab = btn.dataset.tab;
          notify();
        }
        break;
      case 'submit-add-contact': {
        const uri = (document.getElementById('oob-uri-input') as HTMLInputElement | null)?.value || '';
        const pet = (document.getElementById('oob-petname-input') as HTMLInputElement | null)?.value || '';
        await addContactFromLink(uri, pet);
        break;
      }
      case 'submit-create-chan': {
        const name = (document.getElementById('new-chan-name') as HTMLInputElement | null)?.value || '';
        createNewChannel(name);
        break;
      }
      case 'submit-join-chan': {
        const link = (document.getElementById('join-invite-link') as HTMLInputElement | null)?.value || '';
        await redeemChannelInviteLink(link);
        break;
      }
      case 'open-channel-invites':
        state.activeModal = 'channel-invites';
        notify();
        break;
      case 'create-chan-invite': {
        const sel = document.getElementById('invite-ttl-select') as HTMLSelectElement | null;
        const inv = createSingleUseInvite(state.activeThreadId, Number(sel?.value || '86400'));
        if (inv) {
          state.qrInviteId = inv.inviteId;
          notify();
          await copyText(inv.oobLink, 'Channel Invite Link');
        }
        break;
      }
      case 'toggle-invite-qr':
        if (btn.dataset.inviteId) {
          state.qrInviteId = state.qrInviteId === btn.dataset.inviteId ? null : btn.dataset.inviteId;
          notify();
        }
        break;
      case 'copy-invite-link':
        if (btn.dataset.link) await copyText(btn.dataset.link, 'Invite Link');
        break;
      case 'revoke-invite':
        if (btn.dataset.inviteId) revokeChannelInvite(state.activeThreadId, btn.dataset.inviteId);
        break;
      case 'close-modal':
        state.activeModal = 'none';
        notify();
        break;
      case 'open-lightbox':
        state.lightboxUrl = btn.dataset.url || null;
        state.lightboxCaption = btn.dataset.caption || null;
        state.activeModal = 'lightbox';
        notify();
        break;
      case 'save-self-petname': {
        const val = (document.getElementById('self-petname-input') as HTMLInputElement | null)?.value || '';
        setLocalPetname(state.selfPoolId, val);
        break;
      }
      case 'save-contact-petname': {
        const pid = btn.dataset.poolId;
        const val = (document.getElementById('contact-petname-input') as HTMLInputElement | null)?.value || '';
        if (pid) {
          setLocalPetname(pid, val);
          state.activeModal = 'none';
          notify();
        }
        break;
      }
      case 'clear-contact-petname': {
        const pid = btn.dataset.poolId;
        if (pid) {
          setLocalPetname(pid, '');
          state.activeModal = 'none';
          notify();
        }
        break;
      }
      case 'pool-rotate-key':
        if (btn.dataset.keyId) initiateKeyTransition('rotate', btn.dataset.keyId);
        break;
      case 'pool-prune-key':
        if (btn.dataset.keyId) initiateKeyTransition('prune', btn.dataset.keyId);
        break;
      case 'approve-proposal':
        approvePendingProposal();
        break;
      case 'attach-file':
        fileInput?.click();
        break;
      case 'send-msg': {
        const curEl = document.getElementById('composer-input') as HTMLTextAreaElement | null;
        const text = curEl ? curEl.value : composerDraft;
        clearComposerDom();
        sendChatMessage(state.activeThreadId, text, null);
        break;
      }
      case 'rec-start-audio':
        if (state.recordingMode !== 'none') break;
        state.recordingMode = 'audio';
        state.recordingSeconds = 0;
        activeRecStream = await startInlineCapture('audio');
        notify();
        break;
      case 'rec-start-video':
        if (state.recordingMode !== 'none') break;
        state.recordingMode = 'video';
        state.recordingSeconds = 0;
        activeRecStream = await startInlineCapture('video');
        notify();
        break;
      case 'rec-cancel':
        if (state.recordingMode !== 'none') {
          await stopInlineCapture(state.recordingMode, true);
          activeRecStream = null;
          state.recordingMode = 'none';
          notify();
        }
        break;
      case 'rec-finish':
        if (state.recordingMode !== 'none') {
          const att = await stopInlineCapture(state.recordingMode, false);
          activeRecStream = null;
          state.recordingMode = 'none';
          if (att) {
            const text = composerDraft;
            clearComposerDom();
            sendChatMessage(state.activeThreadId, text, att);
          } else {
            notify();
          }
        }
        break;
      case 'start-audio-call':
        await startOrJoinMeshCall(state.activeThreadId, false);
        break;
      case 'start-video-call':
        await startOrJoinMeshCall(state.activeThreadId, true);
        break;
      case 'call-toggle-mic':
        if (state.activeCall) {
          state.activeCall.selfMicOn = !state.activeCall.selfMicOn;
          const selfP = state.activeCall.participants.find((p) => p.isSelf);
          if (selfP) selfP.micOn = state.activeCall.selfMicOn;
          toggleCallAudioTrack(state.activeCall.selfMicOn);
          notify();
        }
        break;
      case 'call-toggle-cam':
        if (state.activeCall) {
          state.activeCall.selfCamOn = !state.activeCall.selfCamOn;
          const selfP = state.activeCall.participants.find((p) => p.isSelf);
          if (selfP) selfP.camOn = state.activeCall.selfCamOn;
          toggleCallVideoTrack(state.activeCall.selfCamOn);
          notify();
        }
        break;
      case 'call-toggle-collapse':
        if (state.activeCall) {
          state.activeCall.collapsed = !state.activeCall.collapsed;
          if (state.activeCall.collapsed) state.activeCall.fullscreen = false;
          notify();
        }
        break;
      case 'call-toggle-fullscreen':
        if (state.activeCall) {
          state.activeCall.fullscreen = !state.activeCall.fullscreen;
          if (state.activeCall.fullscreen) state.activeCall.collapsed = false;
          notify();
        }
        break;
      case 'call-leave':
        endMeshCall();
        break;
      case 'incoming-answer':
        await acceptIncomingMeshCall();
        break;
      case 'incoming-decline':
        declineIncomingMeshCall();
        break;
      case 'dismiss-toast':
        if (btn.dataset.toastId) dismissToast(btn.dataset.toastId);
        break;
    }
  });
}
