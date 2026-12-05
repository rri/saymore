// SPDX-License-Identifier: AGPL-3.0-only
// The interface: plain DOM rendering of `app`, with event delegation on data-action.

import * as A from './app.ts';
import { app } from './app.ts';
import { fetchOpen, openFetch } from './fetchui.ts';
import { newRecoveryCode } from './keys.ts';
import { renderQrCodeSvg } from './qr.ts';
import { renderSigilSvg } from './sigil.ts';
import { type Invite, decodeMessage, hex, unhex } from './wire.ts';

type Modal =
  | { t: 'invite'; link?: string; note?: string }
  | { t: 'paste' }
  | { t: 'accept'; inv: Invite }
  | { t: 'reply'; link: string; name: string }
  | { t: 'pair'; inv: Invite }
  | { t: 'channel' }
  | { t: 'info'; conv: string }
  | { t: 'devices' }
  | { t: 'recovery'; code: string; next?: 'link'; replacing: boolean }
  | { t: 'pin' }
  | { t: 'resolve' }
  | { t: 'hubs'; why?: string }
  | { t: 'settings' };

const ui = {
  conv: null as string | null,
  modal: null as Modal | null,
  busy: false,
  onboarding: 'welcome' as 'welcome' | 'create' | 'join',
  autoUnlocking: false,
  updateReady: null as null | (() => void),
  updateInfo: '',
  showList: true,
};

const root = (): HTMLElement => document.getElementById('app')!;
const esc = (s: string): string => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const time = (ts: number): string => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const day = (ts: number): string => new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' });
/// ISO date (§10.1): 2026-12-04, in local time.
const isoDay = (ts: number): string => {
  const d = new Date(ts);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
};
const sigil = (pool: string, px = 36): string => renderSigilSvg(pool, px);
const qr = (text: string): string => {
  try {
    return renderQrCodeSvg(text, 220);
  } catch {
    return '<p class="muted small">Too long for a QR code; copy the link instead.</p>';
  }
};

// The brand marks (web/brand/), inline so they take no extra request; ids are prefixed per use.
const ICON = (id: string, px: number): string =>
  `<svg class="brand-icon" width="${px}" height="${px}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="${id}a" x1="10" y1="10" x2="54" y2="54" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#7c3aed"/><stop offset="0.5" stop-color="#2563eb"/><stop offset="1" stop-color="#0891b2"/></linearGradient><linearGradient id="${id}b" x1="54" y1="10" x2="10" y2="54" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#e11d48"/><stop offset="0.5" stop-color="#f97316"/><stop offset="1" stop-color="#eab308"/></linearGradient></defs><path d="M12 12 L52 52" stroke="url(#${id}a)" stroke-width="7" stroke-linecap="round"/><path d="M52 12 L12 52" stroke="url(#${id}b)" stroke-width="7" stroke-linecap="round"/><path d="M32 21 L34.6 29.4 L43 32 L34.6 34.6 L32 43 L29.4 34.6 L21 32 L29.4 29.4 Z" fill="#facc15" stroke="#f97316" stroke-width="1.2" stroke-linejoin="round"/><circle cx="6" cy="6" r="2.4" fill="#7c3aed"/><circle cx="58" cy="58" r="2.4" fill="#0891b2"/><circle cx="58" cy="6" r="2.4" fill="#e11d48"/><circle cx="6" cy="58" r="2.4" fill="#eab308"/></svg>`;
const WORDMARK = (id: string, px: number): string =>
  `<svg class="brand-word" width="${px}" height="${Math.round((px * 24) / 58)}" viewBox="0 0 58 24" role="img" aria-label="saymore"><defs><linearGradient id="${id}w" x1="0" y1="0" x2="58" y2="0" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#7c3aed"/><stop offset="0.55" stop-color="#2563eb"/><stop offset="1" stop-color="#0891b2"/></linearGradient></defs><g fill="none" stroke="url(#${id}w)" stroke-width="2.2" stroke-linecap="butt" stroke-linejoin="bevel"><path d="M4.3 8 L10.7 20 M10.7 8 L4.3 20"/><path d="M1.5 8 H6.5 M8.5 8 H13.5 M1.5 20 H6.5 M8.5 20 H13.5"/><path d="M18.2 8 L21.5 19.6 L24.8 8"/><path d="M15.5 8 H20.5 M22.5 8 H27.5"/><path d="M33 7 V20 M33 13.2 C34.4 9.8 36.8 8.5 40.5 8.7"/><path d="M29.5 8 H34.1 M29.5 20 H37.5"/><path d="M49 4 V17.3 C49 19.3 50.1 20 52 20 H55.5 M44.5 8 H54.5"/></g><circle cx="56.5" cy="4" r="1.3" fill="#e11d48"/></svg>`;

const RELEASES = 'releases/latest';

export const isIos = (): boolean => /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
export const isStandalone = (): boolean =>
  matchMedia('(display-mode: standalone)').matches || (navigator as unknown as { standalone?: boolean }).standalone === true;

export function setUpdate(apply: () => void, info: string): void {
  ui.updateReady = apply;
  ui.updateInfo = info;
  render();
}

// ---- rendering ----------------------------------------------------------------------------

export function render(): void {
  const r = root();
  const focused = document.activeElement as HTMLInputElement | HTMLTextAreaElement | null;
  const keep = focused?.id ? { id: focused.id, value: focused.value, start: focused.selectionStart, end: focused.selectionEnd } : null;
  // Typed-in values survive re-rendering (read-only fields are regenerated).
  const typed = new Map<string, string | boolean>();
  for (const el of r.querySelectorAll<HTMLInputElement>('input[id], textarea[id], input[name]')) {
    if (el.readOnly) continue;
    if (el.type === 'checkbox') typed.set(`${el.name}=${el.value}`, el.checked);
    else typed.set(el.id, el.value);
  }
  r.innerHTML = view() + modal() + notices();
  for (const el of r.querySelectorAll<HTMLInputElement>('input[id], textarea[id], input[name]')) {
    if (el.readOnly) continue;
    const v = el.type === 'checkbox' ? typed.get(`${el.name}=${el.value}`) : typed.get(el.id);
    if (typeof v === 'boolean') el.checked = v;
    else if (typeof v === 'string' && el.type !== 'file') el.value = v;
  }
  if (keep) {
    const el = document.getElementById(keep.id) as HTMLInputElement | null;
    if (el) {
      el.focus();
      try {
        el.setSelectionRange(keep.start, keep.end);
      } catch {
        /* not a text input */
      }
    }
  }
  const list = document.getElementById('messages');
  if (list) list.scrollTop = list.scrollHeight;
  attachMedia();
  const unread = [...app.convs.values()].reduce((n, c) => n + c.unread, 0);
  document.title = unread ? `(${unread}) saymore` : 'saymore';
}

function view(): string {
  if (!app.ready) return '<main class="center"><p class="muted">Opening…</p></main>';
  if (app.storageError) return center('Storage unavailable', `<p>${esc(app.storageError)}</p><p>saymore keeps your identity in this browser’s storage. Close other saymore tabs, check that this isn’t a private window, and reload.</p>`);
  const wiped = localStorage.getItem('saymore-wiped');
  if (wiped && !app.identity) {
    return center('This device was reset', `<p>${esc(wiped)}</p><button data-action="dismiss-wiped" class="primary">OK</button>`);
  }
  if (isIos() && !isStandalone()) return iosGate();
  if (!app.identity) return onboarding();
  if (A.isLocked()) {
    if (A.hasPin()) return lockScreen();
    autoUnlock();
    return '<main class="center"><p class="muted">Opening…</p></main>';
  }
  if (!app.identity.pool) return joining();
  return main();
}

/// Without a PIN, the key opens without asking (D37).
function autoUnlock(): void {
  if (ui.autoUnlocking) return;
  ui.autoUnlocking = true;
  void A.unlockApp('')
    .then(afterUnlock)
    .catch((e) => A.notify((e as Error).message, 'error'))
    .finally(() => {
      ui.autoUnlocking = false;
      render();
    });
}

const center = (title: string, body: string): string => `<main class="center"><section class="card narrow"><h1>${title}</h1>${body}</section></main>`;

function iosGate(): string {
  const link = location.href.includes('#') ? location.href : '';
  return center(
    'Add saymore to your Home Screen',
    `<p>On iPhone and iPad, saymore keeps your identity only when it runs from your Home Screen. Safari erases websites’ data after a week without use.</p>
     <ol><li>Tap <b>Share</b> <span aria-hidden="true">↑</span> in Safari’s toolbar.</li><li>Choose <b>Add to Home Screen</b>.</li><li>Open saymore from your Home Screen.</li></ol>
     ${link ? `<p>You opened a link. Copy it now, then paste it into saymore once it’s open:</p><button data-action="copy" data-text="${esc(link)}">Copy the link</button>` : ''}`,
  );
}

function onboarding(): string {
  const pending = app.pendingLink;
  if (ui.onboarding === 'welcome') {
    return `<main class="center"><section class="card narrow welcome">
       <div class="brand">${ICON('wi', 96)}${WORDMARK('ww', 168)}</div>
       <p class="tagline">/ stay connected with family and friends /</p>
       ${pending ? '<p class="note">You were invited. First, set up saymore on this device.</p>' : ''}
       <div class="stack center-buttons"><button class="primary" data-action="onb" data-step="create">I’m new — set me up</button>
       <button data-action="onb" data-step="join">I already use saymore on another device</button></div></section></main>`;
  }
  const joining = ui.onboarding === 'join';
  return center(
    'Set up this device',
    `<label>Display name<input id="dname" autocomplete="name"></label>
     <label>Choose a PIN (optional, minimum 6 digits)<input id="pin1" type="password" inputmode="numeric" autocomplete="new-password"></label>
     <label>Re-enter your PIN for confirmation<input id="pin2" type="password" inputmode="numeric" autocomplete="new-password"></label>
     <div class="center-buttons"><button data-action="onb" data-step="welcome">Back</button>
     <button class="primary" data-action="${joining ? 'join-setup' : 'create-setup'}" ${ui.busy ? 'disabled' : ''}>Continue</button></div>`,
  );
}

/// A new device that has its key but hasn't joined an identity yet (D33).
function joining(): string {
  if (fetchOpen()) return '<main class="center"></main>';
  return center(
    'Link this device',
    `<p>On your other device, open <b>Settings → Devices → Link a new device</b>.</p>
     <div class="center-buttons"><button class="primary" data-action="scan">Scan its code</button></div>`,
  );
}

function lockScreen(): string {
  return center(
    'saymore is locked',
    `<label>PIN<input id="pin" type="password" inputmode="numeric" autocomplete="current-password" autofocus></label><div class="center-buttons"><button class="primary" data-action="unlock-pin" ${ui.busy ? 'disabled' : ''}>Unlock</button></div>`,
  );
}

function main(): string {
  const status = A.ownStatus();
  let banner = '';
  if (status === 'joining') banner = `<div class="banner">Waiting for your other device to approve this one… Keep saymore open on both.</div>`;
  if (status === 'suspended')
    banner = `<div class="banner danger">One of your devices suspended this device. If that wasn’t you, contest it within 7 days. <button data-action="contest">Contest</button></div>`;
  const st = A.myState();
  if (st?.suspensions.some((s) => s.contested)) banner += `<div class="banner danger">Your devices disagree about a suspension. Settle it with your recovery code. <button data-action="modal" data-m="resolve">Settle</button></div>`;
  for (const [h, p] of app.proposals) banner += `<div class="banner">${esc(A.describeOp(p.op))}? <button data-action="approve" data-h="${h}">Approve</button> <button class="link" data-action="reject" data-h="${h}">Ignore</button></div>`;
  if (ui.updateReady) banner += `<div class="banner">A new version of saymore is ready (${esc(ui.updateInfo)}). <button data-action="update">Update</button></div>`;
  for (const [conv, c] of app.incomingCalls)
    banner += `<div class="banner ok">${esc(A.memberName(c.from))} is calling in “${esc(A.convTitle(app.convs.get(conv)!))}”. <button data-action="join-call" data-conv="${conv}" data-video="${c.video === false ? '0' : '1'}">Join</button> <button class="link" data-action="dismiss-call" data-conv="${conv}">Dismiss</button></div>`;
  const convOpen = ui.conv && app.convs.has(ui.conv);
  return `<div class="shell ${convOpen ? 'has-conv' : ''}">${sidebar()}<main class="pane">${banner}${convOpen ? conversation(app.convs.get(ui.conv!)!) : empty()}</main>${app.call ? callView() : ''}</div>`;
}

function sidebar(): string {
  const convs = [...app.convs.values()].filter((c) => c.id !== A.selfConvId()).sort((a, b) => b.last - a.last);
  const items = convs
    .map((c) => {
      const online = A.convOnline(c);
      const left = c.left.includes(A.myPool());
      const ico = c.kind === 1 ? sigil(c.peer!, 34) : `<span class="chan-ico">#</span>`;
      return `<button class="conv-item ${ui.conv === c.id ? 'active' : ''}" data-action="open" data-conv="${c.id}">${ico}<span class="ci-text"><span class="ci-title">${esc(A.convTitle(c))}</span><span class="ci-sub">${left ? 'You left' : online ? 'Online' : 'Offline: no hub online'}</span></span>${c.unread ? `<span class="badge">${c.unread}</span>` : ''}<span class="dot ${online ? 'on' : ''}"></span></button>`;
    })
    .join('');
  return `<aside class="side">
    <header class="me">${sigil(A.myPool(), 32)}<span class="grow"><b>${esc(app.profile.name || 'You')}</b></span>
      <button class="icon" title="Settings" data-action="modal" data-m="settings" aria-label="Settings">⚙</button></header>
    <div class="side-actions"><button class="primary" data-action="modal" data-m="invite">Invite someone</button>
      <button data-action="modal" data-m="channel" ${app.contacts.size < 2 ? 'disabled title="A channel needs at least two contacts"' : ''}>New channel</button>
      <button data-action="modal" data-m="paste">Paste a link</button></div>
    <nav class="convs">${items || '<p class="muted small pad">No conversations yet.</p>'}</nav></aside>`;
}

function empty(): string {
  const any = app.convs.size > (app.convs.has(A.selfConvId()) ? 1 : 0);
  if (any) return '<section class="empty"><h2>Pick a conversation</h2></section>';
  return `<section class="empty"><h2>Start by inviting someone</h2><div class="center-buttons"><button class="primary" data-action="modal" data-m="invite">Invite someone</button></div></section>`;
}

function statusMark(m: A.Msg): string {
  const map = { pending: ['○', 'Waiting for a hub'], hub: ['✓', 'On a hub'], delivered: ['✓✓', 'Delivered'], read: ['✓✓', 'Read'], received: ['', ''] };
  const [s, t] = map[m.status];
  return s ? `<span class="st st-${m.status}" title="${t}">${s}</span>` : '';
}

function conversation(c: A.Conv): string {
  const online = A.convOnline(c);
  const hubs = A.convHubs(c);
  const left = c.left.includes(A.myPool());
  const msgs = (app.msgs.get(c.id) ?? []).filter(A.isVisible);
  let lastDay = '';
  const rows = msgs
    .map((m) => {
      const d = decodeMessage(m.bytes);
      const mine = m.pool === A.myPool();
      const dd = day(m.ts);
      const sep = dd !== lastDay ? `<div class="day">${dd}</div>` : '';
      lastDay = dd;
      let body = '';
      const ct = d.content;
      if (ct.t === 'text') body = `<p>${esc(ct.text).replace(/\n/g, '<br>')}</p>`;
      else if (ct.t === 'attachment') body = attachment(c.id, ct.hash, ct.mime, ct.name, ct.size);
      else if (ct.t === 'leave') return `${sep}<div class="event">${esc(A.memberName(m.pool))} left the channel.</div>`;
      else if (ct.t === 'private-invite') {
        let inv: Invite | null = null;
        try {
          inv = A.inspectInvite(ct.invite);
        } catch {
          /* expired */
        }
        const forMe = inv && hex(inv.bound) === A.myPool();
        body = mine
          ? '<p class="muted">You offered a private chat.</p>'
          : forMe
            ? `<p>${esc(A.memberName(m.pool))} invited you to a private chat.</p><button data-action="accept-private" data-msg="${m.id}">Accept</button>`
            : `<p class="muted">${esc(A.memberName(m.pool))} offered someone a private chat.</p>`;
      }
      const who = c.kind === 2 && !mine ? `<span class="who">${esc(A.memberName(m.pool))}</span>` : '';
      return `${sep}<div class="msg ${mine ? 'mine' : ''}">${who}${body}<span class="meta">${time(m.ts)} ${mine ? statusMark(m) : ''}</span></div>`;
    })
    .join('');
  void A.markRead(c.id);
  const via = online ? `Online via ${hubs.map((h) => (A.ownTickets().some((t) => hex(t.hub) === h.key) ? 'your hub' : 'their hub')).join(', ')}` : 'Offline: no hub online. Messages wait here and go out when one comes online.';
  return `<section class="conv">
    <header class="conv-head"><button class="icon back" data-action="back" aria-label="Back">‹</button>${c.kind === 1 ? sigil(c.peer!, 34) : '<span class="chan-ico">#</span>'}
      <span class="grow"><b>${esc(A.convTitle(c))}</b><span class="muted small">${esc(via)}</span></span>
      <button class="icon" title="Voice call" data-action="call" data-video="0" ${online && !left ? '' : 'disabled'} aria-label="Voice call">☎</button>
      <button class="icon" title="Video call" data-action="call" data-video="1" ${online && !left ? '' : 'disabled'} aria-label="Video call">▶</button>
      <button class="icon" title="Details" data-action="modal" data-m="info" data-conv="${c.id}" aria-label="Details">ℹ</button></header>
    <div id="messages" class="messages">${rows || '<p class="muted center-text">No messages yet.</p>'}</div>
    ${left ? '<p class="muted pad">You left this channel.</p>' : `<form class="composer" data-action="send"><button type="button" class="icon" data-action="attach" title="Attach a file" aria-label="Attach a file">+</button>
      <textarea id="compose" rows="1" placeholder="Message" aria-label="Message"></textarea><button class="primary" type="submit">Send</button>
      <input type="file" id="file" hidden></form>`}</section>`;
}

function attachment(conv: string, hash: Uint8Array, mime: string, name: string, size: number): string {
  const key = hex(hash);
  const url = app.blobUrls.get(key);
  const tr = app.transfers.get(key);
  const progress = tr ? `<progress value="${tr.done}" max="${tr.total}"></progress>` : '';
  if (url && mime.startsWith('image/')) return `<img class="att" src="${url}" alt="${esc(name)}">`;
  if (url && mime.startsWith('video/')) return `<video class="att" src="${url}" controls></video>`;
  if (url && mime.startsWith('audio/')) return `<audio src="${url}" controls></audio>`;
  if (url) return `<a class="file" href="${url}" download="${esc(name)}">${esc(name)}</a>`;
  return `<button class="file" data-action="fetch" data-conv="${conv}" data-hash="${key}" data-mime="${esc(mime)}">${esc(name)} <span class="muted small">(${(size / 1e6).toFixed(1)} MB)</span></button>${progress}`;
}

function callView(): string {
  const call = app.call!;
  const vids = [...call.remote.keys()].map((id) => `<video autoplay playsinline data-stream="${id}"></video>`).join('');
  return `<div class="call"><div class="videos"><video autoplay playsinline muted data-stream="local" class="self"></video>${vids || '<p class="muted">Waiting for others to join…</p>'}</div>
    <div class="call-bar"><span>${call.participants.length} in call${call.direct ? ' \u00b7 direct' : ' \u00b7 via hub'}</span><button class="danger" data-action="hangup">Hang up</button></div></div>`;
}

function attachMedia(): void {
  const call = app.call;
  if (!call) return;
  for (const v of document.querySelectorAll<HTMLVideoElement>('video[data-stream]')) {
    const id = v.dataset.stream!;
    const s = id === 'local' ? call.local : call.remote.get(id);
    if (s && v.srcObject !== s) v.srcObject = s;
  }
}

function notices(): string {
  return `<div class="toasts" role="status" aria-live="polite">${app.notices.map((n) => `<div class="toast ${n.kind}">${esc(n.text)}</div>`).join('')}</div>`;
}

// ---- modals -------------------------------------------------------------------------------

function modal(): string {
  const m = ui.modal;
  if (!m) return '';
  const wrap = (title: string, body: string): string =>
    `<div class="overlay" data-action="close-modal-bg"><div class="modal" role="dialog" aria-label="${title}"><header><h2>${title}</h2><button class="icon" data-action="close-modal" aria-label="Close">×</button></header>${body}</div></div>`;
  const back = '<button data-action="modal" data-m="settings">Back</button>';
  switch (m.t) {
    case 'invite':
      if (!m.link)
        return wrap(
          'Invite someone',
          `<p>Who is this for? Only you see this note; it becomes their name in your contacts.</p><label>Note<input id="note" placeholder="e.g. Mom"></label>
           ${A.ownTickets().length ? '' : '<p class="note">You have no hub, so they’ll need one: their app will give them a reply to send back to you.</p>'}
           <button class="primary" data-action="make-invite" ${ui.busy ? 'disabled' : ''}>Create invite link</button>`,
        );
      return wrap(
        'Invite link',
        `<p>Send this link through email or any messenger. It works once and expires in 7 days.</p><textarea readonly rows="4" id="invlink">${esc(m.link)}</textarea>
         <div class="row"><button class="primary" data-action="copy" data-text="${esc(m.link)}">Copy</button>${'share' in navigator ? `<button data-action="share" data-text="${esc(m.link)}">Share…</button>` : ''}</div><div class="qr">${qr(m.link)}</div>`,
      );
    case 'paste':
      return wrap('Paste a link', `<p>Paste an invite, a reply, or a hub pairing link.</p><textarea id="pasted" rows="4"></textarea><button class="primary" data-action="use-pasted">Open</button>`);
    case 'accept':
      return wrap(
        'You’ve been invited',
        `<div class="who-card">${sigil(hex(m.inv.pool), 48)}<p>Someone invited you to talk on saymore. What do you want to call them? Only you see this name.</p></div>
         <label>Name<input id="cname" placeholder="e.g. Alice"></label><button class="primary" data-action="accept-invite" ${ui.busy ? 'disabled' : ''}>Add contact</button>`,
      );
    case 'reply':
      return wrap(
        'Send this reply back',
        `<p>${esc(m.name || 'They')} don’t have a hub, so send them this reply through the same channel. When they open it, you’re connected.</p><textarea readonly rows="4">${esc(m.link)}</textarea>
         <div class="row"><button class="primary" data-action="copy" data-text="${esc(m.link)}">Copy</button>${'share' in navigator ? `<button data-action="share" data-text="${esc(m.link)}">Share…</button>` : ''}</div><div class="qr">${qr(m.link)}</div>`,
      );
    case 'pair':
      return wrap(
        'Add this hub?',
        `<p>This adds the hub at <b>${esc(m.inv.tickets[0]?.rec.addrs.join(', ') ?? '')}</b> (port ${m.inv.tickets[0]?.rec.port}) to your identity. It will carry your conversations and hold messages while your devices are offline.</p>
         <button class="primary" data-action="pair" ${ui.busy ? 'disabled' : ''}>Add hub</button>`,
      );
    case 'channel': {
      const opts = [...app.contacts.values()].map((c) => `<label class="check"><input type="checkbox" name="member" value="${c.pool}"> ${sigil(c.pool, 22)} ${esc(c.name)}</label>`).join('');
      return wrap(
        'New channel',
        `<p>A channel’s members are fixed when you create it. People can leave, but nobody can be added later.</p><div class="checks">${opts}</div>
         <label>Name (only you see it)<input id="chname"></label><button class="primary" data-action="make-channel" ${ui.busy ? 'disabled' : ''}>Create channel</button>`,
      );
    }
    case 'info': {
      const c = app.convs.get(m.conv)!;
      const rr = `<label class="check"><input type="checkbox" data-action="toggle-rr" ${c.readReceipts ? 'checked' : ''}> Send read receipts here</label>`;
      if (c.kind === 1) {
        const ct = app.contacts.get(c.peer!);
        return wrap(
          'Contact',
          `<div class="who-card">${sigil(c.peer!, 48)}<p class="mono small">${c.peer!.slice(0, 16)}…</p></div><label>Name<input id="rename" value="${esc(ct?.name ?? '')}"></label><button data-action="rename">Save name</button>${rr}`,
        );
      }
      const members = c.members
        .map(
          (p) =>
            `<li>${sigil(p, 22)} ${esc(A.memberName(p))}${c.left.includes(p) ? ' <span class="muted small">(left)</span>' : ''}${p !== A.myPool() && !app.contacts.has(p) && !c.left.includes(p) ? ` <button class="link" data-action="private" data-pool="${p}">Start private chat</button>` : ''}</li>`,
        )
        .join('');
      return wrap(
        'Channel',
        `<label>Name (only you see it)<input id="rename" value="${esc(c.name ?? '')}"></label><button data-action="rename">Save name</button><h3>Members</h3><ul class="members">${members}</ul>${rr}
         ${c.left.includes(A.myPool()) ? '' : '<button class="danger" data-action="leave">Leave channel</button>'}`,
      );
    }
    case 'settings': {
      const f = app.fetchSettings;
      const weeks = ([[1, '1 week'], [2, '2 weeks'], [4, '4 weeks'], [0, 'Everything']] as const)
        .map(([v, l]) => `<option value="${v}" ${f.weeks === v ? 'selected' : ''}>${l}</option>`)
        .join('');
      return wrap(
        'Settings',
        `<div class="identity"><span class="muted small">Identity metadata:</span><div class="who-card">${sigil(A.myPool(), 48)}<code class="hash">${A.myPool()}</code></div></div>
         <label>Display name<input id="dname" value="${esc(app.profile.name)}"></label>
         <div class="center-buttons"><button data-action="save-name">Save name</button><button data-action="modal" data-m="pin">${A.hasPin() ? 'Change PIN' : 'Set a PIN'}</button></div>
         <h3>Fetching from this device</h3>
         <label>Recent conversations<select id="fweeks" data-action="fetch-weeks">${weeks}</select></label>
         <label class="check"><input type="checkbox" data-action="fetch-att" ${f.attachments ? 'checked' : ''}> Include attachments when fetched by camera</label>
         <div class="stack center-buttons"><button data-action="modal" data-m="devices">Devices</button><button data-action="modal" data-m="hubs">Hubs</button></div>`,
      );
    }
    case 'pin':
      return wrap(
        A.hasPin() ? 'Change PIN' : 'Set a PIN',
        `${A.hasPin() ? '<label>Current PIN<input id="pin0" type="password" inputmode="numeric" autocomplete="current-password"></label>' : ''}
         <label>New PIN (minimum 6 digits${A.hasPin() ? '; leave empty to remove the PIN' : ''})<input id="pin1" type="password" inputmode="numeric" autocomplete="new-password"></label>
         <label>Re-enter your PIN for confirmation<input id="pin2" type="password" inputmode="numeric" autocomplete="new-password"></label>
         <div class="center-buttons">${back}<button class="primary" data-action="save-pin" ${ui.busy ? 'disabled' : ''}>Save</button></div>`,
      );
    case 'devices': {
      const st = A.myState()!;
      const devs = st.keys.filter((k) => k.role === A.Role.Device);
      const rows = devs
        .map((k) => {
          const mine = A.eq(k.key, A.myPub());
          const susp = A.isSuspended(st, k.key);
          return `<li>${mine ? '<b>This device</b>' : `Device ${hex(k.key).slice(0, 8)}`} <span class="muted small">Device registered: ${isoDay(k.added)}${susp ? ' · suspended' : ''}</span>${!mine && !susp ? ` <button class="danger" data-action="suspend" data-key="${hex(k.key)}">Suspend</button>` : ''}</li>`;
        })
        .join('');
      const others = devs.some((k) => !A.eq(k.key, A.myPub()) && !A.isSuspended(st, k.key));
      return wrap(
        'Devices',
        `<ul class="members">${rows}</ul>
         ${others ? '<p class="muted small">Suspending a lost device cuts it off at once. It’s removed after 7 days unless it contests.</p>' : ''}
         <p>Recovery code: <b>${st.recovery ? 'set' : 'not set'}</b></p>
         <div class="center-buttons"><button data-action="recovery">${st.recovery ? 'Regenerate recovery code' : 'Generate recovery code'}</button></div>
         <div class="center-buttons">${back}<button data-action="fetch-devices">Fetch from another device</button><button class="primary" data-action="link-device">Link a new device</button></div>`,
      );
    }
    case 'recovery':
      return wrap(
        'Your recovery code',
        `${m.replacing ? '<p class="note">Your current recovery code stops working once you save this one.</p>' : ''}
         <p>Write it down and keep it somewhere safe; it isn’t stored anywhere.</p>
         <p class="code mono">${m.code}</p><label>Type it again to confirm<input id="rconfirm" autocomplete="off"></label>
         ${A.hasPin() ? '<label>Your PIN<input id="rpin" type="password" inputmode="numeric" autocomplete="current-password"></label>' : ''}
         <div class="center-buttons"><button data-action="modal" data-m="devices">Back</button><button class="primary" data-action="confirm-recovery" ${ui.busy ? 'disabled' : ''}>I’ve saved it</button></div>`,
      );
    case 'resolve': {
      const st = A.myState()!;
      const parties = new Set<string>();
      for (const s of st.suspensions.filter((x) => x.contested)) {
        parties.add(hex(s.by));
        parties.add(hex(s.target));
      }
      const opts = [...parties].map((k) => `<label class="check"><input type="checkbox" name="rm" value="${k}"> ${k === hex(A.myPub()) ? 'This device' : `Device ${k.slice(0, 8)}`}</label>`).join('');
      return wrap('Settle with your recovery code', `<p>Choose the device(s) to remove.</p><div class="checks">${opts}</div><label>Recovery code<input id="rcode" autocomplete="off"></label><button class="danger" data-action="resolve">Remove</button>`);
    }
    case 'hubs': {
      const st = A.myState()!;
      const rows = st.hubs
        .map((h) => {
          const k = hex(h.key);
          const adm = app.hubAdmin.get(k);
          const s = A.hubState(k);
          const last = adm?.last_external ? `confirmed reachable ${Math.round((Date.now() - Number(adm.last_external)) / 60000)} min ago` : 'not yet confirmed from another network';
          return `<li><b>${esc(h.rec.addrs.join(', '))}</b> port ${h.rec.port} <span class="dot ${s === 'open' ? 'on' : ''}"></span> ${s === 'open' ? 'online' : 'offline'}
            ${adm ? `<div class="muted small">v${esc(adm.version ?? '')} · ${last} · ${(Number(adm.usage_bytes ?? 0) / 1e6).toFixed(1)} MB · calls up to ${esc(adm.call_cap ?? '?')} · mapping: ${esc(adm.portmap_method ?? '')}</div>
              <label>Keep history (days, 0 = forever)<input id="ret-${k}" value="${esc(adm.retention_days || '0')}"></label><button data-action="hub-save" data-key="${k}">Save</button>` : s === 'open' ? `<button data-action="hub-admin" data-key="${k}">Details</button>` : ''}
            <button class="danger" data-action="hub-remove" data-key="${k}">Remove</button></li>`;
        })
        .join('');
      const intro = rows
        ? `<ul class="members">${rows}</ul>`
        : `<p>You don’t have a hub installed.</p>
           <p>A hub is a small program for an always-on Linux computer: a home server, a Raspberry Pi or a rented server. It connects you with the people you talk to and keeps your messages while your devices are offline. In every conversation, at least one person needs a hub that is installed, running and reachable.</p>`;
      return wrap(
        'Hubs',
        `${m.why ? `<p class="note">${esc(m.why)}</p>` : ''}${intro}
         <div class="center-buttons"><a class="button primary" href="${RELEASES}/saymore-hub-x86_64-linux.tar.gz" download>Download for x86-64</a><a class="button primary" href="${RELEASES}/saymore-hub-aarch64-linux.tar.gz" download>Download for ARM64</a></div>
         <p class="muted small footnote">Installation: on the Linux computer, unpack the download, run <code>sudo ./install.sh</code>, then <code>sudo -u saymore-hub saymore-hub pair</code>. Open the link it prints here with <b>Paste a link</b>.</p>
         <div class="center-buttons">${back}</div>`,
      );
    }
  }
}

// ---- events -------------------------------------------------------------------------------

const val = (id: string): string => (document.getElementById(id) as HTMLInputElement | null)?.value ?? '';

async function guarded(fn: () => Promise<void>): Promise<void> {
  ui.busy = true;
  render();
  try {
    await fn();
  } catch (e) {
    A.notify((e as Error).message || String(e), 'error');
  } finally {
    ui.busy = false;
    render();
  }
}

/// The PIN typed twice; empty means no PIN (D37).
function pinPair(): string {
  const a = val('pin1');
  if (a !== val('pin2')) throw new Error('The two PINs don’t match.');
  if (a && !/^\d{6,}$/.test(a)) throw new Error('A PIN has a minimum of 6 digits.');
  return a;
}

async function processPendingLink(): Promise<void> {
  const p = app.pendingLink;
  if (!p || !app.identity?.pool || A.isLocked()) return;
  app.pendingLink = null;
  try {
    if (p.kind === 'i') {
      const inv = A.inspectInvite(p.data);
      if (inv.kind === A.InviteKind.Device) A.notify('Devices now link by camera: Settings → Devices → Link a new device.', 'error');
      else if (inv.kind === A.InviteKind.HubPairing) ui.modal = { t: 'pair', inv };
      else ui.modal = { t: 'accept', inv };
    } else if (p.kind === 'r') {
      await A.acceptReply(p.data);
      A.notify('Connected.');
    } else if (p.kind === 'h') {
      ui.modal = { t: 'pair', inv: A.inspectInvite(p.data) };
    }
  } catch (e) {
    A.notify((e as Error).message, 'error');
  }
  render();
}

async function act(el: HTMLElement, e: Event): Promise<void> {
  const a = el.dataset.action!;
  const d = el.dataset;
  switch (a) {
    case 'onb':
      ui.onboarding = d.step as typeof ui.onboarding;
      return render();
    case 'create-setup':
      return guarded(async () => {
        await A.createIdentity(pinPair(), val('dname'));
        await afterUnlock();
      });
    case 'join-setup':
      return guarded(async () => {
        await A.createDeviceKey(pinPair(), val('dname'));
        openFetch('scan');
      });
    case 'scan':
      openFetch('scan');
      return render();
    case 'fetch-devices':
      ui.modal = null;
      openFetch('choose');
      return render();
    case 'save-name':
      return guarded(async () => {
        await A.setDisplayName(val('dname'));
        A.notify('Saved.');
      });
    case 'save-pin':
      return guarded(async () => {
        const next = pinPair();
        await A.changePin(val('pin0'), next);
        ui.modal = { t: 'settings' };
        A.notify(next ? 'PIN saved.' : 'PIN removed.');
      });
    case 'fetch-weeks':
      await A.setFetchSettings({ weeks: Number((el as HTMLSelectElement).value) as A.FetchSettings['weeks'] });
      return;
    case 'fetch-att':
      await A.setFetchSettings({ attachments: (el as HTMLInputElement).checked });
      return;
    case 'recovery':
      ui.modal = { t: 'recovery', code: newRecoveryCode(), replacing: !!A.myState()?.recovery };
      return render();
    case 'unlock-pin':
      return guarded(async () => {
        try {
          await A.unlockApp(val('pin'));
        } catch {
          throw new Error('That PIN isn’t right.');
        }
        await afterUnlock();
      });
    case 'dismiss-wiped':
      localStorage.removeItem('saymore-wiped');
      return render();
    case 'open':
      ui.conv = d.conv!;
      return render();
    case 'back':
      ui.conv = null;
      return render();
    case 'modal':
      if (d.m === 'info') ui.modal = { t: 'info', conv: d.conv! };
      else ui.modal = { t: d.m } as Modal;
      if (d.m === 'hubs') for (const h of A.myState()?.hubs ?? []) A.refreshHubAdmin(hex(h.key));
      return render();
    case 'close-modal':
      ui.modal = null;
      return render();
    case 'close-modal-bg':
      if (e.target === el) {
        ui.modal = null;
        render();
      }
      return;
    case 'copy':
      await navigator.clipboard.writeText(d.text!).then(
        () => A.notify('Copied.'),
        () => A.notify('Couldn’t copy; select the text instead.', 'error'),
      );
      return;
    case 'share':
      await navigator.share({ text: d.text!, title: 'saymore' }).catch(() => undefined);
      return;
    case 'make-invite':
      return guarded(async () => {
        const note = val('note');
        ui.modal = { t: 'invite', note, link: await A.createContactInvite(note) };
      });
    case 'use-pasted': {
      const p = A.parseLink(val('pasted'));
      if (!p) return A.notify('That doesn’t look like an saymore link.', 'error');
      app.pendingLink = p;
      ui.modal = null;
      return processPendingLink();
    }
    case 'accept-invite':
      return guarded(async () => {
        if (ui.modal?.t !== 'accept') return;
        const name = val('cname');
        try {
          const reply = await A.acceptContactInvite(ui.modal.inv, name);
          ui.modal = reply ? { t: 'reply', link: reply, name } : null;
          if (!reply) A.notify('Contact added.');
        } catch (err) {
          // Only here, where it blocks what they're doing, does the app bring up hubs (§10.1).
          if ((err as Error).message !== 'needs-hub') throw err;
          ui.modal = { t: 'hubs', why: `${name.trim() || 'They'} and you both have no hub, so you can’t connect yet. One of you needs one.` };
        }
      });
    case 'accept-private':
      return guarded(async () => {
        const msg = [...app.msgs.values()].flat().find((m) => m.id === d.msg);
        if (!msg) return;
        const ct = decodeMessage(msg.bytes).content;
        if (ct.t !== 'private-invite') return;
        const inv = A.inspectInvite(ct.invite);
        await A.acceptContactInvite(inv, A.memberName(msg.pool));
        A.notify('Private chat ready.');
      });
    case 'pair':
      return guarded(async () => {
        if (ui.modal?.t !== 'pair') return;
        await A.pairHub(ui.modal.inv);
        ui.modal = null;
      });
    case 'make-channel':
      return guarded(async () => {
        const members = [...document.querySelectorAll<HTMLInputElement>('input[name=member]:checked')].map((x) => x.value);
        if (members.length < 2) throw new Error('Pick at least two contacts.');
        try {
          ui.conv = await A.createChannel(members, val('chname'));
          ui.modal = null;
        } catch (err) {
          if ((err as Error).message !== 'needs-hub') throw err;
          ui.modal = { t: 'hubs', why: 'Nobody in this channel has a hub, so it can’t run yet. One of you needs one.' };
        }
      });
    case 'send': {
      e.preventDefault();
      const text = val('compose').trim();
      if (!text || !ui.conv) return;
      (document.getElementById('compose') as HTMLTextAreaElement).value = '';
      return guarded(async () => void (await A.send(ui.conv!, { t: 'text', text })));
    }
    case 'attach':
      document.getElementById('file')?.click();
      return;
    case 'fetch':
      return guarded(async () => void (await A.blobUrl(d.conv!, unhex(d.hash!), d.mime!)));
    case 'rename':
      return guarded(async () => {
        if (ui.modal?.t !== 'info') return;
        const c = app.convs.get(ui.modal.conv)!;
        if (c.kind === 1) await A.renameContact(c.peer!, val('rename'));
        else await A.renameChannel(c.id, val('rename'));
        A.notify('Saved.');
      });
    case 'toggle-rr':
      if (ui.modal?.t === 'info') await A.setReadReceipts(ui.modal.conv, (el as HTMLInputElement).checked);
      return;
    case 'leave':
      return guarded(async () => {
        if (ui.modal?.t !== 'info') return;
        await A.leaveChannel(ui.modal.conv);
        ui.modal = null;
      });
    case 'private':
      return guarded(async () => {
        if (ui.modal?.t !== 'info') return;
        await A.offerPrivateChat(ui.modal.conv, d.pool!);
        A.notify('Private chat offered.');
      });
    case 'suspend':
      if (!confirm('Suspend this device? It stops working at once and is removed after 7 days unless it contests.')) return;
      return guarded(async () => void (await A.suspendKey(unhex(d.key!))));
    case 'contest':
      return guarded(async () => void (await A.contestSuspension()));
    case 'link-device':
      if (!A.myState()?.recovery) {
        ui.modal = { t: 'recovery', code: newRecoveryCode(), next: 'link', replacing: false };
        return render();
      }
      ui.modal = null;
      openFetch('link');
      return render();
    case 'confirm-recovery':
      return guarded(async () => {
        if (ui.modal?.t !== 'recovery') return;
        const norm = (s: string): string => s.toUpperCase().replace(/[^A-Z0-9]/g, '');
        if (norm(val('rconfirm')) !== norm(ui.modal.code)) throw new Error('That doesn’t match. Check what you wrote down.');
        if (A.hasPin() && !(await A.checkPin(val('rpin')))) throw new Error('That PIN isn’t right.');
        await A.setRecovery(ui.modal.code);
        if (ui.modal.next === 'link') {
          ui.modal = null;
          openFetch('link');
        } else {
          ui.modal = { t: 'devices' };
          A.notify('Recovery code saved.');
        }
      });
    case 'resolve':
      return guarded(async () => {
        const rm = [...document.querySelectorAll<HTMLInputElement>('input[name=rm]:checked')].map((x) => unhex(x.value));
        if (!rm.length) throw new Error('Choose at least one device.');
        await A.resolveDispute(val('rcode'), rm);
        ui.modal = null;
      });
    case 'approve':
      return guarded(() => A.approveProposal(d.h!));
    case 'reject':
      A.rejectProposal(d.h!);
      return;
    case 'hub-admin':
      A.refreshHubAdmin(d.key!);
      return;
    case 'hub-save':
      A.refreshHubAdmin(d.key!, { retention_days: val(`ret-${d.key}`) });
      return A.notify('Saved.');
    case 'hub-remove':
      if (!confirm('Remove this hub from your identity? Conversations it carried continue only through other hubs.')) return;
      return guarded(async () => void (await A.removeHub(unhex(d.key!))));
    case 'call':
      return guarded(async () => void (await A.startCall(ui.conv!, d.video === '1')));
    case 'join-call':
      ui.conv = d.conv!;
      return guarded(async () => void (await A.startCall(d.conv!, d.video === '1')));
    case 'dismiss-call':
      app.incomingCalls.delete(d.conv!);
      return render();
    case 'hangup':
      A.endCall();
      return;
    case 'update':
      ui.updateReady?.();
      return;
  }
}

async function afterUnlock(): Promise<void> {
  A.connectHubs();
  await processPendingLink();
}

export async function start(): Promise<void> {
  A.subscribe(render);
  document.addEventListener('saymore-recovery', () => {
    ui.modal = { t: 'recovery', code: newRecoveryCode(), next: 'link', replacing: false };
    render();
  });
  const r = root();
  r.addEventListener('click', (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-action]');
    if (!el || el.tagName === 'FORM' || (el.tagName === 'INPUT' && el.getAttribute('type') === 'checkbox')) return;
    void act(el, e);
  });
  r.addEventListener('change', (e) => {
    const el = e.target as HTMLElement;
    if (el.id === 'file') {
      const f = (el as HTMLInputElement).files?.[0];
      if (f && ui.conv) void guarded(() => A.sendFile(ui.conv!, f));
    } else if (el.dataset.action) void act(el, e);
  });
  r.addEventListener('submit', (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-action]');
    if (el) void act(el, e);
  });
  r.addEventListener('keydown', (e) => {
    const t = e.target as HTMLElement;
    if (t.id === 'compose' && e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      t.closest('form')?.requestSubmit();
    } else if (t.id === 'pin' && e.key === 'Enter') {
      (document.querySelector('[data-action=unlock-pin]') as HTMLElement | null)?.click();
    }
  });
  render();
}

export { processPendingLink };
