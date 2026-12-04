// SPDX-License-Identifier: AGPL-3.0-only
// The interface: plain DOM rendering of `app`, with event delegation on data-action.

import * as A from './app.ts';
import { app } from './app.ts';
import { passkeyAvailable, newRecoveryCode } from './keys.ts';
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
  | { t: 'link-device'; link?: string }
  | { t: 'recovery'; code: string; next?: 'link-device' }
  | { t: 'resolve' }
  | { t: 'hubs' }
  | { t: 'add-hub' }
  | { t: 'settings' };

const ui = {
  conv: null as string | null,
  modal: null as Modal | null,
  busy: false,
  passkey: false,
  onboarding: 'welcome' as 'welcome' | 'create' | 'join',
  updateReady: null as null | (() => void),
  updateInfo: '',
  showList: true,
};

const root = (): HTMLElement => document.getElementById('app')!;
const esc = (s: string): string => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const time = (ts: number): string => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const day = (ts: number): string => new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' });
const sigil = (pool: string, px = 36): string => renderSigilSvg(pool, px);
const qr = (text: string): string => {
  try {
    return renderQrCodeSvg(text, 220);
  } catch {
    return '<p class="muted small">Too long for a QR code; copy the link instead.</p>';
  }
};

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
  if (A.isLocked()) return lockScreen();
  return main();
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
  let joining = ui.onboarding === 'join';
  if (pending?.kind === 'i') {
    try {
      if (A.inspectInvite(pending.data).kind === A.InviteKind.Device) joining = true;
    } catch {
      /* shown later */
    }
  }
  if (ui.onboarding === 'welcome' && !joining) {
    return center(
      'Welcome to saymore',
      `<p>Private conversations that travel directly between you and the people you talk to.</p>
       ${pending ? '<p class="note">You were invited. First, set up saymore on this device.</p>' : ''}
       <div class="stack"><button class="primary" data-action="onb" data-step="create">I’m new — set me up</button>
       <button data-action="onb" data-step="join">I already use saymore on another device</button></div>`,
    );
  }
  const passkey = ui.passkey
    ? `<button class="primary" data-action="${joining ? 'join-passkey' : 'create-passkey'}" ${ui.busy ? 'disabled' : ''}>Lock with a passkey (Face ID, fingerprint, PIN)</button><p class="muted small or">or</p>`
    : '';
  const lockForm = `${passkey}<label>Choose a PIN (at least 6 digits)<input id="pin1" type="password" inputmode="numeric" autocomplete="new-password"></label>
    <label>Repeat it<input id="pin2" type="password" inputmode="numeric" autocomplete="new-password"></label>
    <button class="${ui.passkey ? '' : 'primary'}" data-action="${joining ? 'join-pin' : 'create-pin'}" ${ui.busy ? 'disabled' : ''}>Continue</button>`;
  if (joining) {
    const has = pending?.kind === 'i';
    return center(
      'Link this device',
      `${has ? '<p>This device will join your identity once your other device approves it.</p>' : `<p>On a device that already has saymore, open <b>Settings → Devices → Link a device</b>, then paste its link here.</p><label>Device link<textarea id="devlink" rows="3"></textarea></label>`}
       <p>Lock saymore on this device. Without the unlock, a lost device can’t be used.</p>${lockForm}
       <button class="link" data-action="onb" data-step="welcome">Back</button>`,
    );
  }
  return center(
    'Lock saymore on this device',
    `<p>Your identity’s key stays on this device, locked. Without the unlock, a lost or stolen device can’t be used.</p>${lockForm}
     <button class="link" data-action="onb" data-step="welcome">Back</button>`,
  );
}

function lockScreen(): string {
  const s = app.identity!.stored;
  return center(
    'saymore is locked',
    s.lock === 'passkey'
      ? `<button class="primary" data-action="unlock-passkey">Unlock</button>`
      : `<label>PIN<input id="pin" type="password" inputmode="numeric" autocomplete="current-password" autofocus></label><button class="primary" data-action="unlock-pin" ${ui.busy ? 'disabled' : ''}>Unlock</button>`,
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
  const ownHubs = A.ownTickets();
  const items = convs
    .map((c) => {
      const online = A.convOnline(c);
      const left = c.left.includes(A.myPool());
      const ico = c.kind === 1 ? sigil(c.peer!, 34) : `<span class="chan-ico">#</span>`;
      return `<button class="conv-item ${ui.conv === c.id ? 'active' : ''}" data-action="open" data-conv="${c.id}">${ico}<span class="ci-text"><span class="ci-title">${esc(A.convTitle(c))}</span><span class="ci-sub">${left ? 'You left' : online ? 'Online' : 'Offline: no hub online'}</span></span>${c.unread ? `<span class="badge">${c.unread}</span>` : ''}<span class="dot ${online ? 'on' : ''}"></span></button>`;
    })
    .join('');
  return `<aside class="side">
    <header class="me">${sigil(A.myPool(), 32)}<span class="grow"><b>You</b><span class="muted small">${ownHubs.length ? `${ownHubs.length} hub${ownHubs.length > 1 ? 's' : ''}` : 'No hub yet'}</span></span>
      <button class="icon" title="Settings" data-action="modal" data-m="settings" aria-label="Settings">⚙</button></header>
    <div class="side-actions"><button class="primary" data-action="modal" data-m="invite">Invite someone</button>
      <button data-action="modal" data-m="channel" ${app.contacts.size < 2 ? 'disabled title="A channel needs at least two contacts"' : ''}>New channel</button>
      <button data-action="modal" data-m="paste">Paste a link</button></div>
    <nav class="convs">${items || '<p class="muted small pad">No conversations yet.</p>'}</nav></aside>`;
}

function empty(): string {
  const hubs = A.ownTickets().length;
  return `<section class="empty"><h2>${app.convs.size > (app.convs.has(A.selfConvId()) ? 1 : 0) ? 'Pick a conversation' : 'Start by inviting someone'}</h2>
    <p>Send an invite link through email or any messenger. When they open it, you become each other’s contacts.</p>
    ${hubs ? '' : `<p class="note">You don’t have a hub yet. People can still reach you if <i>they</i> have one; with your own hub, anyone you invite can reach you, and your devices stay in sync. <button class="link" data-action="modal" data-m="add-hub">Set up a hub</button></p>`}
    <p class="muted small">saymore can’t notify you while it’s closed. Messages wait on a hub and arrive when you open the app.</p></section>`;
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
    case 'settings':
      return wrap(
        'Settings',
        `<div class="stack"><button data-action="modal" data-m="devices">Devices</button><button data-action="modal" data-m="hubs">Hubs</button></div>
         <p class="muted small">Identity ${sigil(A.myPool(), 18)} <span class="mono">${A.myPool().slice(0, 16)}…</span></p>
         <p class="muted small">saymore can’t notify you while it’s closed: there are no push servers. Messages wait on a hub until you open the app.</p>
         <p class="muted small">Version ${esc((globalThis as unknown as { SAYMORE_VERSION?: string }).SAYMORE_VERSION ?? '')}</p>`,
      );
    case 'devices': {
      const st = A.myState()!;
      const rows = st.keys
        .filter((k) => k.role === A.Role.Device)
        .map((k) => {
          const mine = A.eq(k.key, A.myPub());
          const susp = A.isSuspended(st, k.key);
          return `<li>${mine ? '<b>This device</b>' : `Device ${hex(k.key).slice(0, 8)}`} <span class="muted small">since ${day(k.added)}${susp ? ' · suspended' : ''}</span>${!mine && !susp ? ` <button class="link danger" data-action="suspend" data-key="${hex(k.key)}">Suspend</button>` : ''}</li>`;
        })
        .join('');
      return wrap(
        'Devices',
        `<ul class="members">${rows}</ul><p class="muted small">Suspending a lost device cuts it off at once. It’s removed after 7 days unless it contests.</p>
         <p>Recovery code: ${st.recovery ? 'set' : 'not set'}. ${st.recovery ? '' : 'You’ll create one when you link a second device.'}</p>
         <button class="primary" data-action="link-device">Link a device</button>`,
      );
    }
    case 'link-device':
      return wrap(
        'Link a device',
        m.link
          ? `<p>Open this link on the new device (or scan the code). It works once, for one hour.</p><textarea readonly rows="4">${esc(m.link)}</textarea><button data-action="copy" data-text="${esc(m.link)}">Copy</button><div class="qr">${qr(m.link)}</div>`
          : '<p>Preparing…</p>',
      );
    case 'recovery':
      return wrap(
        'Your recovery code',
        `<p>Before a second device joins, your identity needs a recovery code. It settles disagreements between your devices (for example, if a stolen device fights back). Write it down and keep it somewhere safe; it isn’t stored anywhere.</p>
         <p class="code mono">${m.code}</p><label>Type it again to confirm<input id="rconfirm" autocomplete="off"></label><button class="primary" data-action="confirm-recovery">I’ve saved it</button>`,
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
              <label>Keep history (days, 0 = forever)<input id="ret-${k}" value="${esc(adm.retention_days || '0')}"></label><button data-action="hub-save" data-key="${k}">Save</button>` : s === 'open' ? `<button class="link" data-action="hub-admin" data-key="${k}">Details</button>` : ''}
            <button class="link danger" data-action="hub-remove" data-key="${k}">Remove</button></li>`;
        })
        .join('');
      return wrap('Hubs', `<ul class="members">${rows || '<li class="muted">No hubs yet.</li>'}</ul><button class="primary" data-action="modal" data-m="add-hub">Add a hub</button>`);
    }
    case 'add-hub':
      return wrap(
        'Set up a hub',
        `<p>A hub is a small program for an always-on Linux computer (a home server, a Raspberry Pi, or a rented server). It makes you reachable, keeps your messages while your devices are offline, and carries your calls.</p>
         <ol><li>Download it for your computer: <a href="releases/latest/saymore-hub-x86_64-linux.tar.gz">x86-64</a> · <a href="releases/latest/saymore-hub-aarch64-linux.tar.gz">ARM64</a></li>
         <li>Unpack and install: <code>sudo ./install.sh</code></li>
         <li>Pair it: <code>sudo -u saymore-hub saymore-hub pair</code>, then open the link it prints here (Paste a link).</li></ol>
         <p class="muted small">At home, the hub asks your router to open its port. If that doesn’t work, forward the UDP port it shows to that computer.</p>`,
      );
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

function pinPair(): string {
  const a = val('pin1');
  if (!/^\d{6,}$/.test(a)) throw new Error('Use a PIN of at least 6 digits.');
  if (a !== val('pin2')) throw new Error('The two PINs don’t match.');
  return a;
}

async function processPendingLink(): Promise<void> {
  const p = app.pendingLink;
  if (!p || !app.identity || A.isLocked()) return;
  app.pendingLink = null;
  try {
    if (p.kind === 'i') {
      const inv = A.inspectInvite(p.data);
      if (inv.kind === A.InviteKind.Device) {
        if (A.ownStatus() === 'joining') await A.joinWithDeviceInvite(inv);
        else A.notify('This link adds a new device. Open it on the device you want to add.', 'error');
      } else if (inv.kind === A.InviteKind.HubPairing) ui.modal = { t: 'pair', inv };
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
    case 'create-pin':
      return guarded(async () => {
        await A.createIdentity('pin', pinPair());
        await afterUnlock();
      });
    case 'create-passkey':
      return guarded(async () => {
        await A.createIdentity('passkey');
        await afterUnlock();
      });
    case 'join-pin':
    case 'join-passkey':
      return guarded(async () => {
        if (!app.pendingLink) {
          const p = A.parseLink(val('devlink'));
          if (!p) throw new Error('Paste the link from your other device.');
          app.pendingLink = p;
        }
        const inv = A.inspectInvite(app.pendingLink.data);
        if (inv.kind !== A.InviteKind.Device) throw new Error('That isn’t a device link.');
        const pin = a === 'join-pin' ? pinPair() : undefined;
        await A.createJoiningKey(a === 'join-pin' ? 'pin' : 'passkey', hex(inv.pool), pin);
        await afterUnlock();
      });
    case 'unlock-pin':
      return guarded(async () => {
        try {
          await A.unlockApp(val('pin'));
        } catch {
          throw new Error('That PIN isn’t right.');
        }
        await afterUnlock();
      });
    case 'unlock-passkey':
      return guarded(async () => {
        await A.unlockApp();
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
        const reply = await A.acceptContactInvite(ui.modal.inv, name);
        ui.modal = reply ? { t: 'reply', link: reply, name } : null;
        if (!reply) A.notify('Contact added.');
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
        ui.conv = await A.createChannel(members, val('chname'));
        ui.modal = null;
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
      return guarded(async () => {
        try {
          ui.modal = { t: 'link-device', link: await A.createDeviceInvite() };
        } catch (err) {
          if ((err as Error).message === 'needs-recovery') ui.modal = { t: 'recovery', code: newRecoveryCode(), next: 'link-device' };
          else throw err;
        }
      });
    case 'confirm-recovery':
      return guarded(async () => {
        if (ui.modal?.t !== 'recovery') return;
        const norm = (s: string): string => s.toUpperCase().replace(/[^A-Z0-9]/g, '');
        if (norm(val('rconfirm')) !== norm(ui.modal.code)) throw new Error('That doesn’t match. Check what you wrote down.');
        await A.setRecovery(ui.modal.code);
        ui.modal = { t: 'link-device', link: await A.createDeviceInvite() };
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
  ui.passkey = await passkeyAvailable();
  A.subscribe(render);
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
