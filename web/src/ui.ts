// SPDX-License-Identifier: AGPL-3.0-only
// The interface: one phone-sized screen at a time (§10.1). Screens form a stack: Back returns to
// the screen above, never further. Each screen has a bar (Back, title, actions), a body, and a
// footer with large buttons. Plain DOM rendering of `app`, with event delegation on data-action.

import * as A from './app.ts';
import { app } from './app.ts';
import { cameraAttached, cameraElement, startCamera, stopCamera, takePhoto } from './camera.ts';
import { startSync, stopSync, syncActive, syncAttached, syncElement, syncJoining, syncTitle } from './fetchui.ts';
import { deviceLockAvailable, newRecoveryCode } from './keys.ts';
import { renderQrCodeSvg } from './qr.ts';
import { renderSigilSvg } from './sigil.ts';
import { type Invite, type Ticket, hex, unhex } from './wire.ts';

type Screen =
  | { t: 'home' }
  | { t: 'conv'; id: string }
  | { t: 'info'; conv: string }
  | { t: 'invite'; link?: string }
  | { t: 'paste' }
  | { t: 'accept'; inv: Invite }
  | { t: 'reply'; link: string; name: string }
  | { t: 'pair'; inv: Invite }
  | { t: 'channel' }
  | { t: 'settings' }
  | { t: 'profile' }
  | { t: 'security' }
  | { t: 'devices' }
  | { t: 'prefs' }
  | { t: 'hubs'; why?: string }
  | { t: 'recovery'; code: string; replacing: boolean; next?: 'link' }
  | { t: 'resolve' }
  | { t: 'sync'; mode: 'sync' | 'link'; camera?: boolean }
  | { t: 'camera' }
  | { t: 'photo'; blob: Blob; url: string };

const ui = {
  stack: [{ t: 'home' }] as Screen[],
  busy: false,
  onboarding: 'welcome' as 'welcome' | 'create',
  autoUnlocking: false,
  lockAvailable: false,
  updateReady: null as null | (() => void),
  updateInfo: '',
};

const top = (): Screen => ui.stack[ui.stack.length - 1];
/// A screen that runs something (the camera, a sync) starts it when it comes on top…
function enter(s: Screen): void {
  if (s.t === 'sync') startSync(s.mode, () => pop(), s.camera);
  if (s.t === 'camera') void startCamera(cameraHandlers(s));
}
/// …and stops it when it goes.
function leave(s: Screen): void {
  if (s.t === 'sync') stopSync();
  if (s.t === 'camera') stopCamera();
  if (s.t === 'photo') URL.revokeObjectURL(s.url);
}
function push(s: Screen): void {
  ui.stack.push(s);
  enter(s);
  render();
}
/// Back: to the screen above (the conversation list is never popped).
function pop(): void {
  if (ui.stack.length > 1) leave(ui.stack.pop()!);
  render();
}
/// Replaces a screen with the next step of its task (a created invite, say). An action that
/// finishes after the user has moved on changes its own screen, not the one on top.
function swap(from: Screen, to: Screen): void {
  const i = ui.stack.indexOf(from);
  if (i < 0) return;
  leave(from);
  ui.stack[i] = to;
  if (i === ui.stack.length - 1) enter(to);
  render();
}
/// Closes a screen when its task is done (if it's still open).
function close(s: Screen): void {
  const i = ui.stack.indexOf(s);
  if (i > 0) {
    leave(s);
    ui.stack.splice(i, 1);
  }
  render();
}

/// What the camera does with what it sees (the camera button beside Settings).
function cameraHandlers(s: Screen): Parameters<typeof startCamera>[0] {
  return {
    link(link) {
      close(s);
      app.pendingLink = link;
      void processPendingLink();
    },
    // Another of this identity's devices is showing its sync code: continue on the sync screen,
    // with the camera already reading it.
    syncCode() {
      swap(s, { t: 'sync', mode: 'sync', camera: true });
    },
  };
}

const root = (): HTMLElement => document.getElementById('app')!;
const esc = (s: string): string => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const time = (ts: number): string => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const day = (ts: number): string => new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' });
/// ISO date (§10.1), in local time.
const isoDay = (ts: number): string => {
  const d = new Date(ts);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
};
const sigil = (pool: string, px = 40): string => renderSigilSvg(pool, px);
const qr = (text: string): string => {
  try {
    return renderQrCodeSvg(text, 240);
  } catch {
    return '';
  }
};

/// An identity hash in four rows of four groups, first and last groups marked: people check
/// the first and last four characters at a glance (§10.1).
function hashRows(h: string): string {
  const groups = h.match(/.{4}/g) ?? [];
  const rows: string[] = [];
  for (let r = 0; r < groups.length; r += 4) {
    rows.push(
      groups
        .slice(r, r + 4)
        .map((g, i) => (r + i === 0 || r + i === groups.length - 1 ? `<b>${g}</b>` : g))
        .join(' '),
    );
  }
  return `<code class="hash" aria-label="${h}">${rows.join('<br>')}</code>`;
}

// The brand marks (web/brand/), inline so they take no extra request; ids are prefixed per use.
const ICON = (id: string, px: number): string =>
  `<svg class="brand-icon" width="${px}" height="${px}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="${id}a" x1="10" y1="10" x2="54" y2="54" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#7c3aed"/><stop offset="0.5" stop-color="#2563eb"/><stop offset="1" stop-color="#0891b2"/></linearGradient><linearGradient id="${id}b" x1="54" y1="10" x2="10" y2="54" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#e11d48"/><stop offset="0.5" stop-color="#f97316"/><stop offset="1" stop-color="#eab308"/></linearGradient></defs><path d="M12 12 L52 52" stroke="url(#${id}a)" stroke-width="7" stroke-linecap="round"/><path d="M52 12 L12 52" stroke="url(#${id}b)" stroke-width="7" stroke-linecap="round"/><path d="M32 21 L34.6 29.4 L43 32 L34.6 34.6 L32 43 L29.4 34.6 L21 32 L29.4 29.4 Z" fill="#facc15" stroke="#f97316" stroke-width="1.2" stroke-linejoin="round"/><circle cx="6" cy="6" r="2.4" fill="#7c3aed"/><circle cx="58" cy="58" r="2.4" fill="#0891b2"/><circle cx="58" cy="6" r="2.4" fill="#e11d48"/><circle cx="6" cy="58" r="2.4" fill="#eab308"/></svg>`;
const WORDMARK = (id: string, px: number): string =>
  `<svg class="brand-word" width="${px}" height="${Math.round((px * 24) / 58)}" viewBox="0 0 58 24" role="img" aria-label="saymore"><defs><linearGradient id="${id}w" x1="0" y1="0" x2="58" y2="0" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#7c3aed"/><stop offset="0.55" stop-color="#2563eb"/><stop offset="1" stop-color="#0891b2"/></linearGradient></defs><g fill="none" stroke="url(#${id}w)" stroke-width="2.2" stroke-linecap="butt" stroke-linejoin="bevel"><path d="M4.3 8 L10.7 20 M10.7 8 L4.3 20"/><path d="M1.5 8 H6.5 M8.5 8 H13.5 M1.5 20 H6.5 M8.5 20 H13.5"/><path d="M18.2 8 L21.5 19.6 L24.8 8"/><path d="M15.5 8 H20.5 M22.5 8 H27.5"/><path d="M33 7 V20 M33 13.2 C34.4 9.8 36.8 8.5 40.5 8.7"/><path d="M29.5 8 H34.1 M29.5 20 H37.5"/><path d="M49 4 V17.3 C49 19.3 50.1 20 52 20 H55.5 M44.5 8 H54.5"/></g><circle cx="56.5" cy="4" r="1.3" fill="#e11d48"/></svg>`;

const RELEASES = 'releases/latest';

const CAMERA_ICON =
  '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="M3 8.5A1.5 1.5 0 0 1 4.5 7h2.6l1.6-2.2h6.6L16.9 7h2.6A1.5 1.5 0 0 1 21 8.5v9A1.5 1.5 0 0 1 19.5 19h-15A1.5 1.5 0 0 1 3 17.5z"/><circle cx="12" cy="13" r="3.6"/></svg>';

/// Shown on the Hubs page without a hub, and wherever a hub is missing (the same words).
const HUB_NEEDED =
  'You don’t have a hub installed. To start a conversation, at least one person in the group must have a hub that is online and reachable. A hub is a background service that runs on an always-on computer such as a home server, required to establish a connection and keep messages for later delivery, when your devices are offline.';

export const isIos = (): boolean => /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
export const isStandalone = (): boolean =>
  matchMedia('(display-mode: standalone)').matches || (navigator as unknown as { standalone?: boolean }).standalone === true;

export function setUpdate(apply: () => void, info: string): void {
  ui.updateReady = apply;
  ui.updateInfo = info;
  render();
}

// ---- the frame of every screen --------------------------------------------------------------

interface Parts {
  title: string;
  /// Extra content in the bar, after the title (icon buttons).
  tools?: string;
  /// Replaces the plain title (the home screen's brand, a conversation's contact).
  head?: string;
  body: string;
  footer?: string;
  /// The body scrolls to its end (a conversation).
  bottom?: boolean;
  /// A Back button: the stack's, or a given action.
  back?: string | false;
}

function frame(p: Parts): string {
  const back = p.back === undefined ? (ui.stack.length > 1 ? 'data-action="back"' : '') : p.back || '';
  return `<div class="screen">
    <header class="bar">${back ? `<button class="icon back" ${back} aria-label="Back">‹</button>` : ''}<div class="bar-title">${p.head ?? `<h1>${p.title}</h1>`}</div>${p.tools ?? ''}</header>
    ${banners()}
    <main class="body ${p.bottom ? 'to-end' : ''}" id="body">${p.body}</main>
    ${p.footer ? `<footer class="actions">${p.footer}</footer>` : ''}
  </div>`;
}

/// One plain screen outside the stack (onboarding, lock).
const single = (p: Parts): string => `<div class="app">${frame({ back: false, ...p })}</div>`;

const btn = (label: string, action: string, attrs = '', kind = ''): string => `<button class="${kind}" data-action="${action}" ${attrs} ${ui.busy ? 'disabled' : ''}>${label}</button>`;
const nav = (label: string, go: string, sub = ''): string =>
  `<button class="row nav" data-action="go" data-go="${go}"><span class="row-text"><span>${label}</span>${sub ? `<span class="sub">${sub}</span>` : ''}</span><span class="chev" aria-hidden="true">›</span></button>`;

// ---- rendering ------------------------------------------------------------------------------

/// A pointer is pressed: re-rendering now would replace the element under it and lose the tap.
let pressed = false;
let lastHtml = '';
let deferred = false;

export function render(): void {
  if (pressed) {
    deferred = true;
    return;
  }
  const r = root();
  // Background events (frames from hubs, timers) often change nothing visible: keep the page as
  // it is, so nothing under the user's finger is replaced.
  const html = view() + notices();
  if (html === lastHtml && r.dataset.screen === screenKey()) return;
  lastHtml = html;
  const focused = document.activeElement as HTMLInputElement | HTMLTextAreaElement | null;
  const keep = focused?.id ? { id: focused.id, start: focused.selectionStart, end: focused.selectionEnd } : null;
  // Typed-in values survive re-rendering on the same screen (read-only fields are regenerated).
  const same = r.dataset.screen === screenKey();
  const typed = new Map<string, string | boolean>();
  if (same) {
    for (const el of r.querySelectorAll<HTMLInputElement>('input[id], textarea[id], input[name]')) {
      if (el.readOnly) continue;
      if (el.type === 'checkbox') typed.set(`${el.name}=${el.value}`, el.checked);
      else typed.set(el.id, el.value);
    }
  }
  const scroll = document.getElementById('body')?.scrollTop ?? 0;
  r.innerHTML = html;
  r.dataset.screen = screenKey();
  for (const el of r.querySelectorAll<HTMLInputElement>('input[id], textarea[id], input[name]')) {
    if (el.readOnly) continue;
    const v = el.type === 'checkbox' ? typed.get(`${el.name}=${el.value}`) : typed.get(el.id);
    if (typeof v === 'boolean') el.checked = v;
    else if (typeof v === 'string' && el.type !== 'file') el.value = v;
  }
  if (keep && same) {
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
  const body = document.getElementById('body');
  if (body) body.scrollTop = body.classList.contains('to-end') ? body.scrollHeight : same ? scroll : 0;
  const slot = document.getElementById('sync-slot');
  if (slot) {
    slot.replaceWith(syncElement());
    syncAttached();
  }
  const cam = document.getElementById('camera-slot');
  if (cam) {
    cam.replaceWith(cameraElement());
    cameraAttached();
  }
  attachMedia();
  const unread = [...app.convs.values()].reduce((n, c) => n + c.unread, 0);
  document.title = unread ? `(${unread}) saymore` : 'saymore';
}

const screenKey = (): string => (syncJoining() ? 'join' : app.identity?.pool && !A.isLocked() ? `${ui.stack.length}:${top().t}` : `pre:${ui.onboarding}`);

function view(): string {
  if (!app.ready) return single({ title: 'saymore', body: '<p class="hint">Opening…</p>' });
  if (app.storageError)
    return single({ title: 'Storage unavailable', body: `<p>${esc(app.storageError)}</p><p>saymore keeps your identity in this browser’s storage. Close other saymore tabs, check that this isn’t a private window, and reload.</p>` });
  const wiped = localStorage.getItem('saymore-wiped');
  if (wiped && !app.identity) return single({ title: 'This device was reset', body: `<p>${esc(wiped)}</p>`, footer: btn('OK', 'dismiss-wiped', '', 'primary') });
  if (isIos() && !isStandalone()) return iosGate();
  if (!app.identity) return onboarding();
  if (A.isLocked()) {
    if (A.lockKind() !== 'none') return lockScreen();
    autoUnlock();
    return single({ title: 'saymore', body: '<p class="hint">Opening…</p>' });
  }
  // A new device that hasn't joined an identity yet: the sync screen, linking this device.
  // It stays on that screen after joining, for step 2 (the other device fetches from this one).
  if (!app.identity.pool || syncJoining()) {
    if (!syncActive()) startSync('join', () => render());
    return single({ title: syncTitle(), body: '<div id="sync-slot"></div>' });
  }
  return `<div class="app">${screen()}</div>${app.call ? callView() : ''}`;
}

/// Without a device lock, the key opens without asking (D37).
function autoUnlock(): void {
  if (ui.autoUnlocking) return;
  ui.autoUnlocking = true;
  void A.unlockApp()
    .then(afterUnlock)
    .catch((e) => A.notify((e as Error).message, 'error'))
    .finally(() => {
      ui.autoUnlocking = false;
      render();
    });
}

function iosGate(): string {
  const link = location.href.includes('#') ? location.href : '';
  return single({
    title: 'Add saymore to your Home Screen',
    body: `<p>On iPhone and iPad, saymore keeps your identity only when it runs from your Home Screen. Safari erases websites’ data after a week without use.</p>
     <ol><li>Tap <b>Share</b> <span aria-hidden="true">↑</span> in Safari’s toolbar.</li><li>Choose <b>Add to Home Screen</b>.</li><li>Open saymore from your Home Screen.</li></ol>
     ${link ? '<p>You opened a link. Copy it now, then paste it into saymore once it’s open.</p>' : ''}`,
    footer: link ? btn('Copy the link', 'copy', `data-text="${esc(link)}"`, 'primary') : '',
  });
}

function onboarding(): string {
  if (ui.onboarding === 'welcome') {
    return `<div class="app"><div class="screen welcome">${updateBanner()}
      <main class="body"><div class="brand">${ICON('wi', 96)}${WORDMARK('ww', 168)}</div>
      <p class="tagline">/ stay connected with family and friends /</p>
      ${app.pendingLink ? '<p class="note">You were invited. First, set up saymore on this device.</p>' : ''}</main>
      <footer class="actions">${btn('I’m new — set me up', 'onb', 'data-step="create"', 'primary')}${btn('I already use saymore on another device', 'join')}</footer></div></div>`;
  }
  return single({
    title: 'Set up this device',
    back: 'data-action="onb" data-step="welcome"',
    body: '<label>Display name<input id="dname" autocomplete="name"></label>',
    footer: btn('Continue', 'create-setup', '', 'primary'),
  });
}

function lockScreen(): string {
  if (A.lockKind() === 'pin') {
    // An older device locked with a PIN: one last unlock converts it (D37).
    return single({ title: 'saymore is locked', body: '<label>PIN<input id="pin" type="password" inputmode="numeric" autocomplete="current-password" autofocus></label>', footer: btn('Unlock', 'unlock', '', 'primary') });
  }
  return single({ title: 'saymore is locked', body: `<div class="brand">${ICON('li', 96)}</div>`, footer: btn('Unlock', 'unlock', '', 'primary') });
}

/// Offered on every screen, the lock and welcome screens included: an older version that can't
/// be updated from where the user is would otherwise stay in place.
const updateBanner = (): string => (ui.updateReady ? `<div class="banner">A new version of saymore is ready (${esc(ui.updateInfo)}). ${btn('Update', 'update')}</div>` : '');

function banners(): string {
  if (!app.identity?.pool || A.isLocked()) return updateBanner();
  let out = '';
  const status = A.ownStatus();
  if (status === 'joining') out += '<div class="banner">Waiting for your other device to approve this one…</div>';
  if (status === 'suspended') out += `<div class="banner danger">One of your devices suspended this device. If that wasn’t you, contest it within 7 days. ${btn('Contest', 'contest')}</div>`;
  const st = A.myState();
  if (st?.suspensions.some((s) => s.contested)) out += `<div class="banner danger">Your devices disagree about a suspension. Settle it with your recovery code. ${btn('Settle', 'go', 'data-go="resolve"')}</div>`;
  for (const [h, p] of app.proposals) out += `<div class="banner">${esc(A.describeOp(p.op))}? ${btn('Approve', 'approve', `data-h="${h}"`)} ${btn('Ignore', 'reject', `data-h="${h}"`)}</div>`;
  out += updateBanner();
  for (const [conv, c] of app.incomingCalls)
    out += `<div class="banner ok">${esc(A.memberName(c.from))} is calling in “${esc(A.convTitle(app.convs.get(conv)!))}”. ${btn('Join', 'join-call', `data-conv="${conv}" data-video="${c.video === false ? '0' : '1'}"`)} ${btn('Dismiss', 'dismiss-call', `data-conv="${conv}"`)}</div>`;
  return out;
}

// ---- screens --------------------------------------------------------------------------------

function screen(): string {
  const s = top();
  switch (s.t) {
    case 'home':
      return home();
    case 'conv':
      return app.convs.has(s.id) ? conversation(app.convs.get(s.id)!) : home();
    case 'info':
      return info(s.conv);
    case 'invite':
      return s.link
        ? frame({
            title: 'Invite link',
            body: `<p>Send this link through email or any messenger. It works once and expires in 7 days.</p><textarea readonly rows="4" id="invlink">${esc(s.link)}</textarea><div class="qr">${qr(s.link)}</div>`,
            footer: share(s.link),
          })
        : frame({
            title: 'Invite someone',
            body: `<label>Who is this for? Only you see this name.<input id="note" placeholder="e.g. Mom"></label>
              ${A.ownTickets().length ? '' : '<p class="note">You don’t have a hub, so this works only if they have one. Their app will give them a reply to send back to you.</p>'}`,
            footer: btn('Create invite link', 'make-invite', '', 'primary'),
          });
    case 'paste':
      return frame({ title: 'Paste a link', body: '<label>An invite, a reply, or a hub pairing link<textarea id="pasted" rows="5"></textarea></label>', footer: btn('Open', 'use-pasted', '', 'primary') });
    case 'accept':
      // Neither side has a hub: they can't add each other, so say so before asking anything.
      if (s.inv.needsReply && !A.ownTickets().length)
        return frame({
          title: 'You’ve been invited',
          body: `<div class="who">${sigil(hex(s.inv.pool), 64)}</div><p>The person who invited you doesn’t have a hub, and neither do you, so you can’t add each other yet. One of you needs a hub, or a contact who has one can let you use it.</p>`,
          footer: btn('Hubs', 'go', 'data-go="hubs"', 'primary'),
        });
      return frame({
        title: 'You’ve been invited',
        body: `<div class="who">${sigil(hex(s.inv.pool), 64)}</div><label>What do you want to call them? Only you see this name.<input id="cname" placeholder="e.g. Alice"></label>`,
        footer: btn('Add contact', 'accept-invite', '', 'primary'),
      });
    case 'reply':
      return frame({
        title: 'Send this reply back',
        body: `<p>${esc(s.name || 'They')} don’t have a hub, so send them this reply through the same channel. When they open it, you’re connected.</p><textarea readonly rows="4">${esc(s.link)}</textarea><div class="qr">${qr(s.link)}</div>`,
        footer: share(s.link),
      });
    case 'pair':
      return pairScreen(s.inv);
    case 'channel': {
      const opts = [...app.contacts.values()].map((c) => `<label class="row check"><input type="checkbox" name="member" value="${c.pool}">${sigil(c.pool, 32)}<span>${esc(c.name)}</span></label>`).join('');
      return frame({
        title: 'New channel',
        body: `<p class="hint">Members are fixed when you create it. People can leave, but nobody can be added later.</p><div class="list">${opts}</div><label>Name (only you see it)<input id="chname"></label>`,
        footer: btn('Create channel', 'make-channel', '', 'primary'),
      });
    }
    case 'settings':
      return settings();
    case 'profile':
      return frame({
        title: 'Profile',
        body: `<p class="label">Identity metadata:</p><div class="who">${sigil(A.myPool(), 64)}${hashRows(A.myPool())}</div>
          <label>Display name<input id="dname" value="${esc(app.profile.name)}"></label>`,
        footer: btn('Save', 'save-name', '', 'primary'),
      });
    case 'security':
      return security();
    case 'devices':
      return devices();
    case 'prefs':
      return prefs();
    case 'hubs':
      return hubs(s.why);
    case 'recovery':
      return frame({
        title: 'Recovery code',
        body: `${s.replacing ? '<p class="note">Your current recovery code stops working once you save this one.</p>' : ''}
          <p>It settles disagreements between your devices, for example if a stolen device fights back. Write it down and keep it somewhere safe; it isn’t stored anywhere.</p>
          <p class="code">${s.code}</p><label>Type it again to confirm<input id="rconfirm" autocomplete="off"></label>`,
        footer: btn('I’ve saved it', 'confirm-recovery', '', 'primary'),
      });
    case 'resolve':
      return resolve();
    case 'sync':
      return frame({ title: syncTitle(), body: '<div id="sync-slot"></div>' });
    case 'camera':
      return frame({ title: 'Camera', body: '<div id="camera-slot"></div>', footer: `${btn('Take a photo', 'shutter', '', 'primary')}${btn('Paste a link', 'go', 'data-go="paste"')}` });
    case 'photo': {
      const convs = [...app.convs.values()].filter((c) => c.id !== A.selfConvId() && !c.left.includes(A.myPool())).sort((a, b) => b.last - a.last);
      const rows = convs
        .map((c) => `<button class="row" data-action="send-photo" data-conv="${c.id}">${c.kind === 1 ? sigil(c.peer!, 40) : '<span class="chan">#</span>'}<span class="row-text"><span>${esc(A.convTitle(c))}</span></span></button>`)
        .join('');
      return frame({
        title: 'Send the photo to…',
        body: `<img class="photo" src="${s.url}" alt="The photo you took">${rows ? `<nav class="list">${rows}</nav>` : '<p class="hint">You have no conversations yet. Invite someone first.</p>'}`,
        footer: btn('Retake', 'retake'),
      });
    }
  }
}

const share = (link: string): string =>
  `${'share' in navigator ? btn('Share…', 'share', `data-text="${esc(link)}"`, 'primary') : ''}${btn('Copy', 'copy', `data-text="${esc(link)}"`, 'share' in navigator ? '' : 'primary')}`;

function home(): string {
  const convs = [...app.convs.values()].filter((c) => c.id !== A.selfConvId()).sort((a, b) => b.last - a.last);
  const items = convs
    .map((c) => {
      const online = A.convOnline(c);
      const left = c.left.includes(A.myPool());
      const ico = c.kind === 1 ? sigil(c.peer!, 40) : '<span class="chan">#</span>';
      return `<button class="row conv-item" data-action="open" data-conv="${c.id}">${ico}<span class="row-text"><span class="ci-title">${esc(A.convTitle(c))}</span><span class="sub">${left ? 'You left' : online ? 'Online' : 'Offline: no hub online'}</span></span>${c.unread ? `<span class="badge">${c.unread}</span>` : ''}<span class="dot ${online ? 'on' : ''}"></span></button>`;
    })
    .join('');
  return frame({
    title: 'saymore',
    head: `<span class="home-brand">${ICON('hi', 32)}${WORDMARK('hw', 64)}</span>`,
    tools: `<button class="icon cam" data-action="go" data-go="camera" aria-label="Camera" title="Camera">${CAMERA_ICON}</button><button class="icon me" data-action="go" data-go="settings" aria-label="Settings" title="Settings">${sigil(A.myPool(), 32)}</button>`,
    body: items ? `<nav class="list">${items}</nav>` : '<div class="empty"><h2>Start by inviting someone</h2></div>',
    footer: `${btn('Invite someone', 'go', 'data-go="invite"', 'primary')}<div class="pair-row">${btn('New channel', 'go', `data-go="channel" ${app.contacts.size < 2 ? 'disabled title="A channel needs at least two contacts"' : ''}`)}</div>`,
  });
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
      const mine = m.pool === A.myPool();
      const dd = day(m.ts);
      const sep = dd !== lastDay ? `<div class="day">${dd}</div>` : '';
      lastDay = dd;
      let body = '';
      const ct = A.contentOf(m);
      if (ct.t === 'text') body = `<p>${esc(ct.text).replace(/\n/g, '<br>')}</p>`;
      else if (ct.t === 'attachment') body = attachment(c.id, ct.hash, ct.mime, ct.name, ct.size, ct.key);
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
          ? '<p class="hint">You offered a private chat.</p>'
          : forMe
            ? `<p>${esc(A.memberName(m.pool))} invited you to a private chat.</p>${btn('Accept', 'accept-private', `data-msg="${m.id}"`)}`
            : `<p class="hint">${esc(A.memberName(m.pool))} offered someone a private chat.</p>`;
      }
      const who = c.kind === 2 && !mine ? `<span class="who-name">${esc(A.memberName(m.pool))}</span>` : '';
      return `${sep}<div class="msg ${mine ? 'mine' : ''}">${who}${body}<span class="meta">${time(m.ts)} ${mine ? statusMark(m) : ''}</span></div>`;
    })
    .join('');
  void A.markRead(c.id);
  const via = online ? `Online via ${hubs.map((h) => (A.ownTickets().some((t) => hex(t.hub) === h.key) ? 'your hub' : 'their hub')).join(', ')}` : 'Offline: no hub online';
  return frame({
    title: esc(A.convTitle(c)),
    head: `${c.kind === 1 ? sigil(c.peer!, 32) : '<span class="chan small">#</span>'}<span class="bar-text"><b>${esc(A.convTitle(c))}</b><span class="sub">${esc(via)}</span></span>`,
    tools: `<button class="icon" title="Voice call" data-action="call" data-video="0" ${online && !left ? '' : 'disabled'} aria-label="Voice call">☎</button>
      <button class="icon" title="Video call" data-action="call" data-video="1" ${online && !left ? '' : 'disabled'} aria-label="Video call">▶</button>
      <button class="icon" title="Details" data-action="go" data-go="info" aria-label="Details">ⓘ</button>`,
    body: `<div id="messages" class="messages">${rows || '<p class="hint center">No messages yet.</p>'}</div>`,
    bottom: true,
    footer: left
      ? '<p class="hint">You left this channel.</p>'
      : `<form class="composer" data-action="send"><button type="button" class="icon" data-action="attach" title="Attach a file" aria-label="Attach a file">+</button>
      <textarea id="compose" rows="1" placeholder="Message" aria-label="Message"></textarea><button class="primary" type="submit">Send</button>
      <input type="file" id="file" hidden></form>`,
  });
}

function attachment(conv: string, hash: Uint8Array, mime: string, name: string, size: number, fileKey?: Uint8Array): string {
  const key = hex(hash);
  const url = app.blobUrls.get(key);
  const tr = app.transfers.get(key);
  const progress = tr ? `<progress value="${tr.done}" max="${tr.total}"></progress>` : '';
  if (url && mime.startsWith('image/')) return `<img class="att" src="${url}" alt="${esc(name)}">`;
  if (url && mime.startsWith('video/')) return `<video class="att" src="${url}" controls></video>`;
  if (url && mime.startsWith('audio/')) return `<audio src="${url}" controls></audio>`;
  if (url) return `<a class="file" href="${url}" download="${esc(name)}">${esc(name)}</a>`;
  return `<button class="file" data-action="download" data-conv="${conv}" data-hash="${key}" data-mime="${esc(mime)}" ${fileKey ? `data-fkey="${hex(fileKey)}"` : ''}>${esc(name)} <span class="sub">(${(size / 1e6).toFixed(1)} MB)</span></button>${progress}`;
}

function info(id: string): string {
  const c = app.convs.get(id);
  if (!c) return home();
  const rr = `<label class="row check"><input type="checkbox" data-action="toggle-rr" ${c.readReceipts ? 'checked' : ''}><span>Send read receipts here</span></label>`;
  if (c.kind === 1) {
    const ct = app.contacts.get(c.peer!);
    return frame({
      title: 'Contact',
      body: `<div class="who">${sigil(c.peer!, 64)}${hashRows(c.peer!)}</div><label>Name (only you see it)<input id="rename" value="${esc(ct?.name ?? '')}"></label>${rr}${
        A.ownedHubs().length && ct
          ? `<label class="row check"><input type="checkbox" data-action="share-hub" ${ct.shareHub ? 'checked' : ''}><span class="row-text"><span>Let ${esc(ct.name)} use my hub</span><span class="sub">Your hub can’t read their conversations, but it sees when they’re active and who they talk with.</span></span></label>`
          : ''
      }`,
      footer: btn('Save name', 'rename', '', 'primary'),
    });
  }
  const members = c.members
    .map(
      (p) =>
        `<li class="row">${sigil(p, 32)}<span class="row-text"><span>${esc(A.memberName(p))}</span>${c.left.includes(p) ? '<span class="sub">left</span>' : ''}</span>${p !== A.myPool() && !app.contacts.has(p) && !c.left.includes(p) ? btn('Private chat', 'private', `data-pool="${p}"`) : ''}</li>`,
    )
    .join('');
  return frame({
    title: 'Channel',
    body: `<label>Name (only you see it)<input id="rename" value="${esc(c.name ?? '')}"></label><h2>Members</h2><ul class="list">${members}</ul>${rr}`,
    footer: `${btn('Save name', 'rename', '', 'primary')}${c.left.includes(A.myPool()) ? '' : btn('Leave channel', 'leave', '', 'danger')}`,
  });
}

function settings(): string {
  const st = A.myState();
  const devs = st?.keys.filter((k) => k.role === A.Role.Device).length ?? 1;
  const hubsN = A.ownTickets().length;
  const weeks = app.fetchSettings.weeks;
  return frame({
    title: 'Settings',
    body: `<nav class="list">
      ${nav('Profile', 'profile', esc(app.profile.name || 'No display name'))}
      ${nav('Security', 'security', `${ui.lockAvailable ? (A.lockKind() === 'device' ? 'Device lock on · ' : 'Device lock off · ') : ''}Recovery code ${st?.recovery ? 'set' : 'not set'}`)}
      ${nav('Devices', 'devices', `${devs} device${devs === 1 ? '' : 's'}`)}
      ${nav('Sync preferences', 'prefs', `Recent conversations: ${weeks ? `${weeks} week${weeks === 1 ? '' : 's'}` : 'everything'}`)}
      ${nav('Hubs', 'hubs', hubsN ? `${hubsN} hub${hubsN === 1 ? '' : 's'}` : 'None')}
    </nav>`,
  });
}

function security(): string {
  const st = A.myState()!;
  const lock = ui.lockAvailable
    ? `<label class="row check"><input type="checkbox" data-action="device-lock" ${A.lockKind() === 'device' ? 'checked' : ''}><span class="row-text"><span>Lock with this device’s unlock</span><span class="sub">Face ID, fingerprint or screen lock, each time saymore opens</span></span></label>`
    : '';
  return frame({
    title: 'Security',
    body: `${lock}<p class="row">Recovery code: <b>${st.recovery ? 'set' : 'not set'}</b></p>`,
    footer: btn(st.recovery ? 'Regenerate recovery code' : 'Generate recovery code', 'recovery', '', st.recovery ? '' : 'primary'),
  });
}

function devices(): string {
  const st = A.myState()!;
  const devs = st.keys.filter((k) => k.role === A.Role.Device);
  const rows = devs
    .map((k) => {
      const h = hex(k.key);
      const mine = A.eq(k.key, A.myPub());
      const susp = A.isSuspended(st, k.key);
      const name = app.deviceNames[h] ?? `Device ${h.slice(0, 4)}`;
      const end = mine ? '<span class="this">(this device)</span>' : susp ? '<span class="this">suspended</span>' : btn('Suspend', 'suspend', `data-key="${h}"`, 'danger');
      return `<li class="row"><span class="row-text"><span><code class="date">${isoDay(k.added)}</code> ${esc(name)}</span></span>${end}</li>`;
    })
    .join('');
  const others = devs.some((k) => !A.eq(k.key, A.myPub()) && !A.isSuspended(st, k.key));
  return frame({
    title: 'Devices',
    body: `<ul class="list bullets">${rows}</ul>${others ? '<p class="hint">When you suspend a lost or stolen device, it can no longer send or receive messages as you. It is automatically removed after 7 days, unless you add it back with a recovery code within that period.</p>' : ''}`,
    footer: `${btn('Link a new device', 'link-device', '', 'primary')}${devs.length > 1 ? btn('Sync with another device', 'sync') : ''}`,
  });
}

function prefs(): string {
  const f = app.fetchSettings;
  const weeks = ([[1, '1 week'], [2, '2 weeks'], [4, '4 weeks'], [0, 'Everything']] as const)
    .map(([v, l]) => `<option value="${v}" ${f.weeks === v ? 'selected' : ''}>${l}</option>`)
    .join('');
  return frame({
    title: 'Sync preferences',
    body: `<label>Sync recent conversations up to:<select id="fweeks" data-action="fetch-weeks">${weeks}</select></label>
      <label class="row check"><input type="checkbox" data-action="fetch-limit" ${f.limit ? 'checked' : ''}><span>Limit data transferred on low-bandwidth connections</span></label>`,
  });
}

function pairScreen(inv: Invite): string {
  const t = inv.tickets[0];
  const addrs = t?.rec.addrs ?? [];
  return frame({
    title: 'Add this hub?',
    body: `<p>This adds the hub at <b>${esc(addrs.join(', '))}</b> (port ${t?.rec.port}) to your identity. It will carry your conversations and hold messages while your devices are offline.</p>`,
    footer: btn('Add hub', 'pair', '', 'primary'),
  });
}

function hubs(why?: string): string {
  // Every hub this identity can use, in the order they were added: its own, and those contacts
  // share with it (D42). The device uses one at a time, kept while it works.
  const inUse = A.ownHubOrder();
  const off = A.offeredHubs().filter((o) => !inUse.some((t) => A.eq(t.hub, o.ticket.hub)));
  const row = (t: Ticket, from: string | undefined, on: boolean): string => {
    const k = hex(t.hub);
    const adm = app.hubAdmin.get(k);
    const s = A.hubState(k);
    const status = !on ? 'not used' : k === app.primaryHub ? (s === 'open' ? 'in use' : 'connecting') : 'standby';
    const last = adm?.last_external ? `confirmed reachable ${Math.round((Date.now() - Number(adm.last_external)) / 60000)} min ago` : 'not yet confirmed from another network';
    const head = `<p><b>${from ? `Shared by ${esc(A.memberName(from))}` : 'Your hub'}</b> <span class="dot ${on && s === 'open' ? 'on' : ''}"></span> ${status}</p><p class="sub">${esc(t.rec.addrs.join(', '))} · port ${t.rec.port}</p>`;
    if (from)
      return `<li class="hub">${head}<label class="row check"><input type="checkbox" data-action="use-hub" data-key="${k}" ${on ? 'checked' : ''}><span class="row-text"><span>Use this hub</span><span class="sub">${esc(A.memberName(from))} can’t read your conversations, but their hub sees when you’re active and who you talk with.</span></span></label></li>`;
    return `<li class="hub">${head}
        ${adm ? `<p class="sub">v${esc(adm.version ?? '')} · ${last} · ${(Number(adm.usage_bytes ?? 0) / 1e6).toFixed(1)} MB · calls up to ${esc(adm.call_cap ?? '?')}</p>` : ''}
        ${adm ? `<label>Keep history (days, 0 = forever)<input id="ret-${k}" value="${esc(adm.retention_days || '0')}"></label>` : ''}
        <div class="pair-row">${adm ? btn('Save', 'hub-save', `data-key="${k}"`) : s === 'open' ? btn('Details', 'hub-admin', `data-key="${k}"`) : ''}${btn('Remove', 'hub-remove', `data-key="${k}"`, 'danger')}</div></li>`;
  };
  const rows = [...inUse.map((t) => row(t, A.sharedBy(hex(t.hub)), true)), ...off.map((o) => row(o.ticket, o.from, false))].join('');
  const intro = rows ? `<ul class="list">${rows}</ul>` : `<p>${HUB_NEEDED}</p>`;
  return frame({
    title: 'Hubs',
    body: `${why ? `<p class="note">${esc(why)}</p>` : ''}${intro}
      <h2>Install a hub</h2>
      <p>On the Linux computer, unpack the download, then run:</p>
      <pre class="cmds">sudo ./install.sh
sudo -u saymore-hub saymore-hub pair</pre>
      <p>Scan the code it prints with saymore’s camera button, or open the link it prints.</p>`,
    footer: `<a class="button primary" href="${RELEASES}/saymore-hub-x86_64-linux.tar.gz" download>Download for x86-64</a><a class="button" href="${RELEASES}/saymore-hub-aarch64-linux.tar.gz" download>Download for ARM64</a>`,
  });
}

function resolve(): string {
  const st = A.myState()!;
  const parties = new Set<string>();
  for (const s of st.suspensions.filter((x) => x.contested)) {
    parties.add(hex(s.by));
    parties.add(hex(s.target));
  }
  const opts = [...parties].map((k) => `<label class="row check"><input type="checkbox" name="rm" value="${k}"><span>${k === hex(A.myPub()) ? 'This device' : esc(app.deviceNames[k] ?? `Device ${k.slice(0, 4)}`)}</span></label>`).join('');
  return frame({
    title: 'Settle with your recovery code',
    body: `<p>Choose the device(s) to remove.</p><div class="list">${opts}</div><label>Recovery code<input id="rcode" autocomplete="off"></label>`,
    footer: btn('Remove', 'resolve', '', 'danger'),
  });
}

function callView(): string {
  const call = app.call!;
  const vids = [...call.remote.keys()].map((id) => `<video autoplay playsinline data-stream="${id}"></video>`).join('');
  return `<div class="call"><div class="videos"><video autoplay playsinline muted data-stream="local" class="self"></video>${vids || '<p class="hint">Waiting for others to join…</p>'}</div>
    <div class="call-bar"><span>${call.participants.length} in call${call.direct ? ' · direct' : ' · via hub'}</span><button class="danger" data-action="hangup">Hang up</button></div></div>`;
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

// ---- events ---------------------------------------------------------------------------------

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

async function processPendingLink(): Promise<void> {
  const p = app.pendingLink;
  if (!p || !app.identity?.pool || A.isLocked()) return;
  app.pendingLink = null;
  try {
    if (p.kind === 'i') {
      const inv = A.inspectInvite(p.data);
      if (inv.kind === A.InviteKind.Device) A.notify('Devices now link by camera: Settings → Devices → Link a new device.', 'error');
      else if (inv.kind === A.InviteKind.HubPairing) push({ t: 'pair', inv });
      else push({ t: 'accept', inv });
    } else if (p.kind === 'r') {
      await A.acceptReply(p.data);
      A.notify('Connected.');
    } else if (p.kind === 'h') {
      push({ t: 'pair', inv: A.inspectInvite(p.data) });
    }
  } catch (e) {
    A.notify((e as Error).message, 'error');
  }
  render();
}

/// Screens reached by name from the "go" action.
const GO: Record<string, () => Screen> = {
  settings: () => ({ t: 'settings' }),
  profile: () => ({ t: 'profile' }),
  security: () => ({ t: 'security' }),
  devices: () => ({ t: 'devices' }),
  prefs: () => ({ t: 'prefs' }),
  hubs: () => ({ t: 'hubs' }),
  invite: () => ({ t: 'invite' }),
  paste: () => ({ t: 'paste' }),
  camera: () => ({ t: 'camera' }),
  channel: () => ({ t: 'channel' }),
  resolve: () => ({ t: 'resolve' }),
};

async function act(el: HTMLElement, e: Event): Promise<void> {
  const a = el.dataset.action!;
  const d = el.dataset;
  const s = top();
  switch (a) {
    case 'back':
      return pop();
    case 'go':
      if (d.go === 'info' && s.t === 'conv') return push({ t: 'info', conv: s.id });
      if (d.go === 'hubs') for (const t of A.ownedHubs()) A.refreshHubAdmin(hex(t.hub));
      return push(GO[d.go!]());
    case 'onb':
      ui.onboarding = d.step as typeof ui.onboarding;
      return render();
    case 'create-setup':
      return guarded(async () => {
        await A.createIdentity(val('dname'));
        await afterUnlock();
      });
    case 'join':
      // Everything else, the display name included, comes from the other device.
      return guarded(() => A.createDeviceKey());
    case 'unlock':
      return guarded(async () => {
        try {
          await A.unlockApp(A.lockKind() === 'pin' ? val('pin') : undefined);
        } catch {
          throw new Error(A.lockKind() === 'pin' ? 'That PIN isn’t right.' : 'saymore stays locked.');
        }
        await afterUnlock();
      });
    case 'dismiss-wiped':
      localStorage.removeItem('saymore-wiped');
      return render();
    case 'open':
      return push({ t: 'conv', id: d.conv! });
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
      return guarded(async () => swap(s, { t: 'invite', link: await A.createContactInvite(val('note')) }));
    case 'use-pasted': {
      const p = A.parseLink(val('pasted'));
      if (!p) return A.notify('That doesn’t look like an saymore link.', 'error');
      app.pendingLink = p;
      close(s);
      // The camera screen it was opened from is done too.
      if (top().t === 'camera') pop();
      return processPendingLink();
    }
    case 'accept-invite':
      return guarded(async () => {
        if (s.t !== 'accept') return;
        const name = val('cname');
        try {
          const reply = await A.acceptContactInvite(s.inv, name);
          if (reply) swap(s, { t: 'reply', link: reply, name });
          else {
            close(s);
            A.notify('Contact added.');
          }
        } catch (err) {
          // Only here, where it blocks what they're doing, does the app bring up hubs (§10.1).
          if ((err as Error).message !== 'needs-hub') throw err;
          swap(s, { t: 'hubs' });
        }
      });
    case 'accept-private':
      return guarded(async () => {
        const msg = [...app.msgs.values()].flat().find((m) => m.id === d.msg);
        if (!msg) return;
        const ct = A.contentOf(msg);
        if (ct.t !== 'private-invite') return;
        await A.acceptContactInvite(A.inspectInvite(ct.invite), A.memberName(msg.pool));
        A.notify('Private chat ready.');
      });
    case 'pair':
      return guarded(async () => {
        if (s.t !== 'pair') return;
        await A.pairHub(s.inv);
        close(s);
      });
    case 'make-channel':
      return guarded(async () => {
        const members = [...document.querySelectorAll<HTMLInputElement>('input[name=member]:checked')].map((x) => x.value);
        if (members.length < 2) throw new Error('Pick at least two contacts.');
        try {
          swap(s, { t: 'conv', id: await A.createChannel(members, val('chname')) });
        } catch (err) {
          if ((err as Error).message !== 'needs-hub') throw err;
          swap(s, { t: 'hubs' });
        }
      });
    case 'send': {
      e.preventDefault();
      const text = val('compose').trim();
      if (!text || s.t !== 'conv') return;
      // Nobody in the conversation has a hub: it can't carry messages, so say what's missing.
      if (!A.convTickets(app.convs.get(s.id)!).length) return push({ t: 'hubs' });
      (document.getElementById('compose') as HTMLTextAreaElement).value = '';
      return guarded(async () => void (await A.send(s.id, { t: 'text', text })));
    }
    case 'shutter':
      return guarded(async () => {
        if (s.t !== 'camera') return;
        const blob = await takePhoto();
        if (!blob) throw new Error('The camera isn’t ready yet.');
        swap(s, { t: 'photo', blob, url: URL.createObjectURL(blob) });
      });
    case 'retake':
      if (s.t === 'photo') swap(s, { t: 'camera' });
      return;
    case 'send-photo':
      return guarded(async () => {
        if (s.t !== 'photo') return;
        const conv = app.convs.get(d.conv!);
        if (!conv) return;
        if (!A.convTickets(conv).length) return swap(s, { t: 'hubs' });
        const stamp = new Date().toISOString().slice(0, 19).replace(/[T:]/g, '-');
        await A.sendFile(conv.id, new File([s.blob], `photo-${stamp}.jpg`, { type: 'image/jpeg' }));
        swap(s, { t: 'conv', id: conv.id });
      });
    case 'attach':
      document.getElementById('file')?.click();
      return;
    case 'download':
      return guarded(async () => void (await A.blobUrl(d.conv!, unhex(d.hash!), d.mime!, d.fkey ? unhex(d.fkey) : undefined)));
    case 'rename':
      return guarded(async () => {
        if (s.t !== 'info') return;
        const c = app.convs.get(s.conv)!;
        if (c.kind === 1) await A.renameContact(c.peer!, val('rename'));
        else await A.renameChannel(c.id, val('rename'));
        A.notify('Saved.');
      });
    case 'use-hub':
      return guarded(async () => void (await A.setHubUse(d.key!, (el as HTMLInputElement).checked)));
    case 'share-hub':
      if (s.t === 'info') {
        const peer = app.convs.get(s.conv)?.peer;
        if (peer) return guarded(async () => void (await A.setShareHub(peer, (el as HTMLInputElement).checked)));
      }
      return;
    case 'toggle-rr':
      if (s.t === 'info') await A.setReadReceipts(s.conv, (el as HTMLInputElement).checked);
      return;
    case 'leave':
      return guarded(async () => {
        if (s.t !== 'info') return;
        await A.leaveChannel(s.conv);
        close(s);
      });
    case 'private':
      return guarded(async () => {
        if (s.t !== 'info') return;
        await A.offerPrivateChat(s.conv, d.pool!);
        A.notify('Private chat offered.');
      });
    case 'save-name':
      return guarded(async () => {
        await A.setDisplayName(val('dname'));
        A.notify('Saved.');
      });
    case 'device-lock': {
      const on = (el as HTMLInputElement).checked;
      return guarded(async () => {
        try {
          await A.setDeviceLock(on);
        } catch (err) {
          if ((err as Error).message === 'no-prf') {
            ui.lockAvailable = false;
            throw new Error('This device’s unlock can’t protect saymore’s key, so the device lock isn’t available here.');
          }
          throw new Error(on ? 'The device lock wasn’t turned on.' : 'The device lock is still on.');
        }
      });
    }
    case 'fetch-weeks':
      await A.setFetchSettings({ weeks: Number((el as HTMLSelectElement).value) as A.FetchSettings['weeks'] });
      return;
    case 'fetch-limit':
      await A.setFetchSettings({ limit: (el as HTMLInputElement).checked });
      return;
    case 'recovery':
      return push({ t: 'recovery', code: newRecoveryCode(), replacing: !!A.myState()?.recovery });
    case 'confirm-recovery':
      return guarded(async () => {
        if (s.t !== 'recovery') return;
        const norm = (x: string): string => x.toUpperCase().replace(/[^A-Z0-9]/g, '');
        if (norm(val('rconfirm')) !== norm(s.code)) throw new Error('That doesn’t match. Check what you wrote down.');
        await A.confirmPresence();
        await A.setRecovery(s.code);
        if (s.next === 'link') swap(s, { t: 'sync', mode: 'link' });
        else {
          close(s);
          A.notify('Recovery code saved.');
        }
      });
    case 'link-device':
      if (!A.myState()?.recovery) return push({ t: 'recovery', code: newRecoveryCode(), replacing: false, next: 'link' });
      return push({ t: 'sync', mode: 'link' });
    case 'sync':
      return push({ t: 'sync', mode: 'sync' });
    case 'suspend':
      if (!confirm('Suspend this device? It can no longer send or receive messages as you. It is automatically removed after 7 days, unless you add it back with a recovery code within that period.')) return;
      return guarded(async () => void (await A.suspendKey(unhex(d.key!))));
    case 'contest':
      return guarded(async () => void (await A.contestSuspension()));
    case 'resolve':
      return guarded(async () => {
        const rm = [...document.querySelectorAll<HTMLInputElement>('input[name=rm]:checked')].map((x) => unhex(x.value));
        if (!rm.length) throw new Error('Choose at least one device.');
        await A.resolveDispute(val('rcode'), rm);
        close(s);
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
      if (s.t === 'conv') return guarded(async () => void (await A.startCall(s.id, d.video === '1')));
      return;
    case 'join-call':
      if (s.t !== 'conv' || s.id !== d.conv) ui.stack.push({ t: 'conv', id: d.conv! });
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
  void deviceLockAvailable().then((ok) => {
    ui.lockAvailable = ok;
    render();
  });
  document.addEventListener('saymore-recovery', () => {
    if (top().t === 'sync') ui.stack.pop();
    push({ t: 'recovery', code: newRecoveryCode(), replacing: false, next: 'link' });
  });
  const r = root();
  r.addEventListener('pointerdown', () => (pressed = true), true);
  const release = (): void => {
    if (!pressed) return;
    pressed = false;
    // After the click that this release produces.
    setTimeout(() => {
      if (deferred) {
        deferred = false;
        render();
      }
    }, 0);
  };
  window.addEventListener('pointerup', release, true);
  window.addEventListener('pointercancel', release, true);
  r.addEventListener('click', (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-action]');
    // Form controls act on change, not click: a re-render on click closes a select's list.
    if (!el || el.tagName === 'FORM' || el.tagName === 'SELECT' || (el.tagName === 'INPUT' && el.getAttribute('type') === 'checkbox')) return;
    void act(el, e);
  });
  r.addEventListener('change', (e) => {
    const el = e.target as HTMLElement;
    if (el.id === 'file') {
      const f = (el as HTMLInputElement).files?.[0];
      const s = top();
      if (f && s.t === 'conv') void guarded(() => A.sendFile(s.id, f));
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
      (document.querySelector('[data-action=unlock]') as HTMLElement | null)?.click();
    }
  });
  render();
}

export { processPendingLink };
