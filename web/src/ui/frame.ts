// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/frame — the frame every screen shares (UX §2), brand marks and icons.
//
// Spec:
// - `frame(parts)`: bar (Back unless at the bottom or a one-off screen, title or custom head,
//   tool icons), banners, the body, the footer of actions.
// - Banners in order (F2): joining, suspended (Contest), dispute (Settle), proposals (Approve /
//   Ignore), the update offer (F3, on every screen), incoming calls (CA2: "<name> is calling",
//   plus "in <channel>" for channels; Join / Dismiss).
// - Notices (F4): a live region of toasts.
// - Icons are inline SVG at one size; brand marks are inline (no extra requests).
// Tests: tests/e2e/spec.spec.mjs, tests/visual/states.spec.mjs.

import * as A from '../domain/api.ts';
import { app } from '../domain/state.ts';
import { btn, esc } from './dom.ts';
import { stack } from './nav.ts';

export const ICON = (id: string, px: number): string =>
  `<svg class="brand-icon" width="${px}" height="${px}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="${id}a" x1="10" y1="10" x2="54" y2="54" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#7c3aed"/><stop offset="0.5" stop-color="#2563eb"/><stop offset="1" stop-color="#0891b2"/></linearGradient><linearGradient id="${id}b" x1="54" y1="10" x2="10" y2="54" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#e11d48"/><stop offset="0.5" stop-color="#f97316"/><stop offset="1" stop-color="#eab308"/></linearGradient></defs><path d="M12 12 L52 52" stroke="url(#${id}a)" stroke-width="7" stroke-linecap="round"/><path d="M52 12 L12 52" stroke="url(#${id}b)" stroke-width="7" stroke-linecap="round"/><path d="M32 21 L34.6 29.4 L43 32 L34.6 34.6 L32 43 L29.4 34.6 L21 32 L29.4 29.4 Z" fill="#facc15" stroke="#f97316" stroke-width="1.2" stroke-linejoin="round"/><circle cx="6" cy="6" r="2.4" fill="#7c3aed"/><circle cx="58" cy="58" r="2.4" fill="#0891b2"/><circle cx="58" cy="6" r="2.4" fill="#e11d48"/><circle cx="6" cy="58" r="2.4" fill="#eab308"/></svg>`;
export const WORDMARK = (id: string, px: number): string =>
  `<svg class="brand-word" width="${px}" height="${Math.round((px * 24) / 58)}" viewBox="0 0 58 24" role="img" aria-label="saymore"><defs><linearGradient id="${id}w" x1="0" y1="0" x2="58" y2="0" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#7c3aed"/><stop offset="0.55" stop-color="#2563eb"/><stop offset="1" stop-color="#0891b2"/></linearGradient></defs><g fill="none" stroke="url(#${id}w)" stroke-width="2.2" stroke-linecap="butt" stroke-linejoin="bevel"><path d="M4.3 8 L10.7 20 M10.7 8 L4.3 20"/><path d="M1.5 8 H6.5 M8.5 8 H13.5 M1.5 20 H6.5 M8.5 20 H13.5"/><path d="M18.2 8 L21.5 19.6 L24.8 8"/><path d="M15.5 8 H20.5 M22.5 8 H27.5"/><path d="M33 7 V20 M33 13.2 C34.4 9.8 36.8 8.5 40.5 8.7"/><path d="M29.5 8 H34.1 M29.5 20 H37.5"/><path d="M49 4 V17.3 C49 19.3 50.1 20 52 20 H55.5 M44.5 8 H54.5"/></g><circle cx="56.5" cy="4" r="1.3" fill="#e11d48"/></svg>`;

const svg = (path: string): string => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${path}</svg>`;
export const ICONS = {
  camera: '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="M3 8.5A1.5 1.5 0 0 1 4.5 7h2.6l1.6-2.2h6.6L16.9 7h2.6A1.5 1.5 0 0 1 21 8.5v9A1.5 1.5 0 0 1 19.5 19h-15A1.5 1.5 0 0 1 3 17.5z"/><circle cx="12" cy="13" r="3.6"/></svg>',
  phone: svg('<path d="M5 4h3l2 5-2.5 1.5a11 11 0 0 0 6 6L15 14l5 2v3a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2"/>'),
  video: svg('<rect x="3" y="6" width="13" height="12" rx="2"/><path d="M16 10l5-3v10l-5-3z"/>'),
  info: svg('<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>'),
  attach: svg('<path d="M12 5v14M5 12h14"/>'),
  back: svg('<path d="M15 5l-7 7 7 7"/>'),
};

/// The paragraph shown wherever a hub is missing (UX HB1, P5), verbatim.
export const HUB_NEEDED =
  'You don’t have a hub installed. To start a conversation, at least one person in the group must have a hub that is online and reachable. A hub is a background service that runs on an always-on computer such as a home server, required to establish a connection and keep messages for later delivery, when your devices are offline.';

export interface Parts {
  title: string;
  /// Replaces the plain title (the home brand, a conversation's contact).
  head?: string;
  tools?: string;
  body: string;
  footer?: string;
  /// The body scrolls to its end (a conversation).
  bottom?: boolean;
  /// A Back button: the stack's (default), an explicit action, or none.
  back?: string | false;
}

export function frame(p: Parts): string {
  const back = p.back === undefined ? (stack.length > 1 ? 'data-action="back"' : '') : p.back || '';
  return `<div class="screen">
    <header class="bar">${back ? `<button type="button" class="icon back" ${back} aria-label="Back">${ICONS.back}</button>` : ''}<div class="bar-title">${p.head ?? `<h1>${esc(p.title)}</h1>`}</div>${p.tools ?? ''}</header>
    ${banners()}
    <main class="body ${p.bottom ? 'to-end' : ''}" id="body">${p.body}</main>
    ${p.footer ? `<footer class="actions">${p.footer}</footer>` : ''}
  </div>`;
}

/// One plain screen outside the stack (welcome, lock, gates).
export const single = (p: Parts): string => `<div class="app">${frame({ back: false, ...p })}</div>`;

export const ui = { updateReady: null as null | (() => void), updateInfo: '' };

/// F3: offered on every screen, including welcome and lock.
export const updateBanner = (): string =>
  ui.updateReady ? `<div class="banner"><span class="banner-text">A new version of saymore is ready (${esc(ui.updateInfo)}).</span>${btn('Update', 'update')}</div>` : '';

export function banners(): string {
  if (!app.identity?.pool || A.isLocked()) return updateBanner();
  let out = '';
  const status = A.ownStatus();
  if (status === 'joining') out += '<div class="banner"><span class="banner-text">Waiting for your other device to approve this one…</span></div>';
  if (status === 'suspended') out += `<div class="banner danger"><span class="banner-text">One of your devices suspended this device. If that wasn’t you, contest it within 7 days.</span>${btn('Contest', 'contest')}</div>`;
  const st = A.myState();
  if (st?.suspensions.some((s) => s.contested)) out += `<div class="banner danger"><span class="banner-text">Your devices disagree about a suspension. Settle it with your recovery code.</span>${btn('Settle', 'go', 'data-go="resolve"')}</div>`;
  for (const [h, p] of app.proposals) out += `<div class="banner"><span class="banner-text">${esc(A.describeOp(p.op))}?</span>${btn('Approve', 'approve', `data-h="${h}"`)}${btn('Ignore', 'reject', `data-h="${h}"`)}</div>`;
  out += updateBanner();
  for (const [conv, c] of app.incomingCalls) {
    const cv = app.convs.get(conv);
    if (!cv) continue;
    const where = cv.kind === 2 ? ` in “${esc(A.convTitle(cv))}”` : '';
    out += `<div class="banner ok"><span class="banner-text">${esc(A.memberName(c.from))} is calling${where}.</span>${btn('Join', 'join-call', `data-conv="${conv}" data-video="${c.video === false ? '0' : '1'}"`)}${btn('Dismiss', 'dismiss-call', `data-conv="${conv}"`)}</div>`;
  }
  return out;
}

export const toasts = (): string =>
  `<div class="toasts" role="status" aria-live="polite">${app.notices.map((n) => `<div class="toast ${n.kind}">${esc(n.text)}</div>`).join('')}</div>`;
