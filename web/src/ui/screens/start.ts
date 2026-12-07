// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/screens/start — screens before the conversation list (UX §3.1): opening, storage
// unavailable (W5), reset (W4), the iOS gate (W3), welcome (W1), setup (W2), joining (J1) and
// the lock (L1).

import * as A from '../../domain/api.ts';
import { app } from '../../domain/state.ts';
import { btn, checkRow, esc, slot, val } from '../dom.ts';
import { ICON, ICONS, LOADER, WORDMARK, notices, single } from '../frame.ts';
import type { Action } from '../parts.ts';
import { guarded } from '../parts.ts';
import { startSync, stopSync, syncActive, syncElement, syncJoining, syncTitle } from './sync.ts';

const state = { step: 'welcome' as 'welcome' | 'create', unlocking: false, pasting: false, notify: true };

export const isIos = (): boolean => /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const isStandalone = (): boolean => matchMedia('(display-mode: standalone)').matches || (navigator as unknown as { standalone?: boolean }).standalone === true;

/// The screen before the conversation list, if one applies; with its render key.
export function startView(afterUnlock: () => Promise<void>): { html: string; key: string } | null {
  if (!app.ready) return { html: LOADER(), key: 'opening' };
  if (app.storageError)
    return {
      html: single({ title: 'Storage unavailable', body: `<p>${esc(app.storageError)}</p><p>saymore keeps your identity in this browser’s storage. Close other saymore tabs, check that this isn’t a private window, and reload.</p>` }),
      key: 'storage',
    };
  const wiped = localStorage.getItem('saymore-wiped');
  if (wiped && !app.identity) return { html: single({ title: 'This device was reset', body: `<p>${esc(wiped)}</p>`, footer: btn('OK', 'dismiss-wiped', '', 'primary') }), key: 'wiped' };
  if (isIos() && !isStandalone()) return { html: iosGate(), key: 'ios' };
  if (!app.identity) return { html: state.step === 'welcome' ? welcome() : setup(), key: `pre:${state.step}` };
  if (A.isLocked()) {
    if (A.lockKind() !== 'none') return { html: lock(), key: 'lock' };
    autoUnlock(afterUnlock);
    return { html: LOADER(), key: 'opening' };
  }
  // A new device that hasn't joined yet: the sync screen, linking it (J1). It stays there after
  // joining, for step 2.
  if (!app.identity.pool || syncJoining()) {
    if (!syncActive()) startSync('join', () => A.changed());
    const back = app.identity.pool ? false : 'data-action="cancel-join"';
    return { html: single({ title: syncTitle(), back, body: slot('sync', syncElement) }), key: 'join' };
  }
  return null;
}

/// For the system Back and Forward (ui/history): the steps before an identity that Back leaves
/// (setting up, linking this device) are one level above the welcome.
export const startDepth = (key: string): number => (key === 'pre:create' || (key === 'join' && !app.identity?.pool) ? 1 : 0);

/// How to reopen the step showing (by its render key), or null.
export function startReopener(key: string): (() => void) | null {
  if (key === 'pre:create')
    return () => {
      state.step = 'create';
      A.changed();
    };
  if (key === 'join' && !app.identity?.pool) return () => void guarded(() => A.createDeviceKey());
  return null;
}

function autoUnlock(afterUnlock: () => Promise<void>): void {
  if (state.unlocking) return;
  state.unlocking = true;
  void A.unlockApp()
    .then(afterUnlock)
    .catch((e) => A.notify((e as Error).message, 'error'))
    .finally(() => {
      state.unlocking = false;
      A.changed();
    });
}

/// W3: Safari on iPhone and iPad. A link always opens here, never in the Home Screen app (iOS
/// gives web apps no way to take links over), so a link is handed over by copying it.
function iosGate(): string {
  // The link was taken out of the address bar at once (T30): it's kept in pendingLink.
  const link = app.pendingLink ? A.linkUrl(location.origin + location.pathname, app.pendingLink) : '';
  if (link)
    return single({
      title: app.pendingLink!.kind === 'h' ? 'A hub pairing link' : 'You’ve been invited to saymore',
      body: `<p>On iPhone and iPad, links open in Safari, but saymore runs from your Home Screen. Take the link there:</p>
       <ol><li>Tap <b>Copy the link</b> below.</li>
       <li>Open <b>saymore</b> from your Home Screen. Don’t have it yet? Tap <b>Share</b> <span aria-hidden="true">↑</span> in Safari’s toolbar, then <b>Add to Home Screen</b>.</li>
       <li>In saymore, tap <b>I have an invite link</b> (or the link button ${ICONS.link.replace('<svg ', '<svg class="inline-icon" ')} on the conversation list) to paste it.</li></ol>`,
      footer: btn('Copy the link', 'copy', `data-text="${esc(link)}"`, 'primary'),
    });
  return single({
    title: 'Add saymore to your Home Screen',
    body: `<p>On iPhone and iPad, saymore keeps your identity only when it runs from your Home Screen. Safari erases websites’ data after a week without use.</p>
     <ol><li>Tap <b>Share</b> <span aria-hidden="true">↑</span> in Safari’s toolbar.</li><li>Choose <b>Add to Home Screen</b>.</li><li>Open saymore from your Home Screen.</li></ol>`,
  });
}

const welcome = (): string => `<div class="app"><div class="screen welcome">${notices()}
  <main class="body"><div class="brand">${ICON('wi', 96)}${WORDMARK('ww', 168)}</div>
  <p class="tagline">/ stay connected with family and friends /</p>
  ${app.pendingLink ? '<p class="note">You were invited. First, set up saymore on this device.</p>' : ''}
  ${state.pasting ? `<label>Paste the link<textarea id="pasted-invite" rows="4"></textarea></label>${btn('Use this link', 'use-invite', '', 'primary')}` : ''}</main>
  <footer class="actions">${btn('Set up a new identity on this device', 'onb', 'data-step="create"', 'primary')}${app.pendingLink ? '' : btn(`${ICONS.link.replace('<svg ', '<svg class="inline-icon" ')} I have an invite link`, 'paste-invite')}${btn('Link to my existing identity on another device', 'join')}</footer></div></div>`;

const setup = (): string =>
  single({
    title: 'Set up this device',
    back: 'data-action="onb" data-step="welcome"',
    body: `<label>Display name<input id="dname" autocomplete="name"></label>${A.pushSupported() ? checkRow('Turn on notifications', 'setup-push', state.notify, 'For messages and calls while saymore isn’t open') : ''}`,
    footer: btn('Continue', 'create-setup', '', 'primary'),
  });

function lock(): string {
  if (A.lockKind() === 'pin')
    // An older PIN-locked device: one last unlock converts it (D37).
    return single({ title: 'saymore is locked', body: '<label>PIN<input id="pin" type="password" inputmode="numeric" autocomplete="current-password"></label>', footer: btn('Unlock', 'unlock', '', 'primary') });
  return single({ title: 'saymore is locked', body: `<div class="brand">${ICON('li', 96)}</div>`, footer: btn('Unlock', 'unlock', '', 'primary') });
}

export function startActions(afterUnlock: () => Promise<void>): Record<string, Action> {
  return {
    onb: ({ d }) => {
      state.step = d.step as typeof state.step;
      A.changed();
    },
    'setup-push': ({ el }) => {
      state.notify = (el as HTMLInputElement).checked;
    },
    'create-setup': () =>
      guarded(async () => {
        // First, while the tap still counts: ask the system's permission for notifications. Not
        // waited for: a prompt left unanswered mustn't hold up the setup.
        if (state.notify && A.pushSupported()) void A.askPushAtSetup().catch(() => undefined);
        await A.createIdentity(val('dname'));
        await afterUnlock();
      }),
    // Linking this device: like setup, ask for notifications during the tap (they switch on once
    // the device has joined and its identity's hub connects); not waited for.
    join: () => {
      if (A.pushSupported()) void A.askPushAtSetup().catch(() => undefined);
      return guarded(() => A.createDeviceKey());
    },
    'cancel-join': () => {
      stopSync();
      return guarded(() => A.cancelJoin());
    },
    unlock: () =>
      guarded(async () => {
        const running = !!app.key;
        try {
          await A.unlockApp(A.lockKind() === 'pin' ? val('pin') : undefined);
        } catch {
          throw new Error(A.lockKind() === 'pin' ? 'That PIN isn’t right.' : 'saymore stays locked.');
        }
        // Over a running app, everything is connected already.
        if (!running) await afterUnlock();
      }),
    // W1: an invite brought from Safari (or anywhere) before there is an identity: from the
    // clipboard when the system allows it, else pasted by hand.
    'paste-invite': async () => {
      let text = '';
      try {
        text = await navigator.clipboard.readText();
      } catch {
        /* not allowed: paste by hand */
      }
      const link = A.parseLink(text);
      if (link) {
        app.pendingLink = link;
        state.pasting = false;
      } else state.pasting = true;
      A.changed();
    },
    'use-invite': () => {
      const link = A.parseLink(val('pasted-invite'));
      if (!link) return A.notify('That doesn’t look like a saymore link.', 'error');
      app.pendingLink = link;
      state.pasting = false;
      A.changed();
    },
    'dismiss-wiped': () => {
      localStorage.removeItem('saymore-wiped');
      A.changed();
    },
  };
}
