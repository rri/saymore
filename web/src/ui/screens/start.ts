// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/screens/start — screens before the conversation list (UX §3.1): opening, storage
// unavailable (W5), reset (W4), the iOS gate (W3), welcome (W1), setup (W2), joining (J1) and
// the lock (L1).

import * as A from '../../domain/api.ts';
import { app } from '../../domain/state.ts';
import { btn, esc, slot, val } from '../dom.ts';
import { ICON, LOADER, WORDMARK, single, updateBanner } from '../frame.ts';
import type { Action } from '../parts.ts';
import { guarded } from '../parts.ts';
import { startSync, stopSync, syncActive, syncElement, syncJoining, syncTitle } from './sync.ts';

const state = { step: 'welcome' as 'welcome' | 'create', unlocking: false };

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

const welcome = (): string => `<div class="app"><div class="screen welcome">${updateBanner()}
  <main class="body"><div class="brand">${ICON('wi', 96)}${WORDMARK('ww', 168)}</div>
  <p class="tagline">/ stay connected with family and friends /</p>
  ${app.pendingLink ? '<p class="note">You were invited. First, set up saymore on this device.</p>' : ''}</main>
  <footer class="actions">${btn('Set up a new identity on this device', 'onb', 'data-step="create"', 'primary')}${btn('Link to my existing identity on another device', 'join')}</footer></div></div>`;

const setup = (): string =>
  single({
    title: 'Set up this device',
    back: 'data-action="onb" data-step="welcome"',
    body: '<label>Display name<input id="dname" autocomplete="name"></label>',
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
    'create-setup': () =>
      guarded(async () => {
        await A.createIdentity(val('dname'));
        await afterUnlock();
      }),
    join: () => guarded(() => A.createDeviceKey()),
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
    'dismiss-wiped': () => {
      localStorage.removeItem('saymore-wiped');
      A.changed();
    },
  };
}
