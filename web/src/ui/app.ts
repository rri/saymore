// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/app — the interface: which screen shows, and what each action does.
//
// Spec:
// - Before the conversation list: ui/screens/start. Then the stack's top screen, the call
//   screen over it during a call, and the notices.
// - Actions are `data-action` attributes; clicks act, except on forms (submit), selects and
//   checkboxes (change) — a re-render on click would close a select's list.
// - After each render: call streams are attached, the conversation on top is marked read (never
//   during rendering), the title shows the unread count, kept elements resume.
// Tests: tests/e2e/*.spec.mjs, tests/visual/states.spec.mjs.

import { newRecoveryCode } from '../crypto/keys.ts';
import * as A from '../domain/api.ts';
import { app, subscribe } from '../domain/state.ts';
import { cameraAttached } from '../media/camera.ts';
import { actionStarting, mount, rerender, slot } from './dom.ts';
import { frame, notices, ui } from './frame.ts';
import { syncBack, watchBack } from './history.ts';
import { type Screen, onChange, onEnter, onLeave, pop, push, stack, top } from './nav.ts';
import { type Action, type Ctx, guarded } from './parts.ts';
import { attachMedia, callView, conversation, convActions, home, info, newChannel } from './screens/convs.ts';
import { accept, camera, invite, linkActions, pair, paste, photo, processPendingLink, reply } from './screens/links.ts';
import { devices, hubs, notifications, prefs, profile, recovery, resolve, security, settings, settingsActions } from './screens/settings.ts';
import { startActions, startDepth, startReopener, startView } from './screens/start.ts';
import { startSync, stopSync, syncAttached, syncElement, syncTitle } from './screens/sync.ts';

async function afterUnlock(): Promise<void> {
  A.connectHubs();
  await processPendingLink();
}

function screen(s: Screen): string {
  switch (s.t) {
    case 'home':
      return home();
    case 'conv':
      return app.convs.has(s.id) ? conversation(app.convs.get(s.id)!) : home();
    case 'info':
      return info(s.conv);
    case 'invite':
      return invite(s.link);
    case 'paste':
      return paste();
    case 'accept':
      return accept(s.inv);
    case 'reply':
      return reply(s.link, s.name);
    case 'pair':
      return pair(s.inv);
    case 'channel':
      return newChannel();
    case 'settings':
      return settings();
    case 'profile':
      return profile();
    case 'security':
      return security();
    case 'devices':
      return devices();
    case 'prefs':
      return prefs();
    case 'notifications':
      return notifications();
    case 'hubs':
      return hubs();
    case 'recovery':
      return recovery(s.code, s.replacing);
    case 'resolve':
      return resolve();
    case 'sync':
      return frame({ title: syncTitle(), body: slot('sync', syncElement) });
    case 'camera':
      return camera();
    case 'photo':
      return photo(s.url);
  }
}

/// The start step showing ('' once past them), and the app's depth for the history (ui/history).
let preKey = '';
let depth = 0;

function view(): { html: string; key: string } {
  const pre = startView(afterUnlock);
  preKey = pre?.key ?? '';
  depth = pre ? startDepth(pre.key) : stack.length - 1;
  const html = pre ? pre.html : `<div class="app">${screen(top())}</div>${app.call ? callView(notices()) : ''}`;
  return { html, key: pre ? pre.key : `${stack.length}:${top().t}` };
}

function after(): void {
  syncBack(depth);
  attachMedia();
  syncAttached();
  cameraAttached();
  const s = top();
  if (!startView(afterUnlock) && s.t === 'conv' && document.visibilityState === 'visible') void A.markRead(s.id);
  const unread = [...app.convs.values()].reduce((n, c) => n + c.unread, 0);
  document.title = unread ? `(${unread}) saymore` : 'saymore';
}

const GO: Record<string, (s: Screen) => Screen> = {
  settings: () => ({ t: 'settings' }),
  profile: () => ({ t: 'profile' }),
  security: () => ({ t: 'security' }),
  devices: () => ({ t: 'devices' }),
  prefs: () => ({ t: 'prefs' }),
  notifications: () => ({ t: 'notifications' }),
  hubs: () => ({ t: 'hubs' }),
  invite: () => ({ t: 'invite' }),
  paste: () => ({ t: 'paste' }),
  camera: () => ({ t: 'camera' }),
  channel: () => ({ t: 'channel' }),
  resolve: () => ({ t: 'resolve' }),
  info: (s) => (s.t === 'conv' ? { t: 'info', conv: s.id } : s),
};

const actions: Record<string, Action> = {
  back: () => pop(),
  go: ({ d, s }) => {
    if (d.go === 'hubs') for (const t of A.ownedHubs()) A.hubAdmin(A.hex(t.hub));
    const next = GO[d.go!]?.(s);
    if (next && next !== s) push(next);
  },
  update: () => ui.updateReady?.(),
  // A notice's button: it closes the notice, then takes its step (if it has one).
  notice: ({ d }) => {
    const n = app.notices.find((x) => x.id === Number(d.id));
    const a = n?.actions[Number(d.i)];
    if (!n || !a) return;
    A.dismissNotice(n.id);
    if (a.run) return guarded(async () => a.run!());
  },
  ...startActions(afterUnlock),
  ...convActions,
  ...linkActions,
  ...settingsActions,
};

async function act(el: HTMLElement, e: Event): Promise<void> {
  const fn = actions[el.dataset.action!];
  if (!fn) return;
  const ctx: Ctx = { el, e, d: el.dataset, s: top() };
  actionStarting(el.dataset.action!);
  await fn(ctx);
}

/// A verified update is waiting (F3).
export function setUpdate(apply: () => void, info: string): void {
  ui.updateReady = apply;
  ui.updateInfo = info;
  rerender();
}

// Screens that run something start it when they come on top, and stop it when they go.
onEnter((s) => {
  if (s.t === 'sync') startSync(s.mode, () => pop(), s.camera);
});
onLeave((s) => {
  if (s.t === 'sync') stopSync();
});
onChange(() => rerender());

/// How Forward reopens the screen showing, after a Back: not a photo preview (its image is
/// released on leaving) or a recovery code (it isn't shown again by itself).
function reopener(): (() => void) | null {
  if (preKey) return startReopener(preKey);
  const s = top();
  if (stack.length < 2 || s.t === 'photo' || s.t === 'recovery') return null;
  return () => push(s);
}

/// A notification tapped (round 7): open its conversation once saymore is open and unlocked,
/// and answer its call if asked to.
let opening: { conv: string; answer: boolean } | null = null;
function takeOpening(): void {
  const o = opening;
  if (!o || !app.ready || A.isLocked() || !app.identity?.pool) return;
  opening = null;
  if (!o.conv || !app.convs.has(o.conv)) return;
  const t = top();
  if (!(t.t === 'conv' && t.id === o.conv)) push({ t: 'conv', id: o.conv });
  if (o.answer) A.answerWhenRinging(o.conv);
}

export function start(root: HTMLElement): void {
  watchBack(reopener);
  const q = new URLSearchParams(location.search);
  if (q.has('open')) {
    opening = { conv: q.get('open') ?? '', answer: q.get('answer') === '1' };
    history.replaceState(history.state, '', location.pathname);
  }
  navigator.serviceWorker?.addEventListener('message', (e) => {
    if (e.data?.t !== 'open') return;
    opening = { conv: String(e.data.conv ?? ''), answer: !!e.data.answer };
    takeOpening();
  });
  subscribe(takeOpening);
  // A link opened in a tab where saymore already runs: only the address's fragment changes, so
  // nothing reloads. Take it out of the address bar (T30) and handle it as at start.
  addEventListener('hashchange', () => {
    const link = A.parseLink(location.hash);
    if (!link) return;
    history.replaceState(history.state, '', location.pathname + location.search);
    app.pendingLink = link;
    if (app.identity?.pool && !A.isLocked()) void processPendingLink();
    rerender();
  });
  // The device lock closes the app after a minute out of view (D37).
  let hiddenAt = 0;
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') hiddenAt = Date.now();
    else if (hiddenAt && Date.now() - hiddenAt >= A.LOCK_AFTER_MS) A.lockScreen();
  });
  mount(root, view, after);
  subscribe(rerender);
  document.addEventListener('saymore-recovery', () => {
    if (top().t === 'sync') pop();
    push({ t: 'recovery', code: newRecoveryCode(), replacing: false, next: 'link' });
  });
  root.addEventListener('click', (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-action]');
    // Fields act on change (checkboxes, selects, names that save as typed), forms on submit.
    if (!el || ['FORM', 'SELECT', 'INPUT', 'TEXTAREA'].includes(el.tagName)) return;
    void act(el, e);
  });
  // One file input for the app's life, outside the rendered page: a render while the file
  // picker is open would otherwise replace it and lose the choice.
  const file = document.createElement('input');
  file.type = 'file';
  file.id = 'file';
  file.hidden = true;
  document.body.append(file);
  file.addEventListener('change', () => {
    const f = file.files?.[0];
    const s = top();
    file.value = '';
    if (f && s.t === 'conv') void guarded(() => A.sendFile(s.id, f));
  });
  root.addEventListener('change', (e) => {
    const el = e.target as HTMLElement;
    if (el.dataset.action) void act(el, e);
  });
  root.addEventListener('submit', (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-action]');
    if (el) void act(el, e);
  });
  root.addEventListener('keydown', (e) => {
    const t = e.target as HTMLElement;
    if (t.id === 'compose' && e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      t.closest('form')?.requestSubmit();
    } else if (t.id === 'pin' && e.key === 'Enter') document.querySelector<HTMLElement>('[data-action=unlock]')?.click();
  });
  document.addEventListener('visibilitychange', () => rerender());
  rerender();
}
