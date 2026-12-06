// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/dom — rendering the app into the page, and markup helpers.
//
// Spec (UX P8):
// - `mount(root, view, after)` renders `view()` into `root` whenever `rerender()` is called,
//   at most once per animation frame.
// - A render never replaces the element under a pressed pointer (the main button): it waits until
//   release, a context menu or the window losing focus.
// - Identical markup isn't re-applied (nothing under the user's finger or caret moves), and the
//   loader already showing (index.html's, at start) is kept rather than restarted.
// - On the same screen (same `key()`), typed values, checkbox states, focus, selection and the
//   body's scroll position survive; elements kept across renders (the camera, the sync card)
//   are put back in place of their `#…-slot` placeholders.
// - Helpers: `btn` (a button carrying data-action, disabled while busy), `navRow`, `checkRow`.
// Tests: tests/e2e/spec.spec.mjs (P8), tests/visual/states.spec.mjs.

import { esc } from '../lib/format.ts';

export { esc };

let pressed = false;
let deferred = false;
let scheduled = false;
let lastHtml = '';
let lastKey = '';
let root: HTMLElement;
let viewFn: () => { html: string; key: string };
let afterFn: () => void;
const slots = new Map<string, () => HTMLElement>();

/// Elements kept across renders: `<div id="NAME-slot">` is replaced by `make()`'s element.
export function slot(name: string, make: () => HTMLElement): string {
  slots.set(name, make);
  return `<div id="${name}-slot"></div>`;
}

export function mount(el: HTMLElement, view: () => { html: string; key: string }, after: () => void): void {
  root = el;
  viewFn = view;
  afterFn = after;
  // Only the main button: a right click opens a menu that takes its release, and a render
  // held back until some later release would leave the screen stale (a Back from that menu).
  el.addEventListener('pointerdown', (e) => (pressed = e.isPrimary && e.button === 0), true);
  const release = (): void => {
    if (!pressed) return;
    pressed = false;
    // After the click this release produces.
    setTimeout(() => {
      if (deferred) {
        deferred = false;
        rerender();
      }
    }, 0);
  };
  window.addEventListener('pointerup', release, true);
  window.addEventListener('pointercancel', release, true);
  // A long press that opens a menu, or the window losing focus, ends the press too.
  window.addEventListener('contextmenu', release, true);
  window.addEventListener('blur', release);
}

export function rerender(): void {
  if (scheduled) return;
  scheduled = true;
  queueMicrotask(() => {
    scheduled = false;
    renderNow();
  });
}

function renderNow(): void {
  if (!root) return;
  if (pressed) {
    deferred = true;
    return;
  }
  slots.clear();
  const { html, key } = viewFn();
  if (html === lastHtml && key === lastKey) return afterFn();
  // The loader stays the one already showing (index.html's at start), so it doesn't restart.
  if (html.startsWith('<div class="boot"') && root.firstElementChild?.classList.contains('boot')) {
    lastHtml = html;
    lastKey = key;
    return afterFn();
  }
  const same = key === lastKey;
  lastHtml = html;
  lastKey = key;
  const focused = document.activeElement as HTMLInputElement | null;
  const keep = same && focused?.id && root.contains(focused) ? { id: focused.id, start: focused.selectionStart, end: focused.selectionEnd } : null;
  const typed = new Map<string, string | boolean>();
  if (same)
    for (const el of root.querySelectorAll<HTMLInputElement>('input[id], textarea[id], input[name], select[id]')) {
      if (el.readOnly) continue;
      typed.set(el.type === 'checkbox' ? `${el.name}=${el.value}` : el.id, el.type === 'checkbox' ? el.checked : el.value);
    }
  const scroll = document.getElementById('body')?.scrollTop ?? 0;
  root.innerHTML = html;
  for (const el of root.querySelectorAll<HTMLInputElement>('input[id], textarea[id], input[name], select[id]')) {
    if (el.readOnly || el.type === 'file') continue;
    const v = typed.get(el.type === 'checkbox' ? `${el.name}=${el.value}` : el.id);
    if (typeof v === 'boolean' && el.name) el.checked = v;
    else if (typeof v === 'string') el.value = v;
  }
  if (keep) {
    const el = document.getElementById(keep.id) as HTMLInputElement | null;
    el?.focus();
    try {
      el?.setSelectionRange(keep.start, keep.end);
    } catch {
      /* not a text field */
    }
  }
  const body = document.getElementById('body');
  if (body) body.scrollTop = body.classList.contains('to-end') ? body.scrollHeight : same ? scroll : 0;
  for (const [name, make] of slots) {
    const placeholder = document.getElementById(`${name}-slot`);
    if (placeholder) placeholder.replaceWith(make());
  }
  afterFn();
}

/// P10: an action that takes time disables only its own buttons (the same action), not the
/// rest of the screen: sending a message never greys out "Leave channel".
const busy = new Map<string, number>();
let current = '';
export const actionStarting = (a: string): void => void (current = a);
export const isBusy = (a: string): boolean => (busy.get(a) ?? 0) > 0;
export function markBusy(on: boolean): string {
  const a = current;
  busy.set(a, Math.max(0, (busy.get(a) ?? 0) + (on ? 1 : -1)));
  rerender();
  return a;
}

export const btn = (label: string, action: string, attrs = '', kind = ''): string =>
  `<button type="button" class="${kind}" data-action="${action}" ${attrs} ${isBusy(action) ? 'disabled aria-busy="true"' : ''}>${label}</button>`;

export const navRow = (label: string, go: string, sub = ''): string =>
  `<button type="button" class="row nav" data-action="go" data-go="${go}"><span class="row-text"><span>${label}</span>${sub ? `<span class="sub">${sub}</span>` : ''}</span><span class="chev" aria-hidden="true">›</span></button>`;

/// A checkbox row; `note` is a one-line explanation under the label.
export const checkRow = (label: string, action: string, checked: boolean, note = '', attrs = ''): string =>
  `<label class="row check"><input type="checkbox" data-action="${action}" ${attrs} ${checked ? 'checked' : ''}><span class="row-text"><span>${label}</span>${note ? `<span class="sub">${note}</span>` : ''}</span></label>`;

export const val = (id: string): string => (document.getElementById(id) as HTMLInputElement | null)?.value ?? '';
