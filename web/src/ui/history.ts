// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/history — the system Back (the browser's, Android's back button or gesture, iOS's
// edge swipe) does what the screen's own Back does (UX P4).
//
// Spec:
// - While the screen shows a Back button, one history entry sits above the page's own: the
//   system Back takes it, and the app presses its Back button in answer, so every screen keeps
//   its own meaning of Back (close the screen, return to the welcome, cancel linking).
// - One entry, however deep the stack: the app's stack stays the only record of the screens.
// - With no Back button (the conversation list, the welcome screen, a step that must be
//   finished) there is no entry, and the system Back does what it does outside the app.
// - Forward through history opens nothing.
// Tests: tests/e2e/back.spec.mjs.

const KEY = 'saymoreBack';
let entry = false;
/// Traversals the app started itself (taking its entry away), not the user's Back.
let own = 0;

const backButton = (): HTMLButtonElement | null => document.querySelector<HTMLButtonElement>('#app .bar button.back');
const isEntry = (state: unknown): boolean => !!(state as Record<string, unknown> | null)?.[KEY];

/// After every render: an entry while there's a Back button, none otherwise.
export function syncBack(): void {
  if (own) return;
  const want = !!backButton();
  if (want && !entry) {
    history.pushState({ [KEY]: true }, '');
    entry = true;
  } else if (!want && entry) {
    entry = false;
    own++;
    history.back();
  }
}

export function watchBack(): void {
  entry = isEntry(history.state);
  addEventListener('popstate', (e: PopStateEvent) => {
    entry = isEntry(e.state);
    if (own) own--;
    else if (!entry) backButton()?.click();
    // The screen Back led to may have a Back button of its own (or may not have changed).
    setTimeout(syncBack, 0);
  });
}
