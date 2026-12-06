// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/history — the system Back and Forward (the browser's, Android's back button or
// gesture, iOS's edge swipes) move between the app's screens (UX P4).
//
// Spec:
// - The app has a depth: how many Backs lead to its bottom (the conversation list, or the welcome
//   before an identity). The history holds one entry per level above the page's own, each
//   marked with its depth; the app adds and takes entries as its depth changes.
// - The system Back presses the screen's own Back button, so every screen keeps its meaning of
//   Back (close the screen, return to the welcome, cancel linking). A jump of several entries
//   presses it once per level. Where a screen has no Back button, nothing changes and the entry
//   is put back.
// - Every Back, the system's or the button, remembers how to reopen the screen it left; Forward
//   reopens the last one. Opening a screen any other way forgets them, as a browser does. A
//   screen that can't be reopened (a photo preview, a recovery code), or one that closed by
//   itself, leaves Forward with nothing: it is taken back at once.
// - With depth 0 there is no entry, and the system Back does what it does outside the app.
// Tests: tests/e2e/back.spec.mjs.

export type Reopen = () => void;

const KEY = 'saymoreDepth';
/// The app's depth, as last rendered.
let depth = 0;
/// The current history entry's depth.
let at = 0;
/// Traversals the app started itself, still to arrive.
let own = 0;
/// Where the user's Back or Forward asked to go, while the app gets there.
let goal: number | null = null;
/// A Back pressed or a screen reopened, until the depth changes.
let waiting = false;
let reopening = false;
let waitTimer = 0;
/// Screens Forward reopens, the last left on top.
let redo: Reopen[] = [];
/// How to reopen the screen a Back button was pressed on (undefined: no press).
let pressed: Reopen | null | undefined;
let reopener: () => Reopen | null = () => null;

const backButton = (): HTMLButtonElement | null => document.querySelector<HTMLButtonElement>('#app .bar button.back');
const entryDepth = (state: unknown): number => {
  const d = (state as Record<string, unknown> | null)?.[KEY];
  return typeof d === 'number' ? d : 0;
};

/// `capture` says how to reopen the screen showing now, or null.
export function watchBack(capture: () => Reopen | null): void {
  reopener = capture;
  at = entryDepth(history.state);
  document.addEventListener(
    'click',
    (e) => {
      if ((e.target as Element | null)?.closest?.('#app .bar button.back')) pressed = reopener();
    },
    true,
  );
  addEventListener('popstate', (e: PopStateEvent) => {
    at = entryDepth(e.state);
    if (own) {
      own--;
      return;
    }
    goal = at;
    step();
  });
}

/// After every render, with the app's depth.
export function syncBack(d: number): void {
  if (d !== depth) {
    if (d < depth) {
      // A Back: remember the screen it left, if a button was pressed and it can be reopened.
      if (pressed) redo.push(pressed);
      else redo = [];
    } else if (!reopening) redo = [];
    depth = d;
    pressed = undefined;
    waiting = reopening = false;
    clearTimeout(waitTimer);
  }
  step();
}

function step(): void {
  if (own || waiting) return;
  if (goal !== null) {
    if (depth > goal) {
      const b = backButton();
      if (b) return wait(() => b.click());
    } else if (depth < goal) {
      const r = redo.pop();
      if (r) {
        reopening = true;
        return wait(r);
      }
    }
    goal = null;
  }
  // The history follows the app.
  if (depth > at) {
    for (let i = at + 1; i <= depth; i++) history.pushState({ [KEY]: i }, '');
    at = depth;
  } else if (depth < at) {
    own++;
    history.go(depth - at);
    at = depth;
  }
}

/// Acts, then waits for the depth to change; if it doesn't (the action declined), gives up the
/// user's goal and puts the history back in line.
function wait(act: () => void): void {
  waiting = true;
  waitTimer = window.setTimeout(() => {
    waiting = reopening = false;
    goal = null;
    step();
  }, 1500);
  act();
}
