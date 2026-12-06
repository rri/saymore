// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/nav — the screen stack (UX P4).
//
// Spec:
// - The conversation list is the bottom of the stack and is never popped.
// - `push` opens a screen on top; `pop` (Back) closes the top one only.
// - `swap(from, to)` replaces a screen with the next step of its task; `close(s)` removes a
//   screen whose task is done. Both act on that screen wherever it is: an action finishing after
//   the user moved on never closes or replaces the screen they're looking at.
// - Screens may have enter/leave hooks (start/stop a camera or a sync); `enter` runs when a
//   screen comes on top through push or swap, `leave` when it's removed.
// Tests: tests/unit/ui.test.mjs.

export type Screen =
  | { t: 'home' }
  | { t: 'conv'; id: string }
  | { t: 'info'; conv: string }
  | { t: 'invite'; link?: string }
  | { t: 'paste' }
  | { t: 'accept'; inv: import('../proto/link.ts').Invite }
  | { t: 'reply'; link: string; name: string }
  | { t: 'pair'; inv: import('../proto/link.ts').Invite }
  | { t: 'channel' }
  | { t: 'settings' }
  | { t: 'profile' }
  | { t: 'security' }
  | { t: 'devices' }
  | { t: 'prefs' }
  | { t: 'notifications' }
  | { t: 'hubs' }
  | { t: 'recovery'; code: string; replacing: boolean; next?: 'link' }
  | { t: 'resolve' }
  | { t: 'sync'; mode: 'sync' | 'link'; camera?: boolean }
  | { t: 'camera' }
  | { t: 'photo'; blob: Blob; url: string };

type Hook = (s: Screen) => void;
const hooks: { enter: Hook[]; leave: Hook[]; change: (() => void)[] } = { enter: [], leave: [], change: [] };
export const onEnter = (f: Hook): void => void hooks.enter.push(f);
export const onLeave = (f: Hook): void => void hooks.leave.push(f);
export const onChange = (f: () => void): void => void hooks.change.push(f);

export const stack: Screen[] = [{ t: 'home' }];
export const top = (): Screen => stack[stack.length - 1];

const changed = (): void => hooks.change.forEach((f) => f());
const enter = (s: Screen): void => hooks.enter.forEach((f) => f(s));
const leave = (s: Screen): void => hooks.leave.forEach((f) => f(s));

export function push(s: Screen): void {
  stack.push(s);
  enter(s);
  changed();
}

export function pop(): void {
  if (stack.length > 1) leave(stack.pop()!);
  changed();
}

export function swap(from: Screen, to: Screen): void {
  const i = stack.indexOf(from);
  if (i < 0) return;
  leave(from);
  stack[i] = to;
  if (i === stack.length - 1) enter(to);
  changed();
}

export function close(s: Screen): void {
  const i = stack.indexOf(s);
  if (i > 0) {
    leave(s);
    stack.splice(i, 1);
  }
  changed();
}

/// Back to the conversation list (after an identity change, say).
export function reset(): void {
  while (stack.length > 1) leave(stack.pop()!);
  changed();
}
