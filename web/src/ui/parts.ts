// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/parts — small pieces several screens use, and the action plumbing.
//
// Spec:
// - `hashRows(id)`: the 64-character ID in four rows of four groups of four, the first and last
//   groups highlighted (UX C3).
// - `qr(text)`: a QR code of the text, or nothing if it doesn't fit.
// - `share(link)`: Share… (primary, where the platform shares) and Copy.
// - `guarded(fn)`: runs an action with its own buttons disabled (P10); its error becomes an
//   error notice with the failing step's message.
// Tests: tests/unit/ui.test.mjs (hashRows), browser tests.

import * as A from '../domain/api.ts';
import { renderQrCodeSvg } from '../media/qr.ts';
import { sigilSvg } from '../media/sigil.ts';
import { btn, esc, markBusy } from './dom.ts';
import type { Screen } from './nav.ts';

export const sigil = (pool: string, px = 40): string => sigilSvg(pool, px);

export function hashRows(h: string): string {
  const groups = h.match(/.{4}/g) ?? [];
  const rows: string[] = [];
  for (let r = 0; r < groups.length; r += 4)
    rows.push(
      groups
        .slice(r, r + 4)
        .map((g, i) => (r + i === 0 || r + i === groups.length - 1 ? `<b>${g}</b>` : g))
        .join(' '),
    );
  return `<code class="hash" aria-label="${esc(h)}">${rows.join('<br>')}</code>`;
}

export function qr(text: string): string {
  try {
    return renderQrCodeSvg(text, 240);
  } catch {
    return '';
  }
}

export const share = (link: string): string =>
  `${'share' in navigator ? btn('Share…', 'share', `data-text="${esc(link)}"`, 'primary') : ''}${btn('Copy', 'copy', `data-text="${esc(link)}"`, 'share' in navigator ? '' : 'primary')}`;

export interface Ctx {
  el: HTMLElement;
  e: Event;
  d: DOMStringMap;
  s: Screen;
}
export type Action = (c: Ctx) => unknown;

export async function guarded(fn: () => Promise<unknown>): Promise<void> {
  markBusy(true);
  try {
    await fn();
  } catch (e) {
    A.notify((e as Error).message || String(e), 'error');
  } finally {
    markBusy(false);
  }
}
