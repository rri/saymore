// SPDX-License-Identifier: AGPL-3.0-only
// Formatting for people (web/src/lib/format.ts): when someone was last seen (UX H1, round 8).
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as esbuild from 'esbuild';

const dir = mkdtempSync(join(tmpdir(), 'saymore-format-'));
after(() => rmSync(dir, { recursive: true, force: true }));
await esbuild.build({ entryPoints: ['web/src/lib/format.ts'], bundle: true, format: 'esm', outdir: dir, logLevel: 'error' });
const F = await import(join(dir, 'format.js'));

test('last seen: just now, minutes, a time today, yesterday, then the date', () => {
  const now = new Date(2026, 11, 7, 15, 30).getTime();
  assert.equal(F.lastSeen(now - 20_000, now), 'Last seen just now');
  assert.equal(F.lastSeen(now - 5 * 60_000, now), 'Last seen 5 min ago');
  const today = new Date(2026, 11, 7, 9, 5).getTime();
  assert.equal(F.lastSeen(today, now), `Last seen ${F.clock(today)}`);
  const yesterday = new Date(2026, 11, 6, 22, 40).getTime();
  assert.equal(F.lastSeen(yesterday, now), `Last seen yesterday ${F.clock(yesterday)}`);
  assert.equal(F.lastSeen(new Date(2026, 10, 30, 8, 0).getTime(), now), 'Last seen 2026-11-30');
  // Short, for a conversation's bar.
  assert.equal(F.lastSeen(today, now, true), `Seen ${F.clock(today)}`);
  assert.equal(F.lastSeen(yesterday, now, true), 'Seen yesterday');
  assert.equal(F.lastSeen(now - 5 * 60_000, now, true), 'Seen 5 min ago');
});
