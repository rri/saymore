// SPDX-License-Identifier: AGPL-3.0-only
// The LT fountain code (web/src/media/fountain.ts) rebuilds payloads from frames caught in any order,
// with frames missed, and needs only a few frames more than the payload's block count.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as esbuild from 'esbuild';

const dir = mkdtempSync(join(tmpdir(), 'saymore-fountain-'));
after(() => rmSync(dir, { recursive: true, force: true }));
await esbuild.build({ entryPoints: ['web/src/media/fountain.ts'], bundle: true, format: 'esm', outdir: dir, logLevel: 'error' });
const { FountainEncoder, FountainDecoder } = await import(join(dir, 'fountain.js'));

let seed = 7;
const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
const payload = (n) => Uint8Array.from({ length: n }, () => Math.floor(rnd() * 256));

/// Frames needed when the camera misses `miss` of them and joins `skip` frames in.
function receive(data, { miss = 0, skip = 0 } = {}) {
  const enc = new FountainEncoder(data, 520);
  const dec = new FountainDecoder();
  for (let i = 0; i < skip; i++) enc.frame();
  let used = 0;
  for (let i = 0; i < 100000 && !dec.done; i++) {
    const f = enc.frame();
    if (rnd() < miss) continue;
    dec.add(f);
    used++;
  }
  assert.ok(dec.done);
  assert.deepEqual([...dec.result()], [...data]);
  return { used, blocks: enc.blockCount };
}

test('small payloads and exact block sizes', () => {
  for (const n of [1, 100, 507, 508, 1014]) receive(payload(n));
});

test('all frames caught: the systematic pass is enough', () => {
  const { used, blocks } = receive(payload(50_000));
  assert.equal(used, blocks);
});

test('frames missed and a late start cost only a little more', () => {
  let extra = 0;
  let total = 0;
  for (let k = 0; k < 5; k++) {
    const { used, blocks } = receive(payload(60_000), { miss: 0.3, skip: 40 });
    extra += used - blocks;
    total += blocks;
  }
  assert.ok(extra / total < 0.05, `overhead ${(extra / total).toFixed(2)}`);
});

test('a new stream replaces a half-read one', () => {
  const a = new FountainEncoder(payload(3000), 520);
  const b = new FountainEncoder(payload(2000), 520);
  const dec = new FountainDecoder();
  dec.add(a.frame());
  dec.add(a.frame());
  while (!dec.done) dec.add(b.frame());
  assert.equal(dec.result().length, 2000);
  assert.equal(dec.add(Uint8Array.of(1, 2, 3)), false);
});
