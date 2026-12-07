// SPDX-License-Identifier: AGPL-3.0-only
// Call frame encryption (D46): sealed frames open only with the sender's frame key, keep the
// codec header readable, and reject any change.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as esbuild from 'esbuild';

const dir = mkdtempSync(join(tmpdir(), 'saymore-unit-'));
after(() => rmSync(dir, { recursive: true, force: true }));
await esbuild.build({ entryPoints: ['web/src/crypto/callframes.ts'], bundle: true, format: 'esm', outdir: dir, logLevel: 'error' });
const K = await import(join(dir, 'callframes.js'));

const convKey = new Uint8Array(32).fill(7);
const conv = new Uint8Array(32).fill(1);
const kid = new Uint8Array(16).fill(9);
const alice = new Uint8Array(32).fill(0xa1);
const bob = new Uint8Array(32).fill(0xb2);

async function keysFor(me, members) {
  const recv = new Map();
  for (const d of members) recv.set(K.keyIndex(kid, d), await K.frameKey(convKey, conv, d));
  return { send: { kid: kid.slice(0, 8), tag: me.slice(0, 4), key: await K.frameKey(convKey, conv, me) }, recv };
}

test('a sealed video frame opens for every member and keeps its codec header', async () => {
  const a = await keysFor(alice, [alice, bob]);
  const b = await keysFor(bob, [alice, bob]);
  const frame = Uint8Array.from({ length: 200 }, (_, i) => i);
  const sealed = new Uint8Array(await K.sealFrame(frame.buffer, 'video', 'key', a, K.newCounter()));
  assert.equal(sealed.length, frame.length + 16 + K.TRAILER);
  assert.deepEqual(sealed.subarray(0, 10), frame.subarray(0, 10), 'the 10-byte key-frame header stays clear');
  assert.notDeepEqual(sealed.subarray(10, 40), frame.subarray(10, 40), 'the rest is encrypted');
  const opened = new Uint8Array(await K.openFrame(sealed.buffer, 'video', 'key', b));
  assert.deepEqual(opened, frame);
});

test('changed frames, unknown senders and missing keys are dropped', async () => {
  const a = await keysFor(alice, [alice, bob]);
  const sealed = new Uint8Array(await K.sealFrame(new Uint8Array(50).buffer, 'audio', undefined, a, K.newCounter()));
  const b = await keysFor(bob, [alice, bob]);
  for (const i of [0, 5, sealed.length - 1]) {
    const bad = sealed.slice();
    bad[i] ^= 1;
    assert.equal(await K.openFrame(bad.buffer, 'audio', undefined, b), null, `byte ${i} changed`);
  }
  const stranger = await keysFor(bob, [bob]);
  assert.equal(await K.openFrame(sealed.buffer, 'audio', undefined, stranger), null);
  assert.equal(await K.sealFrame(new Uint8Array(10).buffer, 'audio', undefined, { send: null, recv: new Map() }, K.newCounter()), null);
});

test('each sender has its own key, and counters never repeat a nonce', async () => {
  const k1 = await K.frameKey(convKey, conv, alice);
  const k2 = await K.frameKey(convKey, conv, bob);
  assert.notEqual(k1, k2);
  const c = K.newCounter();
  const seen = new Set();
  for (let i = 0; i < 1000; i++) seen.add(Buffer.from(c.next()).toString('hex'));
  assert.equal(seen.size, 1000);
  assert.equal(K.clearBytes('video', 'delta', 100), 3);
  assert.equal(K.clearBytes('audio', undefined, 100), 1);
  assert.equal(K.clearBytes('video', 'key', 4), 4);
});

test('T4: a replayed frame is dropped; reordered frames within the window are not', async () => {
  const a = await keysFor(alice, [alice, bob]);
  const b = await keysFor(bob, [alice, bob]);
  const ctr = K.newCounter();
  const frames = [];
  for (let i = 0; i < 5; i++) frames.push(await K.sealFrame(new Uint8Array(40).fill(i).buffer, 'audio', undefined, a, ctr));
  const seen = new Map();
  assert.ok(await K.openFrame(frames[1], 'audio', undefined, b, seen));
  assert.ok(await K.openFrame(frames[0], 'audio', undefined, b, seen), 'late but new');
  assert.equal(await K.openFrame(frames[1], 'audio', undefined, b, seen), null, 'replayed');
  assert.ok(await K.openFrame(frames[4], 'audio', undefined, b, seen));
  assert.equal(await K.openFrame(frames[4], 'audio', undefined, b, seen), null, 'replayed');
  // A forged frame doesn't move the window.
  const forged = new Uint8Array(frames[3].slice(0));
  forged[2] ^= 1;
  assert.equal(await K.openFrame(forged.buffer, 'audio', undefined, b, seen), null);
  assert.ok(await K.openFrame(frames[3], 'audio', undefined, b, seen));
});

// ---- H.264 (round 9) ----------------------------------------------------------------------------

/// A key frame as encoders give it: SPS, PPS, then two slices, each after a start code. The
/// slices' bodies hold zero runs, as real data can around its own escapes.
function h264Frame() {
  const body = (n, seed) => Uint8Array.from({ length: n }, (_, i) => (i % 7 === 0 ? 0 : (i * seed) & 0xff));
  return Uint8Array.from([
    0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0xda, 0x01, 0x40,
    0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80,
    0, 0, 1, 0x65, 0x88, ...body(300, 13),
    0, 0, 1, 0x65, 0x41, ...body(200, 29),
  ]);
}

/// Whether bytes hold anything a packetizer would take for a start code: 00 00 00, 00 00 01 or
/// 00 00 02 (00 00 03 is H.264's own escape).
const hasStartCode = (b) => b.some((_, i) => i + 2 < b.length && b[i] === 0 && b[i + 1] === 0 && b[i + 2] <= 2);

test('an H.264 frame keeps its NAL structure readable and nothing in its sealed part looks like one', async () => {
  const a = await keysFor(alice, [alice, bob]);
  const b = await keysFor(bob, [alice, bob]);
  const frame = h264Frame();
  assert.ok(K.isH264(frame) && K.isH264(new Uint8Array(8), 'video/H264') && !K.isH264(frame, 'video/VP8'));
  const clear = K.h264Clear(frame);
  assert.equal(clear, 19 + 3 + 2, 'through the first slice’s header and one byte');
  for (let round = 0; round < 50; round++) {
    const sealed = new Uint8Array(await K.sealFrame(frame.buffer, 'video', 'key', a, K.newCounter()));
    assert.deepEqual(sealed.subarray(0, clear), frame.subarray(0, clear));
    // From two bytes before the boundary: no start code across it either.
    assert.ok(!hasStartCode(sealed.subarray(clear - 2)), 'no start code in the sealed part');
    assert.notEqual(sealed[sealed.length - 1], 0, 'never ends in a zero byte');
    assert.equal(K.h264Clear(sealed), clear, 'the receiver finds the same clear prefix');
    const opened = new Uint8Array(await K.openFrame(sealed.buffer, 'video', 'key', b));
    assert.deepEqual(opened, frame);
    // A changed byte in the sealed part fails.
    const bad = sealed.slice();
    bad[clear + 5] ^= 0x40;
    assert.equal(await K.openFrame(bad.buffer, 'video', 'key', b), null);
  }
});

test('H.264 escaping round-trips, whatever the bytes and the zeros before them', () => {
  for (let n = 0; n < 300; n++) {
    const b = Uint8Array.from({ length: n }, () => (Math.random() < 0.5 ? 0 : Math.floor(Math.random() * 5)));
    for (const z of [0, 1, 2]) {
      const e = K.escape(b, z);
      const before = Uint8Array.from([...Array(z).fill(0), ...e]);
      assert.ok(!hasStartCode(before.subarray(Math.max(0, z - 2))), 'escaped');
      assert.deepEqual(K.unescape(e, z), b);
    }
  }
});
