// SPDX-License-Identifier: AGPL-3.0-only
// crypto/box (D41) and recovery codes, against their module specs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './load.mjs';

const [X, K] = await load('crypto/box.ts', 'crypto/keys.ts');

const conv = new Uint8Array(32).fill(3);

test('1:1 keys agree from both sides, and differ per conversation', async () => {
  const a = await X.newBox();
  const b = await X.newBox();
  const ka = await X.pairKey(a.priv, a.pub, b.pub, conv);
  const kb = await X.pairKey(b.priv, b.pub, a.pub, conv);
  assert.deepEqual(ka, kb);
  assert.notDeepEqual(ka, await X.pairKey(a.priv, a.pub, b.pub, new Uint8Array(32).fill(4)));
});

test('wrapped secrets open only for their recipient and context', async () => {
  const to = await X.newBox();
  const eph = await X.newBox();
  const other = await X.newBox();
  const secret = new Uint8Array(32).fill(9);
  const ct = await X.wrap(secret, eph.priv, eph.pub, to.pub, conv);
  assert.equal(ct.length, 48);
  assert.deepEqual(await X.unwrap(ct, to.priv, to.pub, eph.pub, conv), secret);
  await assert.rejects(X.unwrap(ct, other.priv, other.pub, eph.pub, conv));
  await assert.rejects(X.unwrap(ct, to.priv, to.pub, eph.pub, new Uint8Array(32)));
});

test('sealed content needs the key and its associated data', async () => {
  const key = new Uint8Array(32).fill(1);
  const ad = new Uint8Array([1, 2, 3]);
  const { nonce, ct } = await X.seal(key, new TextEncoder().encode('hello'), ad);
  assert.equal(new TextDecoder().decode(await X.open(key, nonce, ct, ad)), 'hello');
  await assert.rejects(X.open(key, nonce, ct, new Uint8Array([1, 2, 4])));
  const bad = ct.slice();
  bad[0] ^= 1;
  await assert.rejects(X.open(key, nonce, bad, ad));
});

test('files: sealed under their own key, deterministic for that key', async () => {
  const data = new TextEncoder().encode('a file');
  const { key, ct } = await X.sealFile(data);
  assert.deepEqual(await X.openFile(key, ct), data);
  const again = await X.seal(key, data, new TextEncoder().encode('saymore/file/1'), new Uint8Array(12));
  assert.deepEqual(again.ct, ct, 're-encrypting gives the same ciphertext (blobMatches)');
});

test('recovery codes: 52 characters in groups of four, read back loosely', () => {
  const code = K.newRecoveryCode();
  assert.match(code, /^([A-HJ-NP-Z2-9]{4}-){12}[A-HJ-NP-Z2-9]{4}$/);
  assert.deepEqual(K.recoverySeed(code.toLowerCase().replace(/-/g, ' ')), K.recoverySeed(code));
  assert.throws(() => K.recoverySeed('ABCD'));
  assert.throws(() => K.recoverySeed(code.replace(/^./, 'O')));
});
