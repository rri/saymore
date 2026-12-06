// SPDX-License-Identifier: AGPL-3.0-only
// lib/bytes, lib/ip, lib/format and media/sigil, against their module specs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './load.mjs';

const [B, IP, Fm, S] = await load('lib/bytes.ts', 'lib/ip.ts', 'lib/format.ts', 'media/sigil.ts');

test('bytes: hex, base64url, comparison', () => {
  const b = Uint8Array.from([0, 1, 254, 255]);
  assert.equal(B.hex(b), '0001feff');
  assert.deepEqual(B.unhex('0001FEff'), b);
  assert.throws(() => B.unhex('abc'));
  assert.throws(() => B.unhex('zz'));
  assert.equal(B.b64url(Uint8Array.from([251, 255])), '-_8');
  assert.deepEqual(B.unb64url('-_8'), Uint8Array.from([251, 255]));
  assert.throws(() => B.unb64url('a+b'));
  assert.ok(B.eq(b, b.slice()) && !B.eq(b, b.subarray(1)) && !B.eq(b, Uint8Array.from([0, 1, 254, 0])));
  assert.ok(B.compare(Uint8Array.from([1]), Uint8Array.from([1, 0])) < 0);
  assert.equal(B.random(16).length, 16);
  assert.throws(() => B.fromUtf8(Uint8Array.from([0xff])));
});

test('ip: IPv6 text and bytes round-trip in RFC 5952 form', () => {
  for (const [text, canon] of [
    ['2001:db8::1', '2001:db8::1'],
    ['2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
    ['::1', '::1'],
    ['::', '::'],
    ['fe80::', 'fe80::'],
    ['2001:db8:0:1:0:0:0:1', '2001:db8:0:1::1'],
    ['::ffff:192.0.2.1', '::ffff:c000:201'],
  ])
    assert.equal(IP.ipv6Text(IP.ipv6Bytes(text)), canon, text);
  for (const bad of ['1::2::3', '12345::', 'g::1', '1:2:3:4:5:6:7', '::ffff:300.0.0.1']) assert.throws(() => IP.ipv6Bytes(bad), bad);
});

test('format: sizes, plurals, dates, escaping', () => {
  assert.equal(Fm.fileSize(0), '0 B');
  assert.equal(Fm.fileSize(18), '18 B');
  assert.equal(Fm.fileSize(1500), '1.5 KB');
  assert.equal(Fm.fileSize(2_500_000), '2.5 MB');
  assert.equal(Fm.plural(1, 'device'), '1 device');
  assert.equal(Fm.plural(2, 'device'), '2 devices');
  assert.match(Fm.isoDay(Date.UTC(2026, 11, 5, 12)), /^2026-12-0[456]$/);
  assert.equal(Fm.esc(`<a href="x">'&'</a>`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;');
});

test('sigil: deterministic, distinct, never injects text', () => {
  const a = S.sigilSvg('0123456789abcdef'.repeat(4));
  assert.equal(a, S.sigilSvg('0123456789abcdef'.repeat(4)));
  assert.notEqual(a, S.sigilSvg('fedcba9876543210'.repeat(4)));
  assert.match(a, /^<svg class="sigil"/);
  assert.doesNotMatch(S.sigilSvg('<script>'), /<script>/);
});
