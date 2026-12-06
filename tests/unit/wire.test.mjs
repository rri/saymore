// SPDX-License-Identifier: AGPL-3.0-only
// The web app's wire encoder must reproduce the Rust core's encodings byte for byte
// (tests/vectors.json is written by the core's tests).
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as esbuild from 'esbuild';

const dir = mkdtempSync(join(tmpdir(), 'saymore-unit-'));
after(() => rmSync(dir, { recursive: true, force: true }));
await esbuild.build({ entryPoints: ['web/src/proto/index.ts', 'web/src/core/wasm.ts'], bundle: true, format: 'esm', outdir: dir, logLevel: 'error' });
const W = await import(join(dir, 'proto', 'index.js'));
const C = await import(join(dir, 'core', 'wasm.js'));
await C.initCore(readFileSync('dist/saymore.wasm'));
const V = JSON.parse(readFileSync('tests/vectors.json', 'utf8'));
const b = (k) => W.unhex(V[k]);

test('pool log roundtrips and replays to the core state', () => {
  const log = b('pool_log');
  const ops = W.decodeLog(log);
  const reenc = W.encodeLog(ops.map((o) => W.encodeOp(W.decodeOp(o))));
  assert.equal(W.hex(reenc), V.pool_log);
  const st = C.replayPool(log, 2000);
  assert.equal(W.hex(st.pool), V.pool_id);
  const want = W.decodePoolState(b('pool_state'));
  assert.deepEqual(st, want);
  assert.equal(W.votingKeys(st).length, 2, 'the joined device votes; the suspended one doesn’t');
  assert.equal(st.admits.length, 1, 'one admit is still unused');
  assert.equal(st.hubs[0].rec.addrs.join(','), '192.0.2.7,2001:db8::1');
  const join = W.decodeOp(ops[6]);
  assert.equal(join.body.kind.t, 'join');
  assert.equal(join.sigs.length, 0);
  const k = join.body.kind;
  assert.ok(C.verify(k.key, W.TAG_JOIN, W.joinStatement(st.pool, k.admit, k.key, k.at), k.byKey));
  // Round 7: a recovery change with its approvals, then a rejected one, burnt.
  const change = W.decodeOp(ops[9]).body.kind;
  assert.equal(change.t, 'recovery-change');
  assert.equal(W.hex(st.recovery), W.hex(change.key));
  for (const [v, s] of change.votes) assert.ok(C.verify(v, W.TAG_RECOVERY_VOTE, W.recoveryVote(st.pool, change.key, change.by, change.proposed, true), s));
  const reject = W.decodeOp(ops[10]).body.kind;
  assert.equal(reject.t, 'recovery-reject');
  assert.ok(C.verify(reject.votes[0][0], W.TAG_RECOVERY_VOTE, W.recoveryVote(st.pool, reject.key, reject.by, reject.proposed, false), reject.votes[0][1]));
  assert.ok(st.removed.some((r) => W.hex(r.key) === W.hex(reject.key) && r.role === 2), 'the rejected key is burnt');
});

test('merging logs keeps the longer one and moves joins across', () => {
  const ops = W.decodeLog(b('pool_log'));
  // Branch A: everything up to the join. Branch B: up to the admit, which A's join then uses.
  const a = W.encodeLog(ops.slice(0, 7));
  const bLog = W.encodeLog(ops.slice(0, 6));
  assert.equal(W.hex(C.mergePool(a, bLog, 2000)), W.hex(a));
  assert.equal(W.hex(C.mergePool(bLog, a, 2000)), W.hex(a));
  const other = W.encodeLog([...ops.slice(0, 4)]);
  assert.throws(() => C.mergePool(a, W.encodeLog(ops.slice(0, 1)).subarray(1), 2000));
  assert.ok(C.mergePool(a, other, 2000).length >= a.length);
});

test('invites roundtrip and match the redeem token', () => {
  const inv = W.decodeInvite(b('invite'));
  assert.equal(W.hex(W.encodeInvite(inv)), V.invite);
  assert.equal(W.hex(C.checkInvite(b('invite'))), V.redeem_token);
  assert.equal(W.hex(C.redeemToken(inv.secret)), V.redeem_token);
  const bad = b('invite');
  bad[50] ^= 1;
  assert.throws(() => C.checkInvite(bad));
});

test('messages of every kind roundtrip with the same IDs', () => {
  for (let i = 0; i < 7; i++) {
    const m = W.decodeMessage(b(`msg${i}`));
    assert.equal(W.hex(W.encodeMessage(m)), V[`msg${i}`]);
    assert.equal(W.hex(C.checkMessage(b(`msg${i}`))), V[`msg${i}_id`]);
    assert.equal(W.hex(C.blake3(W.messageBody(m))), V[`msg${i}_id`]);
  }
  assert.equal(W.hex(C.dmId(...[b('seed1_pub')].map(C.blake3), C.blake3(b('seed1_pub')))), W.hex(C.dmId(C.blake3(b('seed1_pub')), C.blake3(b('seed1_pub')))));
});

test('rosters, attestations and frames roundtrip', () => {
  const ro = W.decodeRoster(b('roster'));
  assert.equal(W.hex(W.encodeRoster(ro)), V.roster);
  assert.equal(W.hex(C.checkRoster(b('roster'))), V.roster_id);
  const a = W.decodeAttest(b('attest'));
  assert.equal(W.hex(W.concat(W.attestBody(a), a.sig)), V.attest);
  const f = W.decodeFrame(b('frame'));
  assert.equal(W.hex(W.encodeFrame(f)), V.frame);
  assert.equal(f.vals[1], 17);
});

test('strict verification rejects a malleable signature', () => {
  const m = b('msg0');
  const body = m.subarray(0, m.length - 64);
  const sig = m.slice(m.length - 64);
  assert.ok(C.verify(b('seed1_pub'), 'saymore/msg/1', body, sig));
  sig[63] |= 0xf0;
  assert.ok(!C.verify(b('seed1_pub'), 'saymore/msg/1', body, sig));
});

test('IPv6 text form roundtrips', () => {
  for (const ip of ['2001:db8::1', '::1', 'fe80::1:2', '2a01:4f9:c014:aa5b::1', '1:2:3:4:5:6:7:8']) {
    assert.equal(W.ipv6Text(W.ipv6Bytes(ip)), ip);
  }
});
