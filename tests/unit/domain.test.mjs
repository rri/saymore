// SPDX-License-Identifier: AGPL-3.0-only
// domain/rules and net/router against their module specs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './load.mjs';

const [R, Rt, N] = await load('domain/rules.ts', 'net/router.ts', 'ui/nav.ts');

test('links: invite, reply and pairing links, and nothing else', () => {
  assert.equal(R.parseLink('https://saymore.fyi/#i=AAEC').kind, 'i');
  assert.deepEqual(R.parseLink('see https://saymore.fyi/#r=AAEC here').data, Uint8Array.from([0, 1, 2]));
  assert.equal(R.parseLink('h=AAEC').kind, 'h');
  for (const bad of ['not a link', '#x=AAEC', 'https://saymore.fyi/', '#i=', 'i=AA EC']) assert.equal(R.parseLink(bad), null, bad);
});

test('status only rises; visible kinds', () => {
  assert.ok(R.rank('pending') < R.rank('received') && R.rank('received') < R.rank('hub') && R.rank('hub') < R.rank('delivered') && R.rank('delivered') < R.rank('read'));
  for (const k of ['text', 'attachment', 'private-invite', 'leave']) assert.ok(R.visibleKinds.has(k));
  for (const k of ['delivered', 'read', 'sync', 'keys', 'hub-grant', 'sealed']) assert.ok(!R.visibleKinds.has(k));
});

test('D42: one own hub at a time, kept while it works', () => {
  const none = () => false;
  assert.equal(R.choosePrimary([], '', none), undefined);
  assert.equal(R.choosePrimary(['a', 'b'], '', none), 'a', 'first in order');
  assert.equal(R.choosePrimary(['a', 'b'], 'b', none), 'b', 'the one that works stays');
  assert.equal(R.choosePrimary(['a', 'b'], 'b', (k) => k === 'b'), 'a', 'a failed one is replaced');
  assert.equal(R.choosePrimary(['a', 'b'], 'gone', none), 'a', 'a removed one is replaced');
  assert.equal(R.choosePrimary(['a', 'b'], 'a', () => true), 'a', 'all failed: the first');
});

test('T6: channel keys are replaced when members leave or change keys', () => {
  const box = { a: 'A1', b: 'B1' };
  const cur = (p) => box[p];
  const to = [['a', 'A1'], ['b', 'B1']];
  assert.equal(R.isStale(['a', 'b'], [], to, cur), false);
  assert.equal(R.isStale(['a', 'b', 'c'], ['c'], [...to, ['c', 'C1']], cur), true, 'wrapped to someone who left');
  assert.equal(R.isStale(['a', 'b'], [], to, (p) => (p === 'b' ? 'B2' : box[p])), true, 'a member changed box key');
  assert.equal(R.isStale(['a', 'b', 'c'], [], to, cur), false, 'a member without a box key yet');
});

test('C4 and RC1', () => {
  assert.deepEqual(R.memberOrder(['z', 'me', 'b'], 'me', (p) => ({ z: 'Zoe', b: 'Bob' })[p]), ['me', 'b', 'z']);
  assert.ok(R.sameCode('abcd-efgh', 'ABCD EFGH'));
  assert.ok(!R.sameCode('ABCD', 'ABCE'));
});

test('router: handlers in registration order', () => {
  const seen = [];
  Rt.handle(7, () => seen.push(1));
  Rt.handle(7, () => seen.push(2));
  for (const h of Rt.handlersFor(7)) h();
  assert.deepEqual(seen, [1, 2]);
  assert.deepEqual(Rt.handlersFor(8), []);
});

test('P4: the screen stack never surprises', () => {
  const entered = [];
  const left = [];
  N.onEnter((s) => entered.push(s.t));
  N.onLeave((s) => left.push(s.t));
  N.pop();
  assert.equal(N.top().t, 'home', 'the list is never popped');
  const a = { t: 'settings' };
  N.push(a);
  const b = { t: 'devices' };
  N.push(b);
  N.pop();
  assert.equal(N.top(), a, 'Back returns to the screen beneath');
  const c = { t: 'invite' };
  N.push(c);
  N.push({ t: 'hubs' });
  N.swap(c, { t: 'invite', link: 'x' });
  assert.equal(N.top().t, 'hubs', 'a finished task replaces its own screen, not the one on top');
  assert.ok(!entered.includes('invite') || entered.lastIndexOf('invite') === entered.indexOf('invite'), 'a replaced screen under another is not entered');
  N.close(N.stack[1]);
  assert.equal(N.stack[1].t, 'invite');
  N.reset();
  assert.deepEqual(N.stack.map((s) => s.t), ['home']);
  assert.ok(left.length >= 4);
});
