// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/recovery — changing the recovery code (D14, round 7).
//
// Spec:
// - A change is proposed by one device: it approves its own change, and the new code's key
//   approves too (proof of possession). With no other device, it takes effect at once
//   (`setRecovery` returns 'saved'); otherwise at least `othersNeeded()` of the other devices must
//   approve it within RECOVERY_WINDOW_MS (1 hour), and until then the old code still works.
// - Every approval or rejection is a vote signed on its own (proto/pool `recoveryVote`), so it
//   holds however the log moves on. Votes travel through own hubs (PROPOSE / PROPOSAL, merged
//   by the hub) and fetches; every device keeps what it has seen (stored, so a pending change
//   survives a reload).
// - The device whose vote completes a quorum appends the decision: ChangeRecovery (approved)
//   or RejectRecovery (as many of the other devices reject as approval needs; the key is burnt).
// - Every device says how a change ended: in effect, rejected, or expired (no decision within
//   the hour); the proposer's notice says "your", the others name the proposing device.
// - `pendingApprovals()`: how many more approvals this device's own change needs (null if none
//   is pending), for Options → Security.
// Tests: core pool tests (the rules), tests/e2e/recovery.spec.mjs (two devices, both outcomes).

import { verify } from '../core/wasm.ts';
import { recoveryKey, signWith } from '../crypto/keys.ts';
import { type Bytes, eq, hex } from '../lib/bytes.ts';
import { ownHubs } from '../net/hubs.ts';
import { handle } from '../net/router.ts';
import * as F from '../proto/frames.ts';
import { type Op, type PoolState, decodeOp, RECOVERY_WINDOW_MS, Role, TAG_RECOVERY_VOTE, encodeOp, quorum, recoveryVote, votingKeys } from '../proto/pool.ts';
import * as db from '../store/db.ts';
import { myPool, myPub, myState, sign } from './identity.ts';
import { appendOwn, newOp } from './pool.ts';
import { app, changed, notify, on } from './state.ts';

export interface RecoveryProposal {
  key: Bytes;
  by: Bytes;
  proposed: number;
  approvals: [Bytes, Bytes][];
  rejections: [Bytes, Bytes][];
}

const idOf = (p: { key: Bytes; by: Bytes; proposed: number }): string => `${hex(p.key)}:${hex(p.by)}:${p.proposed}`;
const save = (): Promise<void> => db.put('kv', 'recovery-proposals', [...app.recoveryProposals.values()]);

/// How many of the other devices must approve a change (or reject it): at least one when there
/// are others, none when this is the only device.
export function othersNeeded(st: PoolState | undefined = myState()): number {
  return st ? Math.max(0, quorum(votingKeys(st).length) - 1) : 0;
}

const isMine = (p: RecoveryProposal): boolean => eq(p.by, myPub());
const voted = (p: RecoveryProposal): boolean => [...p.approvals, ...p.rejections].some(([k]) => eq(k, myPub()));
const counted = (st: PoolState, votes: [Bytes, Bytes][], except?: Bytes): number => votes.filter(([k]) => votingKeys(st).some((v) => eq(v, k)) && !(except && eq(k, except))).length;

/// The device that proposed a change, in words.
export const proposerName = (p: RecoveryProposal): string => app.deviceNames[hex(p.by)] ?? 'another device';

/// Changes waiting for this device's vote (shown as notices with Approve / Reject).
export const awaitingMyVote = (): [string, RecoveryProposal][] => [...app.recoveryProposals].filter(([, p]) => !isMine(p) && !voted(p));

/// How many more approvals this device's own pending change needs, or null.
export function pendingApprovals(): number | null {
  const st = myState();
  const mine = [...app.recoveryProposals.values()].find(isMine);
  if (!st || !mine) return null;
  return Math.max(0, quorum(votingKeys(st).length) - counted(st, mine.approvals));
}

/// Proposes `code` as the recovery code. 'saved': in effect now (this is the only device);
/// 'pending': waiting for the other devices.
export async function setRecovery(code: string): Promise<'saved' | 'pending'> {
  const r = await recoveryKey(code);
  const st = myState()!;
  const proposed = Math.max(Date.now(), st.headTs);
  const stmt = recoveryVote(st.pool, r.pub, myPub(), proposed, true);
  const p: RecoveryProposal = {
    key: r.pub,
    by: myPub(),
    proposed,
    approvals: [
      [myPub(), await sign(TAG_RECOVERY_VOTE, stmt)],
      [r.pub, await signWith(r.key, TAG_RECOVERY_VOTE, stmt)],
    ],
    rejections: [],
  };
  // A newer change of this device's replaces one still pending.
  for (const [id, q] of app.recoveryProposals) if (isMine(q)) app.recoveryProposals.delete(id);
  if (await decide(p)) return 'saved';
  app.recoveryProposals.set(idOf(p), p);
  await save();
  send(p);
  changed();
  return 'pending';
}

/// This device's vote on another device's change.
export async function voteRecovery(id: string, approve: boolean): Promise<void> {
  const p = app.recoveryProposals.get(id);
  if (!p || voted(p)) return;
  const sig = await sign(TAG_RECOVERY_VOTE, recoveryVote(myState()!.pool, p.key, p.by, p.proposed, approve));
  (approve ? p.approvals : p.rejections).push([myPub(), sig]);
  await save();
  send(p);
  changed();
  await decide(p);
}

/// The change (and its votes) as operations for hubs and fetches: one carrying the approvals,
/// one the rejections (if any). Their heads don't matter; the device that decides appends anew.
export function recoveryOps(p: RecoveryProposal): Op[] {
  const st = myState()!;
  const body = (t: 'recovery-change' | 'recovery-reject', votes: [Bytes, Bytes][]) => ({
    pool: st.pool,
    prev: st.head,
    seq: st.seq + 1,
    ts: Math.max(Date.now(), st.headTs),
    kind: { t, key: p.key, by: p.by, proposed: p.proposed, votes },
  });
  const ops: Op[] = [{ body: body('recovery-change', p.approvals), sigs: [] }];
  if (p.rejections.length) ops.push({ body: body('recovery-reject', p.rejections), sigs: [] });
  return ops;
}

/// Every pending change, for a fetch to carry.
export const pendingRecoveryOps = (): Op[] => [...app.recoveryProposals.values()].flatMap(recoveryOps);

function send(p: RecoveryProposal): void {
  for (const op of recoveryOps(p)) for (const c of ownHubs()) c.send({ t: F.PROPOSE, vals: [encodeOp(op)] });
}

/// Votes from another device (through a hub or a fetch): checked, merged, and decided if they
/// now reach a quorum.
export async function takeRecoveryVotes(op: Op): Promise<void> {
  const k = op.body.kind;
  if ((k.t !== 'recovery-change' && k.t !== 'recovery-reject') || hex(op.body.pool) !== myPool()) return;
  const st = myState()!;
  if (Date.now() > k.proposed + RECOVERY_WINDOW_MS || used(st, k.key)) return;
  const approve = k.t === 'recovery-change';
  const stmt = recoveryVote(st.pool, k.key, k.by, k.proposed, approve);
  const id = idOf(k);
  const p = app.recoveryProposals.get(id) ?? { key: k.key, by: k.by, proposed: k.proposed, approvals: [], rejections: [] };
  const into = approve ? p.approvals : p.rejections;
  let added = !app.recoveryProposals.has(id);
  for (const [v, s] of k.votes) {
    if (into.some(([x]) => eq(x, v)) || !verify(v, TAG_RECOVERY_VOTE, stmt, s)) continue;
    into.push([v, s]);
    added = true;
  }
  if (!added) return;
  app.recoveryProposals.set(id, p);
  await save();
  changed();
  await decide(p);
}

const used = (st: PoolState, key: Bytes): boolean => (st.recovery !== null && eq(st.recovery, key)) || st.removed.some((r) => eq(r.key, key));

/// Appends the decision if the votes reach it; true if the change is now in effect.
async function decide(p: RecoveryProposal): Promise<boolean> {
  const st = myState()!;
  const q = quorum(votingKeys(st).length);
  const base = { key: p.key, by: p.by, proposed: p.proposed };
  if (counted(st, p.approvals) >= q) return appendOwn(await newOp({ t: 'recovery-change', ...base, votes: p.approvals }));
  if (counted(st, p.rejections, p.by) >= Math.max(q - 1, 1)) await appendOwn(await newOp({ t: 'recovery-reject', ...base, votes: p.rejections }));
  return false;
}

/// How changes end, as each device sees them: the log took the key (in effect) or burnt it
/// (rejected), or the hour passed.
async function settle(): Promise<void> {
  const st = myState();
  if (!st || !app.recoveryProposals.size) return;
  let any = false;
  for (const [id, p] of app.recoveryProposals) {
    const who = isMine(p) ? null : `“${proposerName(p)}”`;
    let said = '';
    if (st.recovery && eq(st.recovery, p.key)) said = who ? `The new recovery code from ${who} is now in effect.` : 'Your new recovery code is now in effect. The old code no longer works.';
    else if (st.removed.some((r) => r.role === Role.Recovery && eq(r.key, p.key))) said = who ? `The new recovery code from ${who} was rejected. The old code still works.` : 'Your other devices rejected the new recovery code. The old code still works.';
    else if (Date.now() > p.proposed + RECOVERY_WINDOW_MS) said = who ? `The new recovery code from ${who} wasn’t approved within an hour. The old code still works.` : 'Your new recovery code wasn’t approved within an hour. The old code still works.';
    if (!said) continue;
    app.recoveryProposals.delete(id);
    any = true;
    notify(said, said.includes('in effect') ? 'info' : 'error');
  }
  if (any) {
    await save();
    changed();
  }
}

on('load', async () => {
  const kept = (await db.get<RecoveryProposal[]>('kv', 'recovery-proposals')) ?? [];
  app.recoveryProposals = new Map(kept.map((p) => [idOf(p), p]));
});
on('own-pool', settle);
let ticking = false;
on('unlocked', () => {
  void settle();
  if (!ticking) setInterval(() => void settle(), 15_000);
  ticking = true;
});
handle(F.PROPOSAL, async (_c, f) => {
  try {
    await takeRecoveryVotes(decodeOp(f.vals[0] as Bytes));
  } catch {
    /* not a recovery change, or malformed */
  }
});
