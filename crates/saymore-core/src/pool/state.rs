// SPDX-License-Identifier: AGPL-3.0-only
//! A pool's state, and the rules every operation must meet to change it.

use super::*;

#[derive(Clone, PartialEq, Debug)]
pub struct KeyInfo {
    pub key: Key,
    pub role: Role,
    pub added_ts: u64,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Suspension {
    pub op: Hash,
    pub by: Key,
    pub target: Key,
    pub ts: u64,
    pub contested: bool,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Removed {
    pub key: Key,
    pub role: Role,
    pub ts: u64,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Admit {
    pub key: Key,
    pub expiry: u64,
    pub ts: u64,
}

#[derive(Clone, PartialEq, Debug)]
pub struct PoolState {
    pub pool: Hash,
    pub head: Hash,
    pub seq: u64,
    pub head_ts: u64,
    pub keys: Vec<KeyInfo>,
    pub recovery: Option<Key>,
    pub suspensions: Vec<Suspension>,
    pub removed: Vec<Removed>,
    pub hubs: Vec<(Key, HubRecord)>,
    /// Admits not yet used (D33).
    pub admits: Vec<Admit>,
    /// The pool's box keys in order (D41); the last is current.
    pub boxes: Vec<Key>,
}

pub fn pool_id(genesis_key: &Key) -> Hash {
    blake3(genesis_key)
}

pub fn quorum(voting: usize) -> usize {
    if voting == 0 {
        usize::MAX
    } else {
        core::cmp::min(voting / 2 + 1, 3)
    }
}

impl PoolState {
    fn key(&self, k: &Key) -> Option<&KeyInfo> {
        self.keys.iter().find(|i| &i.key == k)
    }

    fn pending_suspension_of(&self, k: &Key) -> Option<&Suspension> {
        self.suspensions
            .iter()
            .find(|s| &s.target == k && !s.contested)
    }

    fn in_dispute(&self, k: &Key) -> bool {
        self.suspensions
            .iter()
            .any(|s| s.contested && (&s.target == k || &s.by == k))
    }

    pub fn is_suspended(&self, k: &Key) -> bool {
        self.pending_suspension_of(k).is_some()
    }

    /// Device keys that currently vote.
    pub fn voting(&self) -> Vec<Key> {
        self.keys
            .iter()
            .filter(|i| i.role == Role::Device && !self.is_suspended(&i.key))
            .map(|i| i.key)
            .collect()
    }

    /// Whether `k` is a current, unsuspended member of the given role.
    pub fn is_active(&self, k: &Key, role: Role) -> bool {
        self.key(k).is_some_and(|i| i.role == role) && !self.is_suspended(k)
    }

    /// Whether a message signed by `k` at time `ts` should be accepted: the key is an active
    /// device or hub, or was removed less than `GRACE_MS` after `ts`.
    pub fn accepts_author(&self, k: &Key, ts: u64) -> bool {
        if let Some(i) = self.key(k) {
            return i.role != Role::Recovery && !self.is_suspended(k);
        }
        self.removed
            .iter()
            .any(|r| &r.key == k && r.role != Role::Recovery && ts.saturating_add(GRACE_MS) > r.ts)
    }

    pub fn hub_record(&self, k: &Key) -> Option<&HubRecord> {
        self.hubs.iter().find(|(h, _)| h == k).map(|(_, r)| r)
    }

    fn remove_key(&mut self, k: &Key, ts: u64) {
        if let Some(pos) = self.keys.iter().position(|i| &i.key == k) {
            let info = self.keys.remove(pos);
            self.removed.push(Removed {
                key: info.key,
                role: info.role,
                ts,
            });
        }
        self.hubs.retain(|(h, _)| h != k);
        self.suspensions.retain(|s| &s.target != k && &s.by != k);
    }

    /// Turns uncontested suspensions whose window has passed into removals.
    pub fn settle(&mut self, now: u64) {
        loop {
            let due = self
                .suspensions
                .iter()
                .find(|s| !s.contested && s.ts.saturating_add(SUSPEND_WINDOW_MS) <= now)
                .cloned();
            match due {
                Some(s) => self.remove_key(&s.target, s.ts + SUSPEND_WINDOW_MS),
                None => break,
            }
        }
    }

    fn count_voting_signers(&self, op: &Op, exclude: Option<&Key>) -> usize {
        let voting = self.voting();
        op.sigs
            .iter()
            .filter(|(k, _)| voting.contains(k) && Some(k) != exclude)
            .count()
    }

    fn quorum_excluding(&self, exclude: Option<&Key>) -> usize {
        let n = self.voting().iter().filter(|k| Some(*k) != exclude).count();
        quorum(n)
    }

    /// Applies one operation, checking every rule. `self` is unchanged on error.
    pub fn apply(&self, op: &Op) -> Result<PoolState, Error> {
        let b = &op.body;
        if b.pool != self.pool || b.prev != self.head || b.seq != self.seq + 1 {
            return Err(Error::NotNext);
        }
        if b.ts < self.head_ts {
            return Err(Error::Backdated);
        }
        let body = b.encode();
        if matches!(b.kind, OpKind::Join { .. }) {
            if !op.sigs.is_empty() {
                return Err(Error::BadSigners);
            }
        } else {
            check_sigs(op, &body)?;
        }
        let mut s = self.clone();
        s.settle(b.ts);
        let signer_is = |k: &Key| op.sigs.iter().any(|(sk, _)| sk == k);
        let known = |k: &Key| {
            s.key(k).is_some()
                || s.removed.iter().any(|r| &r.key == k)
                || s.recovery.as_ref() == Some(k)
                || s.admits.iter().any(|a| &a.key == k)
        };
        match &b.kind {
            OpKind::Genesis { .. } => return Err(Error::NotNext),
            OpKind::AddKey { key, role } => {
                // A hub that was taken out may come back (a shared hub switched on again,
                // D42); any other key is used once.
                let returning_hub = *role == Role::Hub
                    && s.key(key).is_none()
                    && s.removed
                        .iter()
                        .any(|r| &r.key == key && r.role == Role::Hub)
                    && s.recovery.as_ref() != Some(key)
                    && !s.admits.iter().any(|a| &a.key == key);
                if *role == Role::Recovery || (known(key) && !returning_hub) {
                    return Err(Error::BadValue);
                }
                if !signer_is(key) {
                    return Err(Error::NoProofOfPossession);
                }
                only_signers(op, &s.voting(), Some(key))?;
                let need = if *role == Role::Hub {
                    1
                } else {
                    s.quorum_excluding(None)
                };
                if s.count_voting_signers(op, Some(key)) < need {
                    return Err(Error::NoQuorum);
                }
                if *role == Role::Device && !s.voting().is_empty() && s.recovery.is_none() {
                    return Err(Error::RecoveryRequired);
                }
                s.keys.push(KeyInfo {
                    key: *key,
                    role: *role,
                    added_ts: b.ts,
                });
            }
            OpKind::RemoveKey { key } => {
                let Some(info) = s.key(key) else {
                    return Err(Error::BadValue);
                };
                only_signers(op, &s.voting(), None)?;
                // A device may always remove itself, alone (signing out).
                let leaving = info.role == Role::Device
                    && matches!(op.sigs.as_slice(), [(k, _)] if k == key)
                    && s.is_active(key, Role::Device);
                let need = if info.role == Role::Hub {
                    1
                } else {
                    s.quorum_excluding(Some(key))
                };
                if !leaving && s.count_voting_signers(op, Some(key)) < need {
                    return Err(Error::NoQuorum);
                }
                s.remove_key(key, b.ts);
            }
            OpKind::Suspend { target } => {
                let [(by, _)] = op.sigs.as_slice() else {
                    return Err(Error::BadSigners);
                };
                if by == target
                    || !s.is_active(by, Role::Device)
                    || s.in_dispute(by)
                    || s.in_dispute(target)
                {
                    return Err(Error::BadSigners);
                }
                match s.key(target) {
                    Some(i) if i.role != Role::Recovery => {}
                    _ => return Err(Error::BadValue),
                }
                if s.is_suspended(target) {
                    return Err(Error::BadValue);
                }
                s.suspensions.push(Suspension {
                    op: b.hash(),
                    by: *by,
                    target: *target,
                    ts: b.ts,
                    contested: false,
                });
            }
            OpKind::Contest { suspension } => {
                let [(by, _)] = op.sigs.as_slice() else {
                    return Err(Error::BadSigners);
                };
                let Some(susp) = s
                    .suspensions
                    .iter_mut()
                    .find(|x| &x.op == suspension && !x.contested)
                else {
                    return Err(Error::BadValue);
                };
                if &susp.target != by || b.ts >= susp.ts.saturating_add(SUSPEND_WINDOW_MS) {
                    return Err(Error::BadSigners);
                }
                susp.contested = true;
            }
            OpKind::Resolve { remove } => {
                let Some(rk) = s.recovery else {
                    return Err(Error::BadSigners);
                };
                let [(by, _)] = op.sigs.as_slice() else {
                    return Err(Error::BadSigners);
                };
                if by != &rk || !s.suspensions.iter().any(|x| x.contested) {
                    return Err(Error::BadSigners);
                }
                for k in remove {
                    if !s.in_dispute(k) {
                        return Err(Error::BadValue);
                    }
                }
                s.suspensions.retain(|x| !x.contested);
                for k in remove {
                    s.remove_key(k, b.ts);
                }
            }
            OpKind::SetRecovery { key } => {
                if known(key) {
                    return Err(Error::BadValue);
                }
                if !signer_is(key) {
                    return Err(Error::NoProofOfPossession);
                }
                only_signers(op, &s.voting(), Some(key))?;
                if s.count_voting_signers(op, Some(key)) < s.quorum_excluding(None) {
                    return Err(Error::NoQuorum);
                }
                if let Some(old) = s.recovery.replace(*key) {
                    s.removed.push(Removed {
                        key: old,
                        role: Role::Recovery,
                        ts: b.ts,
                    });
                }
            }
            OpKind::ChangeRecovery {
                key,
                by,
                proposed,
                votes,
            } => {
                if known(key) {
                    return Err(Error::BadValue);
                }
                if b.ts < *proposed || b.ts > proposed.saturating_add(RECOVERY_WINDOW_MS) {
                    return Err(Error::Expired);
                }
                only_signers(op, &s.voting(), None)?;
                let voters = counted_votes(&s, key, by, *proposed, true, votes)?;
                if !votes.iter().any(|(k, _)| k == key) {
                    return Err(Error::NoProofOfPossession);
                }
                // The proposer is a device of the pool and approves its own change.
                if !voters.contains(by) {
                    return Err(Error::BadSigners);
                }
                if voters.len() < s.quorum_excluding(None) {
                    return Err(Error::NoQuorum);
                }
                if let Some(old) = s.recovery.replace(*key) {
                    s.removed.push(Removed {
                        key: old,
                        role: Role::Recovery,
                        ts: b.ts,
                    });
                }
            }
            OpKind::RejectRecovery {
                key,
                by,
                proposed,
                votes,
            } => {
                if known(key) {
                    return Err(Error::BadValue);
                }
                if b.ts > proposed.saturating_add(RECOVERY_WINDOW_MS) {
                    return Err(Error::Expired);
                }
                only_signers(op, &s.voting(), None)?;
                let voters = counted_votes(&s, key, by, *proposed, false, votes)?;
                // As many of the other devices as approval needs of them.
                let need = s.quorum_excluding(None).saturating_sub(1).max(1);
                if voters.iter().filter(|k| *k != by).count() < need {
                    return Err(Error::NoQuorum);
                }
                // Burnt: a late approval can't bring it back.
                s.removed.push(Removed {
                    key: *key,
                    role: Role::Recovery,
                    ts: b.ts,
                });
            }
            OpKind::HubRecord(rec) => {
                let [(by, _)] = op.sigs.as_slice() else {
                    return Err(Error::BadSigners);
                };
                if !s.is_active(by, Role::Hub) {
                    return Err(Error::BadSigners);
                }
                s.hubs.retain(|(h, _)| h != by);
                s.hubs.push((*by, rec.clone()));
            }
            OpKind::DeviceBox { .. } | OpKind::PoolBox { .. } => {
                // One active device signs; its own box key, or the pool's.
                let [(by, _)] = op.sigs.as_slice() else {
                    return Err(Error::BadSigners);
                };
                if !s.is_active(by, Role::Device) {
                    return Err(Error::BadSigners);
                }
                if let OpKind::PoolBox { key, wraps, .. } = &b.kind {
                    if wraps.len() > 64 {
                        return Err(Error::BadValue);
                    }
                    if s.boxes.last() != Some(key) {
                        s.boxes.push(*key);
                    }
                }
            }
            OpKind::Admit { key, expiry } => {
                if known(key) || *expiry <= b.ts {
                    return Err(Error::BadValue);
                }
                if !signer_is(key) {
                    return Err(Error::NoProofOfPossession);
                }
                only_signers(op, &s.voting(), Some(key))?;
                if s.count_voting_signers(op, Some(key)) < 1 {
                    return Err(Error::NoQuorum);
                }
                if s.recovery.is_none() {
                    return Err(Error::RecoveryRequired);
                }
                s.admits.push(Admit {
                    key: *key,
                    expiry: *expiry,
                    ts: b.ts,
                });
            }
            OpKind::Join {
                key,
                admit,
                t,
                by_admit,
                by_key,
            } => {
                let Some(pos) = s.admits.iter().position(|a| &a.key == admit) else {
                    return Err(Error::BadValue);
                };
                let a = &s.admits[pos];
                if *t < a.ts || *t > a.expiry || known(key) {
                    return Err(Error::BadValue);
                }
                let st = join_statement(&s.pool, admit, key, *t);
                if !verify(admit, TAG_JOIN, &st, by_admit) {
                    return Err(Error::BadSignature);
                }
                if !verify(key, TAG_JOIN, &st, by_key) {
                    return Err(Error::NoProofOfPossession);
                }
                s.admits.remove(pos);
                s.keys.push(KeyInfo {
                    key: *key,
                    role: Role::Device,
                    added_ts: b.ts,
                });
            }
        }
        s.head = b.hash();
        s.seq = b.seq;
        s.head_ts = b.ts;
        Ok(s)
    }
}

pub(super) fn check_sigs(op: &Op, body: &[u8]) -> Result<(), Error> {
    if op.sigs.is_empty() {
        return Err(Error::BadSigners);
    }
    for (i, (k, sig)) in op.sigs.iter().enumerate() {
        if op.sigs[..i].iter().any(|(k2, _)| k2 == k) {
            return Err(Error::BadSigners);
        }
        if !verify(k, TAG_OP, body, sig) {
            return Err(Error::BadSignature);
        }
    }
    Ok(())
}

/// Every signer must be a voting key, or the key being added.
impl PoolState {
    /// Checks a recovery proposal's votes as they stand (round 7), for a hub holding them until a
    /// device appends the change: still within its hour at `now`, for a key the pool hasn't
    /// used, every vote valid. Returns the devices whose votes count (not the key's own).
    pub fn recovery_votes(&self, kind: &OpKind, now: u64) -> Result<Vec<Key>, Error> {
        let (OpKind::ChangeRecovery {
            key,
            by,
            proposed,
            votes,
        }
        | OpKind::RejectRecovery {
            key,
            by,
            proposed,
            votes,
        }) = kind
        else {
            return Err(Error::BadValue);
        };
        let approve = matches!(kind, OpKind::ChangeRecovery { .. });
        if self.recovery.as_ref() == Some(key)
            || self.removed.iter().any(|r| &r.key == key)
            || self.key(key).is_some()
        {
            return Err(Error::BadValue);
        }
        if now > proposed.saturating_add(RECOVERY_WINDOW_MS) {
            return Err(Error::Expired);
        }
        counted_votes(self, key, by, *proposed, approve, votes)
    }
}

/// The voting devices whose votes (`approve` or not) on a recovery change are valid. Every vote
/// must verify and come once; a vote by the proposed key itself is checked but not counted.
fn counted_votes(
    s: &PoolState,
    key: &Key,
    by: &Key,
    proposed: u64,
    approve: bool,
    votes: &[(Key, Sig)],
) -> Result<Vec<Key>, Error> {
    let stmt = recovery_vote(&s.pool, key, by, proposed, approve);
    let voting = s.voting();
    let mut out = Vec::new();
    for (i, (k, sig)) in votes.iter().enumerate() {
        if votes[..i].iter().any(|(k2, _)| k2 == k) {
            return Err(Error::BadSigners);
        }
        if !verify(k, TAG_RECOVERY_VOTE, &stmt, sig) {
            return Err(Error::BadSignature);
        }
        if k != key && !voting.contains(k) {
            return Err(Error::BadSigners);
        }
        if k != key {
            out.push(*k);
        }
    }
    Ok(out)
}

pub(super) fn only_signers(op: &Op, voting: &[Key], extra: Option<&Key>) -> Result<(), Error> {
    for (k, _) in &op.sigs {
        if !voting.contains(k) && Some(k) != extra {
            return Err(Error::BadSigners);
        }
    }
    Ok(())
}

impl PoolState {
    /// A compact encoding of the state, handed to the web app.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.pool)
            .fixed(&self.head)
            .u64(self.seq)
            .u64(self.head_ts);
        w.count(self.keys.len());
        for k in &self.keys {
            w.fixed(&k.key).u8(k.role as u8).u64(k.added_ts);
        }
        match &self.recovery {
            Some(k) => w.u8(1).fixed(k),
            None => w.u8(0),
        };
        w.count(self.suspensions.len());
        for s in &self.suspensions {
            w.fixed(&s.op)
                .fixed(&s.by)
                .fixed(&s.target)
                .u64(s.ts)
                .u8(s.contested as u8);
        }
        w.count(self.removed.len());
        for r in &self.removed {
            w.fixed(&r.key).u8(r.role as u8).u64(r.ts);
        }
        w.count(self.hubs.len());
        for (k, r) in &self.hubs {
            w.fixed(k);
            r.write(&mut w);
        }
        w.count(self.admits.len());
        for a in &self.admits {
            w.fixed(&a.key).u64(a.expiry).u64(a.ts);
        }
        w.finish()
    }
}
