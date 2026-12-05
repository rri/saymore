// SPDX-License-Identifier: AGPL-3.0-only
//! Identity pools: an append-only, hash-chained log of signed operations.
//!
//! A pool's state is whatever replaying its operations from genesis produces. The pool ID is
//! BLAKE3 of the genesis key. Rules (docs/PLAN.md §5):
//! - Voting keys are device keys that are not under a pending suspension. Hub keys never vote
//!   (D5); the recovery key only settles disputes (D14).
//! - Quorum is `min(floor(N/2)+1, 3)` over the N voting keys.
//! - Keys never expire (D13). Any one voting device can suspend another key on its own; the
//!   suspension takes effect at once and becomes a removal after `SUSPEND_WINDOW_MS`, unless
//!   the target contests it first. A contested suspension puts the pool in dispute: the target
//!   votes again, and only the recovery key can resolve it.
//! - A recovery key must exist before a second voting device is added (D14).
//! - Keys added must sign the operation that adds them (proof of possession).
//! - Any one voting device may, on its own, `Admit` a one-time key, add a hub key, or remove a
//!   hub key (round 4); other key changes need quorum.
//! - Linking by a single pull (D33): a device can `Admit` a one-time key with an expiry. A new
//!   device then `Join`s with that key: the join carries two head-independent statements (the
//!   admit key and the new key each sign pool, admit key, new key and time), so any holder of a
//!   join can re-append it onto another branch when two copies of the log meet (`merge`).

use alloc::vec::Vec;

use crate::Error;
use crate::crypto::{Hash, Key, Sig, blake3, verify};
use crate::link::HubRecord;
use crate::wire::{Reader, Writer};

pub const TAG_OP: &str = "saymore/op/1";
pub const TAG_JOIN: &str = "saymore/join/1";
pub const SUSPEND_WINDOW_MS: u64 = 7 * 24 * 3600 * 1000;
/// Messages signed by a removed key are still accepted if signed this soon before removal
/// settles.
pub const GRACE_MS: u64 = 3600 * 1000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Device = 0,
    Hub = 1,
    Recovery = 2,
}

impl Role {
    fn from_u8(v: u8) -> Result<Role, Error> {
        match v {
            0 => Ok(Role::Device),
            1 => Ok(Role::Hub),
            2 => Ok(Role::Recovery),
            _ => Err(Error::BadValue),
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum OpKind {
    Genesis {
        key: Key,
    },
    AddKey {
        key: Key,
        role: Role,
    },
    RemoveKey {
        key: Key,
    },
    Suspend {
        target: Key,
    },
    Contest {
        suspension: Hash,
    },
    Resolve {
        remove: Vec<Key>,
    },
    SetRecovery {
        key: Key,
    },
    HubRecord(HubRecord),
    /// Lets one device join later with the key `key`'s holder's approval, until `expiry`.
    Admit {
        key: Key,
        expiry: u64,
    },
    /// A device joins through an admit. Carries no op signatures: `by_admit` and `by_key` sign
    /// `join_statement`, which doesn't depend on the log's head.
    Join {
        key: Key,
        admit: Key,
        t: u64,
        by_admit: Sig,
        by_key: Sig,
    },
    /// The signing device's own X25519 key, for receiving the pool's box key (D41).
    DeviceBox {
        key: Key,
    },
    /// The pool's X25519 box key (D41), which conversations are encrypted to. Its private half
    /// is wrapped for devices: each `wraps` entry is (device key, 48 bytes of AES-GCM
    /// ciphertext) under a key agreed between `eph` and that device's box key. Repeating the
    /// current key with new wraps hands it to devices that published their box key later.
    PoolBox {
        key: Key,
        eph: Key,
        wraps: Vec<(Key, [u8; 48])>,
    },
}

/// What the admit key and the joining key sign for a `Join`.
pub fn join_statement(pool: &Hash, admit: &Key, key: &Key, t: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.fixed(pool).fixed(admit).fixed(key).u64(t);
    w.finish()
}

#[derive(Clone, PartialEq, Debug)]
pub struct OpBody {
    pub pool: Hash,
    pub prev: Hash,
    pub seq: u64,
    pub ts: u64,
    pub kind: OpKind,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Op {
    pub body: OpBody,
    pub sigs: Vec<(Key, Sig)>,
}

impl OpBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.pool)
            .fixed(&self.prev)
            .u64(self.seq)
            .u64(self.ts);
        match &self.kind {
            OpKind::Genesis { key } => w.u8(0).fixed(key),
            OpKind::AddKey { key, role } => w.u8(1).fixed(key).u8(*role as u8),
            OpKind::RemoveKey { key } => w.u8(2).fixed(key),
            OpKind::Suspend { target } => w.u8(3).fixed(target),
            OpKind::Contest { suspension } => w.u8(4).fixed(suspension),
            OpKind::Resolve { remove } => {
                w.u8(5).count(remove.len());
                for k in remove {
                    w.fixed(k);
                }
                &mut w
            }
            OpKind::SetRecovery { key } => w.u8(6).fixed(key),
            OpKind::HubRecord(r) => {
                w.u8(7);
                r.write(&mut w);
                &mut w
            }
            OpKind::Admit { key, expiry } => w.u8(8).fixed(key).u64(*expiry),
            OpKind::Join {
                key,
                admit,
                t,
                by_admit,
                by_key,
            } => w
                .u8(9)
                .fixed(key)
                .fixed(admit)
                .u64(*t)
                .fixed(by_admit)
                .fixed(by_key),
            OpKind::DeviceBox { key } => w.u8(10).fixed(key),
            OpKind::PoolBox { key, eph, wraps } => {
                w.u8(11).fixed(key).fixed(eph).count(wraps.len());
                for (d, ct) in wraps {
                    w.fixed(d).fixed(ct);
                }
                &mut w
            }
        };
        w.finish()
    }

    pub fn decode(r: &mut Reader) -> Result<OpBody, Error> {
        let pool = r.fixed()?;
        let prev = r.fixed()?;
        let seq = r.u64()?;
        let ts = r.u64()?;
        let kind = match r.u8()? {
            0 => OpKind::Genesis { key: r.fixed()? },
            1 => OpKind::AddKey {
                key: r.fixed()?,
                role: Role::from_u8(r.u8()?)?,
            },
            2 => OpKind::RemoveKey { key: r.fixed()? },
            3 => OpKind::Suspend { target: r.fixed()? },
            4 => OpKind::Contest {
                suspension: r.fixed()?,
            },
            5 => {
                let n = r.count()?;
                let mut remove = Vec::with_capacity(n);
                for _ in 0..n {
                    remove.push(r.fixed()?);
                }
                OpKind::Resolve { remove }
            }
            6 => OpKind::SetRecovery { key: r.fixed()? },
            7 => OpKind::HubRecord(HubRecord::read(r)?),
            8 => OpKind::Admit {
                key: r.fixed()?,
                expiry: r.u64()?,
            },
            9 => OpKind::Join {
                key: r.fixed()?,
                admit: r.fixed()?,
                t: r.u64()?,
                by_admit: r.fixed()?,
                by_key: r.fixed()?,
            },
            10 => OpKind::DeviceBox { key: r.fixed()? },
            11 => {
                let key = r.fixed()?;
                let eph = r.fixed()?;
                let n = r.count()?;
                let mut wraps = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    wraps.push((r.fixed()?, r.fixed()?));
                }
                OpKind::PoolBox { key, eph, wraps }
            }
            _ => return Err(Error::BadValue),
        };
        Ok(OpBody {
            pool,
            prev,
            seq,
            ts,
            kind,
        })
    }

    pub fn hash(&self) -> Hash {
        blake3(&self.encode())
    }
}

impl Op {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.body.encode()).count(self.sigs.len());
        for (k, s) in &self.sigs {
            w.fixed(k).fixed(s);
        }
        w.finish()
    }

    pub fn decode(buf: &[u8]) -> Result<Op, Error> {
        let mut r = Reader::new(buf);
        let op = Self::read(&mut r)?;
        r.end()?;
        Ok(op)
    }

    pub fn read(r: &mut Reader) -> Result<Op, Error> {
        let body_bytes = r.bytes()?;
        let mut br = Reader::new(body_bytes);
        let body = OpBody::decode(&mut br)?;
        br.end()?;
        let n = r.count()?;
        let mut sigs = Vec::with_capacity(n);
        for _ in 0..n {
            sigs.push((r.fixed()?, r.fixed()?));
        }
        Ok(Op { body, sigs })
    }

    pub fn hash(&self) -> Hash {
        self.body.hash()
    }
}

/// Encodes a list of operations (a pool log).
pub fn encode_log(ops: &[Op]) -> Vec<u8> {
    let mut w = Writer::new();
    w.count(ops.len());
    for op in ops {
        w.bytes(&op.encode());
    }
    w.finish()
}

pub fn decode_log(buf: &[u8]) -> Result<Vec<Op>, Error> {
    let mut r = Reader::new(buf);
    let ops = read_log(&mut r)?;
    r.end()?;
    Ok(ops)
}

pub fn read_log(r: &mut Reader) -> Result<Vec<Op>, Error> {
    let n = r.count()?;
    let mut ops = Vec::with_capacity(n);
    for _ in 0..n {
        ops.push(Op::decode(r.bytes()?)?);
    }
    Ok(ops)
}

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
                if *role == Role::Recovery || known(key) {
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
                let need = if info.role == Role::Hub {
                    1
                } else {
                    s.quorum_excluding(Some(key))
                };
                if s.count_voting_signers(op, Some(key)) < need {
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

fn check_sigs(op: &Op, body: &[u8]) -> Result<(), Error> {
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
fn only_signers(op: &Op, voting: &[Key], extra: Option<&Key>) -> Result<(), Error> {
    for (k, _) in &op.sigs {
        if !voting.contains(k) && Some(k) != extra {
            return Err(Error::BadSigners);
        }
    }
    Ok(())
}

/// Builds the state from a full log, then settles suspensions as of `now`.
pub fn replay(ops: &[Op], now: u64) -> Result<PoolState, Error> {
    let Some(first) = ops.first() else {
        return Err(Error::Empty);
    };
    let OpKind::Genesis { key } = &first.body.kind else {
        return Err(Error::NotNext);
    };
    let b = &first.body;
    if b.pool != pool_id(key) || b.prev != [0; 32] || b.seq != 0 {
        return Err(Error::NotNext);
    }
    if first.sigs.len() != 1 || &first.sigs[0].0 != key {
        return Err(Error::BadSigners);
    }
    check_sigs(first, &b.encode())?;
    let mut s = PoolState {
        pool: b.pool,
        head: b.hash(),
        seq: 0,
        head_ts: b.ts,
        keys: alloc::vec![KeyInfo {
            key: *key,
            role: Role::Device,
            added_ts: b.ts
        }],
        recovery: None,
        suspensions: Vec::new(),
        removed: Vec::new(),
        hubs: Vec::new(),
        admits: Vec::new(),
        boxes: Vec::new(),
    };
    for op in &ops[1..] {
        s = s.apply(op)?;
    }
    s.settle(now);
    Ok(s)
}

/// Fork choice between two valid logs of the same pool: the longer one wins; at equal length,
/// the one whose first differing operation has the lower hash. (Interim rule; docs/PLAN.md §5.)
pub fn prefer<'a>(a: &'a [Op], b: &'a [Op]) -> &'a [Op] {
    if a.len() != b.len() {
        return if a.len() > b.len() { a } else { b };
    }
    for (x, y) in a.iter().zip(b) {
        let (hx, hy) = (x.hash(), y.hash());
        if hx != hy {
            return if hx < hy { a } else { b };
        }
    }
    a
}

/// Combines two valid logs of the same pool: the preferred one, plus every join from the other
/// whose admit the preferred one hasn't used yet, re-appended in order (D33). Joins are the
/// only operations anyone can move to another branch; others on the losing branch are dropped,
/// and their authors redo them.
pub fn merge(a: &[Op], b: &[Op], now: u64) -> Result<Vec<Op>, Error> {
    let win = prefer(a, b);
    let lose = if core::ptr::eq(win, a) { b } else { a };
    let mut out = win.to_vec();
    let mut st = replay(&out, now)?;
    for op in lose {
        let OpKind::Join { t, .. } = &op.body.kind else {
            continue;
        };
        if out.iter().any(|o| o.body.kind == op.body.kind) {
            continue;
        }
        let moved = Op {
            body: OpBody {
                pool: st.pool,
                prev: st.head,
                seq: st.seq + 1,
                ts: core::cmp::max(st.head_ts, *t),
                kind: op.body.kind.clone(),
            },
            sigs: Vec::new(),
        };
        if let Ok(next) = st.apply(&moved) {
            st = next;
            out.push(moved);
        }
    }
    Ok(out)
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
