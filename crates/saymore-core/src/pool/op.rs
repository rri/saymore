// SPDX-License-Identifier: AGPL-3.0-only
//! Pool operations: kinds, bodies, signatures, and the log encoding.

use super::*;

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
    /// The first recovery key, or (in logs made before round 7) a change signed by a quorum
    /// against the log's head.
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
    /// A new recovery key, proposed by device `by` at `proposed` (round 7): `votes` are approvals
    /// (`recovery_vote` with `approve`), each signed on its own rather than on the log's head, so
    /// they hold however the log moves on, until `proposed + RECOVERY_WINDOW_MS`. The new key's
    /// own approval proves possession.
    ChangeRecovery {
        key: Key,
        by: Key,
        proposed: u64,
        votes: Vec<(Key, Sig)>,
    },
    /// A proposed recovery key rejected by enough of the other devices: it can never be used.
    RejectRecovery {
        key: Key,
        by: Key,
        proposed: u64,
        votes: Vec<(Key, Sig)>,
    },
}

/// What a device signs to approve or reject a proposed recovery key.
pub fn recovery_vote(pool: &Hash, key: &Key, by: &Key, proposed: u64, approve: bool) -> Vec<u8> {
    let mut w = Writer::new();
    w.fixed(pool)
        .fixed(key)
        .fixed(by)
        .u64(proposed)
        .u8(u8::from(approve));
    w.finish()
}

fn write_votes<'a>(w: &'a mut Writer, votes: &[(Key, Sig)]) -> &'a mut Writer {
    w.count(votes.len());
    for (k, s) in votes {
        w.fixed(k).fixed(s);
    }
    w
}

fn read_votes(r: &mut Reader) -> Result<Vec<(Key, Sig)>, Error> {
    let n = r.count()?;
    if n > 64 {
        return Err(Error::TooLong);
    }
    let mut votes = Vec::with_capacity(n);
    for _ in 0..n {
        votes.push((r.fixed()?, r.fixed()?));
    }
    Ok(votes)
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
            OpKind::ChangeRecovery {
                key,
                by,
                proposed,
                votes,
            } => {
                w.u8(12).fixed(key).fixed(by).u64(*proposed);
                write_votes(&mut w, votes)
            }
            OpKind::RejectRecovery {
                key,
                by,
                proposed,
                votes,
            } => {
                w.u8(13).fixed(key).fixed(by).u64(*proposed);
                write_votes(&mut w, votes)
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
            12 => OpKind::ChangeRecovery {
                key: r.fixed()?,
                by: r.fixed()?,
                proposed: r.u64()?,
                votes: read_votes(r)?,
            },
            13 => OpKind::RejectRecovery {
                key: r.fixed()?,
                by: r.fixed()?,
                proposed: r.u64()?,
                votes: read_votes(r)?,
            },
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
