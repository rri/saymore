// SPDX-License-Identifier: AGPL-3.0-only
//! The core's tests, one file per module, sharing the helpers below.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use ed25519_dalek::{Signer, SigningKey};

use crate::Error;
use crate::attest::{Attest, TAG_ATTEST};
use crate::crypto::{Key, blake3, signing_input, verify};
use crate::frame::{self, Frame};
use crate::link::{Addr, HubRecord, Invite, InviteKind, Reply, TAG_INVITE, TAG_REPLY, Ticket};
use crate::msg::{Content, Message, Roster, TAG_MSG, TAG_ROSTER, dm_id};
use crate::pool::{
    Op, OpBody, OpKind, PoolState, Role, SUSPEND_WINDOW_MS, TAG_JOIN, TAG_OP, decode_log,
    encode_log, join_statement, merge, pool_id, quorum, replay,
};

mod attest_tests;
mod crypto_tests;
mod frame_tests;
mod link_tests;
mod msg_tests;
mod pool_tests;
mod vectors_tests;

pub(super) fn sk(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub(super) fn pk(n: u8) -> Key {
    sk(n).verifying_key().to_bytes()
}

pub(super) fn sign(n: u8, tag: &str, body: &[u8]) -> [u8; 64] {
    sk(n).sign(&signing_input(tag, body)).to_bytes()
}

pub(super) struct Log {
    pub(super) ops: Vec<Op>,
}

impl Log {
    pub(super) fn genesis(n: u8, ts: u64) -> Log {
        let body = OpBody {
            pool: pool_id(&pk(n)),
            prev: [0; 32],
            seq: 0,
            ts,
            kind: OpKind::Genesis { key: pk(n) },
        };
        let sig = sign(n, TAG_OP, &body.encode());
        Log {
            ops: vec![Op {
                body,
                sigs: vec![(pk(n), sig)],
            }],
        }
    }
    pub(super) fn state(&self, now: u64) -> Result<PoolState, Error> {
        replay(&self.ops, now)
    }
    pub(super) fn next(&self, ts: u64, kind: OpKind, signers: &[u8]) -> Op {
        let last = self.ops.last().unwrap();
        let body = OpBody {
            pool: last.body.pool,
            prev: last.hash(),
            seq: last.body.seq + 1,
            ts,
            kind,
        };
        let bytes = body.encode();
        Op {
            body,
            sigs: signers
                .iter()
                .map(|&n| (pk(n), sign(n, TAG_OP, &bytes)))
                .collect(),
        }
    }
    pub(super) fn push(
        &mut self,
        ts: u64,
        kind: OpKind,
        signers: &[u8],
    ) -> Result<PoolState, Error> {
        let op = self.next(ts, kind, signers);
        let st = self.state(ts)?.apply(&op)?;
        self.ops.push(op);
        Ok(st)
    }
}

pub(super) fn hub_record() -> HubRecord {
    HubRecord {
        addrs: vec![
            Addr::V4([192, 0, 2, 7]),
            Addr::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ],
        port: 47000,
        ufrag: String::from("hubufrag"),
        pwd: String::from("abcdefghijklmnopqrstuvwx"),
        fp: [9; 32],
    }
}

pub(super) fn join(log: &Log, ts: u64, key: u8, admit: u8, t: u64) -> Op {
    let st = join_statement(&log.ops[0].body.pool, &pk(admit), &pk(key), t);
    log.next(
        ts,
        OpKind::Join {
            key: pk(key),
            admit: pk(admit),
            t,
            by_admit: sign(admit, TAG_JOIN, &st),
            by_key: sign(key, TAG_JOIN, &st),
        },
        &[],
    )
}

pub(super) fn with_recovery() -> Log {
    let mut log = Log::genesis(1, 1000);
    log.push(1001, OpKind::SetRecovery { key: pk(9) }, &[1, 9])
        .unwrap();
    log
}

pub(super) fn two_device_pool() -> Log {
    let mut log = Log::genesis(1, 1000);
    log.push(1001, OpKind::SetRecovery { key: pk(9) }, &[1, 9])
        .unwrap();
    log.push(
        1002,
        OpKind::AddKey {
            key: pk(2),
            role: Role::Device,
        },
        &[1, 2],
    )
    .unwrap();
    log
}
