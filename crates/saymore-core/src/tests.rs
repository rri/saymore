// SPDX-License-Identifier: AGPL-3.0-only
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

fn sk(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn pk(n: u8) -> Key {
    sk(n).verifying_key().to_bytes()
}
fn sign(n: u8, tag: &str, body: &[u8]) -> [u8; 64] {
    sk(n).sign(&signing_input(tag, body)).to_bytes()
}

struct Log {
    ops: Vec<Op>,
}

impl Log {
    fn genesis(n: u8, ts: u64) -> Log {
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
    fn state(&self, now: u64) -> Result<PoolState, Error> {
        replay(&self.ops, now)
    }
    fn next(&self, ts: u64, kind: OpKind, signers: &[u8]) -> Op {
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
    fn push(&mut self, ts: u64, kind: OpKind, signers: &[u8]) -> Result<PoolState, Error> {
        let op = self.next(ts, kind, signers);
        let st = self.state(ts)?.apply(&op)?;
        self.ops.push(op);
        Ok(st)
    }
}

fn hub_record() -> HubRecord {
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

#[test]
fn blake3_vector() {
    assert_eq!(
        blake3(b""),
        [
            0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
            0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
            0xe4, 0x1f, 0x32, 0x62
        ]
    );
}

#[test]
fn verify_rejects_tampering_and_malleability() {
    let s = sign(1, "t", b"hello");
    assert!(verify(&pk(1), "t", b"hello", &s));
    assert!(!verify(&pk(1), "t", b"hellO", &s));
    assert!(!verify(&pk(1), "u", b"hello", &s));
    let mut bad = s;
    bad[63] |= 0xf0; // S >= L
    assert!(!verify(&pk(1), "t", b"hello", &bad));
}

#[test]
fn quorum_table() {
    assert_eq!(
        [
            quorum(1),
            quorum(2),
            quorum(3),
            quorum(4),
            quorum(5),
            quorum(9)
        ],
        [1, 2, 2, 3, 3, 3]
    );
}

#[test]
fn genesis_and_log_roundtrip() {
    let log = Log::genesis(1, 1000);
    let st = log.state(1000).unwrap();
    assert_eq!(st.pool, pool_id(&pk(1)));
    assert_eq!(st.voting(), vec![pk(1)]);
    let enc = encode_log(&log.ops);
    assert_eq!(decode_log(&enc).unwrap(), log.ops);
}

#[test]
fn genesis_with_spoofed_pool_id_is_rejected() {
    let mut log = Log::genesis(1, 1000);
    log.ops[0].body.pool = [7; 32];
    let b = log.ops[0].body.encode();
    log.ops[0].sigs = vec![(pk(1), sign(1, TAG_OP, &b))];
    assert_eq!(log.state(1000), Err(Error::NotNext));
}

#[test]
fn second_device_requires_recovery_key() {
    let mut log = Log::genesis(1, 1000);
    assert_eq!(
        log.push(
            1001,
            OpKind::AddKey {
                key: pk(2),
                role: Role::Device
            },
            &[1, 2]
        ),
        Err(Error::RecoveryRequired)
    );
    log.push(1002, OpKind::SetRecovery { key: pk(9) }, &[1, 9])
        .unwrap();
    let st = log
        .push(
            1003,
            OpKind::AddKey {
                key: pk(2),
                role: Role::Device,
            },
            &[1, 2],
        )
        .unwrap();
    assert_eq!(st.voting().len(), 2);
}

fn join(log: &Log, ts: u64, key: u8, admit: u8, t: u64) -> Op {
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

fn with_recovery() -> Log {
    let mut log = Log::genesis(1, 1000);
    log.push(1001, OpKind::SetRecovery { key: pk(9) }, &[1, 9])
        .unwrap();
    log
}

#[test]
fn admit_then_join_adds_a_voting_device_once() {
    let mut log = Log::genesis(1, 1000);
    let admit = OpKind::Admit {
        key: pk(6),
        expiry: 5000,
    };
    assert_eq!(
        log.push(1001, admit.clone(), &[1, 6]),
        Err(Error::RecoveryRequired)
    );
    let mut log = with_recovery();
    assert_eq!(
        log.push(1002, admit.clone(), &[1]),
        Err(Error::NoProofOfPossession)
    );
    log.push(1002, admit, &[1, 6]).unwrap();
    // A join must carry no op signatures, valid statements, and a time inside the admit.
    let good = join(&log, 1003, 2, 6, 1003);
    let mut signed = good.clone();
    signed
        .sigs
        .push((pk(2), sign(2, TAG_OP, &good.body.encode())));
    let st = log.state(1003).unwrap();
    assert_eq!(st.apply(&signed), Err(Error::BadSigners));
    assert_eq!(
        st.apply(&join(&log, 1003, 2, 6, 6000)),
        Err(Error::BadValue)
    );
    assert_eq!(
        st.apply(&join(&log, 1003, 2, 7, 1003)),
        Err(Error::BadValue)
    );
    let mut forged = good.clone();
    if let OpKind::Join { by_key, .. } = &mut forged.body.kind {
        by_key[0] ^= 1;
    }
    assert_eq!(st.apply(&forged), Err(Error::NoProofOfPossession));
    let st = st.apply(&good).unwrap();
    log.ops.push(good);
    assert_eq!(st.voting().len(), 2);
    assert!(st.admits.is_empty());
    // The admit is used up.
    assert_eq!(
        st.apply(&join(&log, 1004, 3, 6, 1004)),
        Err(Error::BadValue)
    );
}

#[test]
fn merge_moves_joins_onto_the_preferred_branch() {
    let mut base = with_recovery();
    base.push(
        1002,
        OpKind::Admit {
            key: pk(6),
            expiry: 5000,
        },
        &[1, 6],
    )
    .unwrap();
    // The new device's branch: the join.
    let mut joined = Log {
        ops: base.ops.clone(),
    };
    let j = join(&joined, 1003, 2, 6, 1003);
    joined.ops.push(j);
    // The old device's branch: two other changes, so it's longer and wins.
    let mut other = Log {
        ops: base.ops.clone(),
    };
    other
        .push(
            1004,
            OpKind::Admit {
                key: pk(7),
                expiry: 6000,
            },
            &[1, 7],
        )
        .unwrap();
    other
        .push(1005, OpKind::SetRecovery { key: pk(10) }, &[1, 10])
        .unwrap();
    for (a, b) in [(&joined.ops, &other.ops), (&other.ops, &joined.ops)] {
        let m = merge(a, b, 2000).unwrap();
        assert_eq!(m.len(), other.ops.len() + 1);
        let st = replay(&m, 2000).unwrap();
        assert!(st.is_active(&pk(2), Role::Device));
        assert_eq!(st.admits.len(), 1);
        // Merging again changes nothing.
        assert_eq!(merge(&m, b, 2000).unwrap(), m);
    }
}

#[test]
fn adding_needs_quorum_and_proof_of_possession() {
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
    // Two voting keys: quorum 2.
    assert_eq!(
        log.push(
            1003,
            OpKind::AddKey {
                key: pk(3),
                role: Role::Device
            },
            &[1, 3]
        ),
        Err(Error::NoQuorum)
    );
    assert_eq!(
        log.push(
            1003,
            OpKind::AddKey {
                key: pk(3),
                role: Role::Device
            },
            &[1, 2]
        ),
        Err(Error::NoProofOfPossession)
    );
    assert_eq!(
        log.push(
            1003,
            OpKind::AddKey {
                key: pk(3),
                role: Role::Device
            },
            &[1, 2, 4, 3]
        ),
        Err(Error::BadSigners)
    );
    log.push(
        1003,
        OpKind::AddKey {
            key: pk(3),
            role: Role::Device,
        },
        &[1, 2, 3],
    )
    .unwrap();
}

#[test]
fn hubs_do_not_vote_and_publish_records() {
    let mut log = Log::genesis(1, 1000);
    let st = log
        .push(
            1001,
            OpKind::AddKey {
                key: pk(5),
                role: Role::Hub,
            },
            &[1, 5],
        )
        .unwrap();
    assert_eq!(st.voting(), vec![pk(1)]);
    assert_eq!(
        log.push(1002, OpKind::HubRecord(hub_record()), &[1]),
        Err(Error::BadSigners)
    );
    let st = log
        .push(1002, OpKind::HubRecord(hub_record()), &[5])
        .unwrap();
    assert_eq!(st.hub_record(&pk(5)), Some(&hub_record()));
    // A hub can't help reach quorum.
    log.push(1003, OpKind::SetRecovery { key: pk(9) }, &[1, 9])
        .unwrap();
    log.push(
        1004,
        OpKind::AddKey {
            key: pk(2),
            role: Role::Device,
        },
        &[1, 2],
    )
    .unwrap();
    assert_eq!(
        log.push(
            1005,
            OpKind::AddKey {
                key: pk(3),
                role: Role::Device
            },
            &[1, 5, 3]
        ),
        Err(Error::BadSigners)
    );
}

fn two_device_pool() -> Log {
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

#[test]
fn suspension_takes_effect_at_once_and_becomes_removal() {
    let mut log = two_device_pool();
    let st = log
        .push(2000, OpKind::Suspend { target: pk(2) }, &[1])
        .unwrap();
    assert_eq!(st.voting(), vec![pk(1)]);
    assert!(!st.accepts_author(&pk(2), 2000));
    // The remaining device alone is now the quorum.
    log.push(
        2001,
        OpKind::AddKey {
            key: pk(3),
            role: Role::Device,
        },
        &[1, 3],
    )
    .unwrap();
    let later = log.state(2000 + SUSPEND_WINDOW_MS).unwrap();
    assert!(later.removed.iter().any(|r| r.key == pk(2)));
    assert!(later.suspensions.is_empty());
}

#[test]
fn suspended_key_cannot_suspend_back_but_can_contest() {
    let mut log = two_device_pool();
    log.push(2000, OpKind::Suspend { target: pk(2) }, &[1])
        .unwrap();
    assert_eq!(
        log.push(2001, OpKind::Suspend { target: pk(1) }, &[2]),
        Err(Error::BadSigners)
    );
    let susp = log.ops.last().unwrap().hash();
    let st = log
        .push(2002, OpKind::Contest { suspension: susp }, &[2])
        .unwrap();
    // In dispute: both vote again; the suspension never becomes a removal.
    assert_eq!(st.voting().len(), 2);
    let later = log.state(2000 + 2 * SUSPEND_WINDOW_MS).unwrap();
    assert!(later.removed.iter().all(|r| r.key != pk(2)));
    // Only the recovery key resolves it.
    assert_eq!(
        log.push(
            2003,
            OpKind::Resolve {
                remove: vec![pk(2)]
            },
            &[1]
        ),
        Err(Error::BadSigners)
    );
    let st = log
        .push(
            2004,
            OpKind::Resolve {
                remove: vec![pk(2)],
            },
            &[9],
        )
        .unwrap();
    assert_eq!(st.voting(), vec![pk(1)]);
}

#[test]
fn late_contest_is_rejected() {
    let mut log = two_device_pool();
    log.push(2000, OpKind::Suspend { target: pk(2) }, &[1])
        .unwrap();
    let susp = log.ops.last().unwrap().hash();
    let op = log.next(
        2000 + SUSPEND_WINDOW_MS,
        OpKind::Contest { suspension: susp },
        &[2],
    );
    assert!(log.state(2000).unwrap().apply(&op).is_err());
}

#[test]
fn ops_must_chain_and_not_go_back_in_time() {
    let mut log = two_device_pool();
    let mut op = log.next(5000, OpKind::Suspend { target: pk(2) }, &[1]);
    op.body.seq += 1;
    assert_eq!(log.state(5000).unwrap().apply(&op), Err(Error::NotNext));
    assert_eq!(
        log.push(10, OpKind::Suspend { target: pk(2) }, &[1]),
        Err(Error::Backdated)
    );
}

#[test]
fn invite_reply_roundtrip_and_tamper() {
    let mut inv = Invite {
        kind: InviteKind::Contact,
        pool: pool_id(&pk(1)),
        head: [3; 32],
        secret: [4; 16],
        expiry: 99,
        tickets: vec![Ticket {
            hub: pk(5),
            rec: hub_record(),
        }],
        bound: [0; 32],
        needs_reply: false,
        signer: pk(1),
        sig: [0; 64],
    };
    inv.sig = sign(1, TAG_INVITE, &inv.body());
    let enc = inv.encode();
    assert_eq!(Invite::decode(&enc).unwrap(), inv);
    let mut bad = enc.clone();
    bad[40] ^= 1;
    assert!(Invite::decode(&bad).is_err());

    let tickets = vec![];
    let mut rep = Reply {
        pool: pool_id(&pk(2)),
        head: [6; 32],
        mac: Reply::mac_for(&inv.secret, &pool_id(&pk(2)), &[6; 32], &tickets),
        tickets,
        signer: pk(2),
        sig: [0; 64],
    };
    rep.sig = sign(2, TAG_REPLY, &rep.body());
    let dec = Reply::decode(&rep.encode()).unwrap();
    assert!(dec.check_mac(&inv.secret));
    assert!(!dec.check_mac(&[5; 16]));
}

#[test]
fn messages_and_rosters() {
    let conv = dm_id(&pool_id(&pk(1)), &pool_id(&pk(2)));
    assert_eq!(conv, dm_id(&pool_id(&pk(2)), &pool_id(&pk(1))));
    let mut m = Message {
        conv,
        pool: pool_id(&pk(1)),
        author: pk(1),
        ts: 7,
        content: Content::Text("hi ✓".into()),
        sig: [0; 64],
    };
    m.sig = sign(1, TAG_MSG, &m.body());
    let enc = m.encode();
    assert_eq!(Message::decode(&enc).unwrap(), m);
    let mut bad = enc.clone();
    bad[100] ^= 1;
    assert!(Message::decode(&bad).is_err());

    let mut members = vec![pool_id(&pk(1)), pool_id(&pk(2)), pool_id(&pk(3))];
    members.sort();
    let mut ro = Roster {
        creator: pool_id(&pk(1)),
        members,
        ts: 1,
        nonce: [1; 16],
        signer: pk(1),
        sig: [0; 64],
    };
    ro.sig = sign(1, TAG_ROSTER, &ro.body());
    assert_eq!(Roster::decode(&ro.encode()).unwrap().id(), ro.id());
}

#[test]
fn attestation_binds_fingerprints() {
    let mut a = Attest {
        key: pk(1),
        pool: [2; 32],
        peer: pk(5),
        local_fp: [3; 32],
        remote_fp: [4; 32],
        nonce: [0; 16],
        ts: 1_000_000,
        sig: [0; 64],
    };
    a.sig = sign(1, TAG_ATTEST, &a.body());
    let d = Attest::decode(&a.encode()).unwrap();
    assert!(d.check(&pk(5), &[4; 32], &[3; 32], 1_000_000).is_ok());
    assert_eq!(
        d.check(&pk(5), &[4; 32], &[8; 32], 1_000_000),
        Err(Error::FingerprintMismatch)
    );
    assert_eq!(
        d.check(&pk(6), &[4; 32], &[3; 32], 1_000_000),
        Err(Error::FingerprintMismatch)
    );
    assert_eq!(
        d.check(&pk(5), &[4; 32], &[3; 32], 1_000_000 + 3_600_000),
        Err(Error::Backdated)
    );
}

#[test]
fn frames_roundtrip_and_reject_garbage() {
    let f = Frame::new(frame::MSG_AT)
        .bytes([1u8; 32])
        .int(42)
        .bytes(vec![9u8; 10]);
    assert_eq!(Frame::decode(&f.encode()).unwrap(), f);
    assert!(Frame::decode(&[1, 0, 0, 0, 5]).is_err());
    assert!(Frame::decode(&[1, 0xff, 0xff, 0xff, 0xff]).is_err());
}

/// Golden vectors shared with the web app's encoder (`tests/vectors.json`).
#[test]
fn golden_vectors_are_current() {
    let v = crate::tests_vectors::render();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors.json");
    extern crate std;
    match std::fs::read_to_string(path) {
        Ok(existing) if existing == v => {}
        _ if std::env::var("SAYMORE_WRITE_VECTORS").is_ok() => std::fs::write(path, &v).unwrap(),
        _ => panic!("tests/vectors.json is out of date; rerun with SAYMORE_WRITE_VECTORS=1"),
    }
}

#[test]
fn one_device_admits_and_changes_hubs_alone() {
    // Two voting devices: quorum is 2, but an admit or a hub change needs only one (round 4).
    let mut log = two_device_pool();
    log.push(
        3000,
        OpKind::Admit {
            key: pk(40),
            expiry: 9000,
        },
        &[1, 40],
    )
    .unwrap();
    log.push(
        3001,
        OpKind::AddKey {
            key: pk(41),
            role: Role::Hub,
        },
        &[2, 41],
    )
    .unwrap();
    let st = log
        .push(3002, OpKind::RemoveKey { key: pk(41) }, &[1])
        .unwrap();
    assert!(!st.is_active(&pk(41), Role::Hub));
    // A device still needs quorum.
    assert_eq!(
        log.push(
            3003,
            OpKind::AddKey {
                key: pk(42),
                role: Role::Device
            },
            &[1, 42],
        ),
        Err(Error::NoQuorum)
    );
}

#[test]
fn box_keys_are_set_by_one_active_device() {
    let mut log = two_device_pool();
    log.push(3000, OpKind::DeviceBox { key: [7; 32] }, &[2])
        .unwrap();
    let pb = |k: u8| OpKind::PoolBox {
        key: [k; 32],
        eph: [9; 32],
        wraps: vec![(pk(1), [3; 48]), (pk(2), [4; 48])],
    };
    let st = log.push(3001, pb(5), &[1]).unwrap();
    assert_eq!(st.boxes, vec![[5; 32]]);
    // Repeating the current key (new wraps) doesn't add a key; a new one does.
    let st = log.push(3002, pb(5), &[2]).unwrap();
    assert_eq!(st.boxes.len(), 1);
    let st = log.push(3003, pb(6), &[2]).unwrap();
    assert_eq!(st.boxes, vec![[5; 32], [6; 32]]);
    // Two signers, or a key that isn't an active device, are refused.
    assert_eq!(log.push(3004, pb(8), &[1, 2]), Err(Error::BadSigners));
    assert_eq!(log.push(3004, pb(8), &[50]), Err(Error::BadSigners));
    // Round trip through the log encoding.
    let ops = decode_log(&encode_log(&log.ops)).unwrap();
    assert_eq!(ops, log.ops);
}

#[test]
fn hubs_accept_only_sealed_content() {
    let sealed = Content::Sealed {
        kid: [1; 16],
        nonce: [2; 12],
        ct: vec![3; 40],
    };
    let keys = Content::Keys {
        kid: [1; 16],
        eph: [4; 32],
        wraps: vec![([5; 32], [6; 32], [7; 48])],
    };
    assert!(sealed.hub_visible() && keys.hub_visible() && Content::Leave.hub_visible());
    assert!(!Content::Text("hi".into()).hub_visible());
    for content in [sealed, keys] {
        let body = Message {
            conv: [1; 32],
            pool: pool_id(&pk(1)),
            author: pk(1),
            ts: 5,
            content,
            sig: [0; 64],
        };
        let sig = sign(1, TAG_MSG, &body.body());
        let m = Message { sig, ..body };
        assert_eq!(Message::decode(&m.encode()).unwrap(), m);
    }
}
