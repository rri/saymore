// SPDX-License-Identifier: AGPL-3.0-only
//! Pool rules, replay and merge (module pool).

use super::*;
use crate::crypto::Sig;
use crate::pool::{RECOVERY_WINDOW_MS, TAG_RECOVERY_VOTE, recovery_vote};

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
fn a_removed_hub_may_return_and_a_device_may_leave_alone() {
    let mut log = two_device_pool();
    let add = OpKind::AddKey {
        key: pk(41),
        role: Role::Hub,
    };
    log.push(3000, add.clone(), &[1, 41]).unwrap();
    log.push(3001, OpKind::RemoveKey { key: pk(41) }, &[1])
        .unwrap();
    let st = log.push(3002, add, &[2, 41]).unwrap();
    assert!(st.is_active(&pk(41), Role::Hub), "the shared hub is back");
    // A removed device never returns.
    let st = log
        .push(3003, OpKind::RemoveKey { key: pk(2) }, &[2])
        .unwrap();
    assert!(
        !st.is_active(&pk(2), Role::Device),
        "device 2 signed itself out"
    );
    assert_eq!(
        log.push(
            3004,
            OpKind::AddKey {
                key: pk(2),
                role: Role::Device
            },
            &[1, 2]
        ),
        Err(Error::BadValue)
    );
}

// ---- recovery key changes (round 7) ------------------------------------------------------------

/// Votes by devices `voters` on recovery key `key` proposed by `by` at `proposed`.
fn votes(
    log: &Log,
    key: u8,
    by: u8,
    proposed: u64,
    approve: bool,
    voters: &[u8],
) -> Vec<(Key, Sig)> {
    let st = recovery_vote(&log.ops[0].body.pool, &pk(key), &pk(by), proposed, approve);
    voters
        .iter()
        .map(|&n| (pk(n), sign(n, TAG_RECOVERY_VOTE, &st)))
        .collect()
}

fn change(log: &Log, key: u8, by: u8, proposed: u64, voters: &[u8]) -> OpKind {
    OpKind::ChangeRecovery {
        key: pk(key),
        by: pk(by),
        proposed,
        votes: votes(log, key, by, proposed, true, voters),
    }
}

#[test]
fn recovery_change_on_the_only_device_applies_at_once() {
    let mut log = with_recovery();
    let st = log
        .push(2000, change(&log, 10, 1, 2000, &[1, 10]), &[1])
        .unwrap();
    assert_eq!(st.recovery, Some(pk(10)));
    // The old key is gone for good.
    assert_eq!(
        log.push(2001, change(&log, 9, 1, 2001, &[1, 9]), &[1])
            .err(),
        Some(Error::BadValue)
    );
}

#[test]
fn recovery_change_needs_quorum_and_the_new_keys_own_vote() {
    let mut log = two_device_pool();
    let k = change(&log, 10, 1, 2000, &[1, 10]);
    assert_eq!(log.push(2000, k, &[1]).err(), Some(Error::NoQuorum));
    let k = change(&log, 10, 1, 2000, &[1, 2]);
    assert_eq!(
        log.push(2000, k, &[1]).err(),
        Some(Error::NoProofOfPossession)
    );
    // The proposer must approve its own change.
    let k = change(&log, 10, 1, 2000, &[2, 10]);
    assert_eq!(log.push(2000, k, &[2]).err(), Some(Error::BadSigners));
    // A rejection doesn't count as an approval.
    let mut v = votes(&log, 10, 1, 2000, true, &[1, 10]);
    v.extend(votes(&log, 10, 1, 2000, false, &[2]));
    let k = OpKind::ChangeRecovery {
        key: pk(10),
        by: pk(1),
        proposed: 2000,
        votes: v,
    };
    assert_eq!(log.push(2000, k, &[1]).err(), Some(Error::BadSignature));
    // A key outside the pool can't vote.
    let k = change(&log, 10, 1, 2000, &[1, 4, 10]);
    assert_eq!(log.push(2000, k, &[1]).err(), Some(Error::BadSigners));
    let k = change(&log, 10, 1, 2000, &[1, 2, 10]);
    assert_eq!(log.push(2000, k, &[2]).unwrap().recovery, Some(pk(10)));
}

#[test]
fn recovery_votes_hold_however_the_log_moves_on_within_the_hour() {
    let mut log = two_device_pool();
    // Approvals gathered against one head; meanwhile something else is appended.
    let k = change(&log, 10, 1, 2000, &[1, 2, 10]);
    log.push(2100, OpKind::DeviceBox { key: pk(30) }, &[1])
        .unwrap();
    assert_eq!(log.push(2200, k, &[2]).unwrap().recovery, Some(pk(10)));
}

#[test]
fn recovery_change_expires_after_an_hour() {
    let mut log = two_device_pool();
    let late = 2000 + RECOVERY_WINDOW_MS + 1;
    let k = change(&log, 10, 1, 2000, &[1, 2, 10]);
    assert_eq!(log.push(late, k, &[1]).err(), Some(Error::Expired));
    // Nor before it was proposed.
    let k = change(&log, 10, 1, 5000, &[1, 2, 10]);
    assert_eq!(log.push(4000, k, &[1]).err(), Some(Error::Expired));
}

#[test]
fn a_rejected_recovery_key_is_burnt() {
    let mut log = two_device_pool();
    // The proposer's own rejection doesn't count.
    let r = OpKind::RejectRecovery {
        key: pk(10),
        by: pk(1),
        proposed: 2000,
        votes: votes(&log, 10, 1, 2000, false, &[1]),
    };
    assert_eq!(log.push(2001, r, &[1]).err(), Some(Error::NoQuorum));
    let r = OpKind::RejectRecovery {
        key: pk(10),
        by: pk(1),
        proposed: 2000,
        votes: votes(&log, 10, 1, 2000, false, &[2]),
    };
    let st = log.push(2001, r, &[2]).unwrap();
    assert_eq!(st.recovery, Some(pk(9)), "the old key still works");
    // Approvals arriving later can't bring it back.
    let k = change(&log, 10, 1, 2000, &[1, 2, 10]);
    assert_eq!(log.push(2002, k, &[1]).err(), Some(Error::BadValue));
}
