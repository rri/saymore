// SPDX-License-Identifier: AGPL-3.0-only
//! Renders `tests/vectors.json`: encodings the web app's `wire.ts` must reproduce exactly.
extern crate std;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use ed25519_dalek::{Signer, SigningKey};

use crate::attest::{Attest, TAG_ATTEST};
use crate::crypto::{blake3, signing_input};
use crate::frame::{self, Frame};
use crate::link::{Addr, HubRecord, Invite, InviteKind, TAG_INVITE, Ticket};
use crate::msg::{Content, Message, Roster, TAG_MSG, TAG_ROSTER, dm_id};
use crate::pool::{
    Op, OpBody, OpKind, Role, TAG_JOIN, TAG_OP, TAG_RECOVERY_VOTE, encode_log, join_statement,
    pool_id, recovery_vote, replay,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn render() -> String {
    let sk = |n: u8| SigningKey::from_bytes(&[n; 32]);
    let pk = |n: u8| sk(n).verifying_key().to_bytes();
    let sign = |n: u8, tag: &str, body: &[u8]| sk(n).sign(&signing_input(tag, body)).to_bytes();
    let mut out: Vec<(String, String)> = Vec::new();

    // Pool log: genesis, recovery, second device, hub, hub record, admit, join, admit, suspension,
    // a recovery change and a rejected one.
    let mut ops: Vec<Op> = Vec::new();
    let add = |ops: &mut Vec<Op>, ts: u64, kind: OpKind, signers: &[u8]| {
        let (pool, prev, seq) = match ops.last() {
            Some(l) => (l.body.pool, l.hash(), l.body.seq + 1),
            None => (pool_id(&pk(1)), [0; 32], 0),
        };
        let body = OpBody {
            pool,
            prev,
            seq,
            ts,
            kind,
        };
        let b = body.encode();
        ops.push(Op {
            body,
            sigs: signers
                .iter()
                .map(|&n| (pk(n), sign(n, TAG_OP, &b)))
                .collect(),
        });
    };
    let rec = HubRecord {
        addrs: vec![
            Addr::V4([192, 0, 2, 7]),
            Addr::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ],
        port: 47000,
        ufrag: "hubufrag".into(),
        pwd: "abcdefghijklmnopqrstuvwx".into(),
        fp: [9; 32],
    };
    add(&mut ops, 1000, OpKind::Genesis { key: pk(1) }, &[1]);
    add(&mut ops, 1001, OpKind::SetRecovery { key: pk(9) }, &[1, 9]);
    add(
        &mut ops,
        1002,
        OpKind::AddKey {
            key: pk(2),
            role: Role::Device,
        },
        &[1, 2],
    );
    add(
        &mut ops,
        1003,
        OpKind::AddKey {
            key: pk(5),
            role: Role::Hub,
        },
        &[1, 2, 5],
    );
    add(&mut ops, 1004, OpKind::HubRecord(rec.clone()), &[5]);
    add(
        &mut ops,
        1005,
        OpKind::Admit {
            key: pk(6),
            expiry: 5000,
        },
        &[1, 2, 6],
    );
    let js = join_statement(&pool_id(&pk(1)), &pk(6), &pk(7), 1006);
    add(
        &mut ops,
        1006,
        OpKind::Join {
            key: pk(7),
            admit: pk(6),
            t: 1006,
            by_admit: sign(6, TAG_JOIN, &js),
            by_key: sign(7, TAG_JOIN, &js),
        },
        &[],
    );
    add(
        &mut ops,
        1007,
        OpKind::Admit {
            key: pk(8),
            expiry: 9000,
        },
        &[1, 2, 8],
    );
    add(&mut ops, 1008, OpKind::Suspend { target: pk(2) }, &[1]);
    // Recovery changes (round 7): devices 1 and 7 vote now (2 is suspended).
    let pool = pool_id(&pk(1));
    let vote = |n: u8, key: u8, by: u8, approve: bool| {
        (
            pk(n),
            sign(
                n,
                TAG_RECOVERY_VOTE,
                &recovery_vote(&pool, &pk(key), &pk(by), 1009, approve),
            ),
        )
    };
    add(
        &mut ops,
        1009,
        OpKind::ChangeRecovery {
            key: pk(10),
            by: pk(1),
            proposed: 1009,
            votes: vec![
                vote(1, 10, 1, true),
                vote(7, 10, 1, true),
                vote(10, 10, 1, true),
            ],
        },
        &[1],
    );
    add(
        &mut ops,
        1010,
        OpKind::RejectRecovery {
            key: pk(11),
            by: pk(7),
            proposed: 1009,
            votes: vec![vote(1, 11, 7, false)],
        },
        &[1],
    );
    let st = replay(&ops, 2000).unwrap();
    out.push(("pool_log".into(), hex(&encode_log(&ops))));
    out.push(("pool_state".into(), hex(&st.encode())));
    out.push(("pool_id".into(), hex(&st.pool)));

    let mut inv = Invite {
        kind: InviteKind::Contact,
        pool: st.pool,
        head: st.head,
        secret: [4; 16],
        expiry: 1_900_000_000_000,
        tickets: vec![Ticket { hub: pk(5), rec }],
        bound: [0; 32],
        needs_reply: false,
        signer: pk(1),
        sig: [0; 64],
    };
    inv.sig = sign(1, TAG_INVITE, &inv.body());
    out.push(("invite".into(), hex(&inv.encode())));
    out.push(("redeem_token".into(), hex(&inv.redeem_token())));

    let conv = dm_id(&pool_id(&pk(1)), &pool_id(&pk(3)));
    out.push(("dm_id".into(), hex(&conv)));
    let contents = vec![
        Content::Text("hello ✓".into()),
        Content::Attachment {
            hash: blake3(b"x"),
            size: 123456,
            mime: "image/png".into(),
            name: "a.png".into(),
        },
        Content::Delivered(vec![[1; 32], [2; 32]]),
        Content::Read(vec![[3; 32]]),
        Content::Leave,
        Content::PrivateInvite(vec![1, 2, 3]),
        Content::Sync(b"{}".to_vec()),
    ];
    for (i, c) in contents.into_iter().enumerate() {
        let mut m = Message {
            conv,
            pool: pool_id(&pk(1)),
            author: pk(1),
            ts: 1_700_000_000_000 + i as u64,
            content: c,
            sig: [0; 64],
        };
        m.sig = sign(1, TAG_MSG, &m.body());
        out.push((format!("msg{i}"), hex(&m.encode())));
        out.push((format!("msg{i}_id"), hex(&m.id())));
    }

    let mut members = vec![pool_id(&pk(1)), pool_id(&pk(2)), pool_id(&pk(3))];
    members.sort();
    let mut ro = Roster {
        creator: pool_id(&pk(1)),
        members,
        ts: 5,
        nonce: [7; 16],
        signer: pk(1),
        sig: [0; 64],
    };
    ro.sig = sign(1, TAG_ROSTER, &ro.body());
    out.push(("roster".into(), hex(&ro.encode())));
    out.push(("roster_id".into(), hex(&ro.id())));

    let mut a = Attest {
        key: pk(1),
        pool: pool_id(&pk(1)),
        peer: pk(5),
        local_fp: [3; 32],
        remote_fp: [4; 32],
        nonce: [6; 16],
        ts: 1_700_000_000_000,
        sig: [0; 64],
    };
    a.sig = sign(1, TAG_ATTEST, &a.body());
    out.push(("attest".into(), hex(&a.encode())));

    let f = Frame::new(frame::SUB)
        .bytes(conv.to_vec())
        .int(17)
        .bytes(vec![]);
    out.push(("frame".into(), hex(&f.encode())));
    out.push(("seed1_pub".into(), hex(&pk(1))));

    let mut s = String::from("{\n");
    for (i, (k, v)) in out.iter().enumerate() {
        s.push_str(&format!(
            "  \"{k}\": \"{v}\"{}\n",
            if i + 1 < out.len() { "," } else { "" }
        ));
    }
    s.push_str("}\n");
    s
}
