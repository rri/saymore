// SPDX-License-Identifier: AGPL-3.0-only
//! Invites and replies (module link).

use super::*;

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
