// SPDX-License-Identifier: AGPL-3.0-only
//! Messages, rosters and sealed content (module msg).

use super::*;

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
