// SPDX-License-Identifier: AGPL-3.0-only
//! BLAKE3 and strict Ed25519 verification (module crypto).

use super::*;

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
