// SPDX-License-Identifier: AGPL-3.0-only
//! Data-channel frames (module frame).

use super::*;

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
