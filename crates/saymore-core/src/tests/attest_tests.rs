// SPDX-License-Identifier: AGPL-3.0-only
//! Session attestation (module attest).

use super::*;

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
