// SPDX-License-Identifier: AGPL-3.0-only
//! DTLS attestation (docs/PLAN.md §7).
//!
//! A hub accepts any DTLS client certificate. The first message on the data channel binds the
//! connection to an identity: the instance signs both DTLS fingerprints (its own and the
//! peer's), a fresh nonce and a timestamp. The browser guarantees the peer holds the
//! certificate behind each fingerprint, so a valid attestation proves the instance key is at
//! the other end of this very DTLS session.

use alloc::vec::Vec;

use crate::Error;
use crate::crypto::{Hash, Key, Sig, verify};
use crate::wire::{Reader, Writer};

pub const TAG_ATTEST: &str = "saymore/attest/1";
/// How far an attestation's timestamp may be from the verifier's clock.
pub const MAX_SKEW_MS: u64 = 10 * 60 * 1000;

#[derive(Clone, PartialEq, Debug)]
pub struct Attest {
    pub key: Key,
    pub pool: Hash,
    /// The instance key expected at the other end, or zeros when not yet known.
    pub peer: Key,
    /// SHA-256 fingerprint of the signer's own DTLS certificate.
    pub local_fp: [u8; 32],
    /// SHA-256 fingerprint of the peer's DTLS certificate.
    pub remote_fp: [u8; 32],
    pub nonce: [u8; 16],
    pub ts: u64,
    pub sig: Sig,
}

impl Attest {
    pub fn body(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.key)
            .fixed(&self.pool)
            .fixed(&self.peer)
            .fixed(&self.local_fp)
            .fixed(&self.remote_fp)
            .fixed(&self.nonce)
            .u64(self.ts);
        w.finish()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.body();
        v.extend_from_slice(&self.sig);
        v
    }
    pub fn decode(buf: &[u8]) -> Result<Attest, Error> {
        let mut r = Reader::new(buf);
        let a = Attest {
            key: r.fixed()?,
            pool: r.fixed()?,
            peer: r.fixed()?,
            local_fp: r.fixed()?,
            remote_fp: r.fixed()?,
            nonce: r.fixed()?,
            ts: r.u64()?,
            sig: r.fixed()?,
        };
        r.end()?;
        if !verify(&a.key, TAG_ATTEST, &a.body(), &a.sig) {
            return Err(Error::BadSignature);
        }
        Ok(a)
    }
    /// Checks the attestation against what this end observed on the DTLS session.
    pub fn check(
        &self,
        my_key: &Key,
        my_fp: &[u8; 32],
        observed_peer_fp: &[u8; 32],
        now: u64,
    ) -> Result<(), Error> {
        if &self.remote_fp != my_fp || &self.local_fp != observed_peer_fp {
            return Err(Error::FingerprintMismatch);
        }
        if self.peer != [0; 32] && &self.peer != my_key {
            return Err(Error::FingerprintMismatch);
        }
        if self.ts.abs_diff(now) > MAX_SKEW_MS {
            return Err(Error::Backdated);
        }
        Ok(())
    }
}
