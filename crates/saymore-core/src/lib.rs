// SPDX-License-Identifier: AGPL-3.0-only
//! saymore protocol core, shared by the web app (through `saymore-wasm`) and the hub (`saymore-hub`).
#![no_std]

extern crate alloc;

pub mod attest;
pub mod crypto;
pub mod frame;
pub mod link;
pub mod msg;
pub mod pool;
pub mod wire;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_vectors;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Error {
    Truncated = 1,
    TooLong = 2,
    Trailing = 3,
    BadUtf8 = 4,
    BadValue = 5,
    BadSignature = 6,
    BadSigners = 7,
    NoQuorum = 8,
    NoProofOfPossession = 9,
    RecoveryRequired = 10,
    NotNext = 11,
    Backdated = 12,
    Empty = 13,
    FingerprintMismatch = 14,
    /// Past its time window (a recovery change after its hour).
    Expired = 15,
}
