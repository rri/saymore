// SPDX-License-Identifier: AGPL-3.0-only
//! Identity pools: an append-only, hash-chained log of signed operations.
//!
//! A pool's state is whatever replaying its operations from genesis produces. The pool ID is
//! BLAKE3 of the genesis key. Rules (docs/PLAN.md §5):
//! - Voting keys are device keys that are not under a pending suspension. Hub keys never vote
//!   (D5); the recovery key only settles disputes (D14).
//! - Quorum is `min(floor(N/2)+1, 3)` over the N voting keys.
//! - Keys never expire (D13). Any one voting device can suspend another key on its own; the
//!   suspension takes effect at once and becomes a removal after `SUSPEND_WINDOW_MS`, unless
//!   the target contests it first. A contested suspension puts the pool in dispute: the target
//!   votes again, and only the recovery key can resolve it.
//! - A recovery key must exist before a second voting device is added (D14).
//! - Keys added must sign the operation that adds them (proof of possession).
//! - Any one voting device may, on its own, `Admit` a one-time key, add a hub key, or remove a
//!   hub key (round 4); other key changes need quorum. A removed hub key may be added again (a
//!   shared hub switched back on); no other key is ever reused. A device may remove itself on
//!   its own signature (signing out).
//! - Linking by a single pull (D33): a device can `Admit` a one-time key with an expiry. A new
//!   device then `Join`s with that key: the join carries two head-independent statements (the
//!   admit key and the new key each sign pool, admit key, new key and time), so any holder of a
//!   join can re-append it onto another branch when two copies of the log meet (`merge`).
//! - A recovery key change (round 7) is proposed by one device and approved by a quorum within
//!   `RECOVERY_WINDOW_MS`: each approval is a `recovery_vote` signed on its own, so it doesn't
//!   depend on the log's head; `ChangeRecovery` carries them. `RejectRecovery` carries
//!   rejections from as many of the other devices as approval needs; the key is then burnt.
//! - Box keys (D41): one active device sets its own device box key, or the pool's box key with
//!   wraps for devices (at most 64).
//!
//! Submodules: `op` (operations and their encoding), `state` (the state and the rules each
//! operation must meet), `log` (replaying a log, fork choice and merging).

mod log;
mod op;
mod state;

pub use log::*;
pub use op::*;
pub use state::*;

use alloc::vec::Vec;

use crate::Error;
use crate::crypto::{Hash, Key, Sig, blake3, verify};
use crate::link::HubRecord;
use crate::wire::{Reader, Writer};

pub const TAG_OP: &str = "saymore/op/1";
pub const TAG_JOIN: &str = "saymore/join/1";
pub const TAG_RECOVERY_VOTE: &str = "saymore/recovery-vote/1";
/// How long a proposed recovery key can gather approvals (round 7).
pub const RECOVERY_WINDOW_MS: u64 = 3_600_000;
pub const SUSPEND_WINDOW_MS: u64 = 7 * 24 * 3600 * 1000;
/// Messages signed by a removed key are still accepted if signed this soon before removal
/// settles.
pub const GRACE_MS: u64 = 3600 * 1000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Device = 0,
    Hub = 1,
    Recovery = 2,
}

impl Role {
    fn from_u8(v: u8) -> Result<Role, Error> {
        match v {
            0 => Ok(Role::Device),
            1 => Ok(Role::Hub),
            2 => Ok(Role::Recovery),
            _ => Err(Error::BadValue),
        }
    }
}
