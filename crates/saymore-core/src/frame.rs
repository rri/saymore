// SPDX-License-Identifier: AGPL-3.0-only
//! Frames on the data channel between a device (or a hub acting as client) and a hub.
//!
//! Frames are never signed themselves (signed records travel inside them as bytes), so they
//! use a simple self-describing layout: a type byte, then a list of values, each either a
//! `u64` or a byte string. The meaning of each position is fixed per frame type below and in
//! `web/src/frames.ts`.

use alloc::vec::Vec;

use crate::Error;
use crate::wire::{Reader, Writer};

/// Largest frame accepted (data channel messages up to 256 KiB).
pub const MAX_FRAME: usize = 256 * 1024;
/// Attachment chunk size.
pub const CHUNK: usize = 64 * 1024;

// Client → hub.
/// `[attest, own pool log]`
pub const HELLO: u8 = 1;
/// `[redeem token, own pool log]`: redeem an invite issued at this hub.
pub const REDEEM: u8 = 2;
/// `[pool log]`: a newer log of a pool the hub tracks.
pub const OPS: u8 = 3;
/// `[op]`: an operation waiting for co-signatures (owner pool only).
pub const PROPOSE: u8 = 4;
/// `[conv, since cursor]...` pairs: stream these conversations from these cursors.
pub const SUB: u8 = 5;
/// `[message]`
pub const MSG: u8 = 6;
/// `[hash, offset, total, data]`
pub const BLOB_PUT: u8 = 7;
/// `[hash, offset]`
pub const BLOB_GET: u8 = 8;
/// `[to key, data]`: relay call / direct-path signaling to another connected participant.
pub const SIGNAL: u8 = 9;
/// `[roster]`: create a channel.
pub const ROSTER: u8 = 10;
/// `[token, kind, expiry, bound pool]`: register an invite at this hub (owner pool only).
pub const ISSUE: u8 = 11;
/// `[pairing token]`: claim this hub for the sender's pool.
pub const PAIR: u8 = 12;
/// `[setting, value]...`: read or change hub settings (owner pool only).
pub const ADMIN: u8 = 13;
/// `[conv, sdp offer]`: join a call through this hub (SFU).
pub const CALL_JOIN: u8 = 14;
/// `[conv]`
pub const CALL_LEAVE: u8 = 15;
/// `[conv, sdp answer]`: the answer to a renegotiation offer from the hub.
pub const CALL_ANSWER: u8 = 16;
/// `[]`: keepalive; the hub answers `PONG`. A device that hears nothing reconnects (a hub
/// that restarted has no session for it, though ICE still answers).
pub const PING: u8 = 17;
/// `[peer pool log]`: carry the 1:1 conversation with this pool too (own devices only). A
/// conversation's hub learns of it this way, so both people's hubs carry it (D8) and take the
/// other's address updates (D40).
pub const DM: u8 = 18;
/// `[pool on]`: the owner's device shares this hub with a contact's pool (on = 1) or stops
/// (on = 0). That pool's devices may then add the hub to their pool, and it serves them like
/// its owner (D42).
pub const GRANT: u8 = 19;
/// `[endpoint, p256dh[65], auth[16], vapid[32]]`: this device's Web Push subscription, for its
/// own hubs to wake it (round 7); an empty endpoint drops it.
pub const PUSH_SUB: u8 = 20;
/// `[on]`: this device is on screen (1) or not (0); hubs push only to devices that aren't.
pub const FOREGROUND: u8 = 21;

// Hub → client.
/// `[hub attest, hub pool log, conv list, participant logs...]`
pub const WELCOME: u8 = 101;
/// `[code, text]`
pub const ERROR: u8 = 102;
/// `[conv, cursor, message]`
pub const MSG_AT: u8 = 103;
/// `[conv, cursor]`: backlog for `conv` is complete up to `cursor`.
pub const SYNCED: u8 = 104;
/// `[pool log]`
pub const OPS_AT: u8 = 105;
/// `[op]`
pub const PROPOSAL: u8 = 106;
/// `[hash, offset, total, data]`
pub const BLOB_DATA: u8 = 107;
/// `[from key, from pool, data]`
pub const SIGNAL_FROM: u8 = 108;
/// `[conv, kind (1 dm, 2 channel), peer pool or roster]`: a conversation this client may see.
pub const CONV: u8 = 109;
/// `[pool log]`: the result of a redeem or pairing: the other side's pool log.
pub const REDEEMED: u8 = 110;
/// `[setting, value]...`
pub const ADMIN_STATE: u8 = 111;
/// `[conv, sdp]`: an SDP offer or answer for the call connection.
pub const CALL_SDP: u8 = 112;
/// `[conv, participants...]`
pub const CALL_STATE: u8 = 113;
/// `[]`
pub const PONG: u8 = 114;

// Error codes.
pub const E_DENIED: u64 = 1;
pub const E_INVALID: u64 = 2;
pub const E_UNKNOWN: u64 = 3;
pub const E_FULL: u64 = 4;
pub const E_EXPIRED: u64 = 5;

#[derive(Clone, PartialEq, Debug)]
pub enum Val {
    Int(u64),
    Bytes(Vec<u8>),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Frame {
    pub t: u8,
    pub vals: Vec<Val>,
}

impl Frame {
    pub fn new(t: u8) -> Self {
        Frame {
            t,
            vals: Vec::new(),
        }
    }
    pub fn int(mut self, v: u64) -> Self {
        self.vals.push(Val::Int(v));
        self
    }
    pub fn bytes(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.vals.push(Val::Bytes(v.into()));
        self
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.t).count(self.vals.len());
        for v in &self.vals {
            match v {
                Val::Int(i) => w.u8(0).u64(*i),
                Val::Bytes(b) => w.u8(1).bytes(b),
            };
        }
        w.finish()
    }
    pub fn decode(buf: &[u8]) -> Result<Frame, Error> {
        if buf.len() > MAX_FRAME {
            return Err(Error::TooLong);
        }
        let mut r = Reader::new(buf);
        let t = r.u8()?;
        let n = r.count()?;
        let mut vals = Vec::with_capacity(n);
        for _ in 0..n {
            vals.push(match r.u8()? {
                0 => Val::Int(r.u64()?),
                1 => Val::Bytes(r.bytes_vec()?),
                _ => return Err(Error::BadValue),
            });
        }
        r.end()?;
        Ok(Frame { t, vals })
    }
    pub fn get_int(&self, i: usize) -> Result<u64, Error> {
        match self.vals.get(i) {
            Some(Val::Int(v)) => Ok(*v),
            _ => Err(Error::BadValue),
        }
    }
    pub fn get_bytes(&self, i: usize) -> Result<&[u8], Error> {
        match self.vals.get(i) {
            Some(Val::Bytes(v)) => Ok(v),
            _ => Err(Error::BadValue),
        }
    }
    pub fn get_fixed<const N: usize>(&self, i: usize) -> Result<[u8; N], Error> {
        self.get_bytes(i)?.try_into().map_err(|_| Error::BadValue)
    }
}
