// SPDX-License-Identifier: AGPL-3.0-only
//! Hub records, tickets, invites and replies (docs/PLAN.md §6.4, §9).
//!
//! A ticket is everything a browser needs to connect to a hub with no signaling: the hub's
//! addresses and sticky UDP port, its ICE credentials and its DTLS certificate fingerprint.
//! Invites travel through a side channel as `https://saymore.fyi/#i=<base64url>`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;
use crate::crypto::{Hash, Key, Sig, blake3_keyed, blake3_tagged, verify};
use crate::wire::{Reader, Writer};

pub const TAG_INVITE: &str = "saymore/invite/1";
pub const TAG_REPLY: &str = "saymore/reply/1";

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Addr {
    pub fn write(&self, w: &mut Writer) {
        match self {
            Addr::V4(a) => w.u8(4).fixed(a),
            Addr::V6(a) => w.u8(6).fixed(a),
        };
    }
    pub fn read(r: &mut Reader) -> Result<Addr, Error> {
        match r.u8()? {
            4 => Ok(Addr::V4(r.fixed()?)),
            6 => Ok(Addr::V6(r.fixed()?)),
            _ => Err(Error::BadValue),
        }
    }
}

/// What a hub publishes about itself in its pool (signed by the hub key).
#[derive(Clone, PartialEq, Debug)]
pub struct HubRecord {
    pub addrs: Vec<Addr>,
    pub port: u16,
    pub ufrag: String,
    pub pwd: String,
    /// SHA-256 of the hub's DTLS certificate, as WebRTC fingerprints are.
    pub fp: [u8; 32],
}

impl HubRecord {
    pub fn write(&self, w: &mut Writer) {
        w.count(self.addrs.len());
        for a in &self.addrs {
            a.write(w);
        }
        w.u16(self.port)
            .str(&self.ufrag)
            .str(&self.pwd)
            .fixed(&self.fp);
    }
    pub fn read(r: &mut Reader) -> Result<HubRecord, Error> {
        let n = r.count()?;
        if n > 16 {
            return Err(Error::TooLong);
        }
        let mut addrs = Vec::with_capacity(n);
        for _ in 0..n {
            addrs.push(Addr::read(r)?);
        }
        let port = r.u16()?;
        let ufrag = r.str()?;
        let pwd = r.str()?;
        // ICE: ufrag 4-256 and pwd 22-256 characters of ice-char.
        let ice_ok = |s: &str, min: usize| {
            s.len() >= min
                && s.len() <= 256
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        };
        if !ice_ok(&ufrag, 4) || !ice_ok(&pwd, 22) || port == 0 {
            return Err(Error::BadValue);
        }
        Ok(HubRecord {
            addrs,
            port,
            ufrag,
            pwd,
            fp: r.fixed()?,
        })
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Ticket {
    pub hub: Key,
    pub rec: HubRecord,
}

impl Ticket {
    pub fn write(&self, w: &mut Writer) {
        w.fixed(&self.hub);
        self.rec.write(w);
    }
    pub fn read(r: &mut Reader) -> Result<Ticket, Error> {
        Ok(Ticket {
            hub: r.fixed()?,
            rec: HubRecord::read(r)?,
        })
    }
}

fn write_tickets(w: &mut Writer, t: &[Ticket]) {
    w.count(t.len());
    for x in t {
        x.write(w);
    }
}

fn read_tickets(r: &mut Reader) -> Result<Vec<Ticket>, Error> {
    let n = r.count()?;
    if n > 8 {
        return Err(Error::TooLong);
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(Ticket::read(r)?);
    }
    Ok(v)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InviteKind {
    /// Become each other's contacts.
    Contact = 1,
    /// Link a new device into the inviter's pool.
    Device = 2,
    /// Pair a hub with a pool (made by `saymore-hub pair`, signed by the hub key).
    HubPairing = 3,
    /// A private chat offered inside a channel; only `bound` may redeem it (D12).
    PrivateChat = 4,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Invite {
    pub kind: InviteKind,
    /// The inviter's pool, or zeros for a hub pairing.
    pub pool: Hash,
    /// Head of the inviter's pool log when the invite was made, pinning its identity state.
    pub head: Hash,
    pub secret: [u8; 16],
    pub expiry: u64,
    pub tickets: Vec<Ticket>,
    /// The only pool that may redeem this invite, or zeros for anyone.
    pub bound: Hash,
    /// The inviter has no hub: the invitee must reply with theirs.
    pub needs_reply: bool,
    pub signer: Key,
    pub sig: Sig,
}

impl Invite {
    pub fn body(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.kind as u8)
            .fixed(&self.pool)
            .fixed(&self.head)
            .fixed(&self.secret)
            .u64(self.expiry);
        write_tickets(&mut w, &self.tickets);
        w.fixed(&self.bound)
            .u8(self.needs_reply as u8)
            .fixed(&self.signer);
        w.finish()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.body();
        v.extend_from_slice(&self.sig);
        v
    }
    pub fn decode(buf: &[u8]) -> Result<Invite, Error> {
        let mut r = Reader::new(buf);
        let kind = match r.u8()? {
            1 => InviteKind::Contact,
            2 => InviteKind::Device,
            3 => InviteKind::HubPairing,
            4 => InviteKind::PrivateChat,
            _ => return Err(Error::BadValue),
        };
        let inv = Invite {
            kind,
            pool: r.fixed()?,
            head: r.fixed()?,
            secret: r.fixed()?,
            expiry: r.u64()?,
            tickets: read_tickets(&mut r)?,
            bound: r.fixed()?,
            needs_reply: r.u8()? != 0,
            signer: r.fixed()?,
            sig: r.fixed()?,
        };
        r.end()?;
        if !verify(&inv.signer, TAG_INVITE, &inv.body(), &inv.sig) {
            return Err(Error::BadSignature);
        }
        Ok(inv)
    }
    /// The value a redeemer presents to the hub: a hash, so the secret itself never travels
    /// over the connection and the hub stores only hashes.
    pub fn redeem_token(&self) -> Hash {
        redeem_token(&self.secret)
    }
}

pub fn redeem_token(secret: &[u8; 16]) -> Hash {
    blake3_tagged("saymore/redeem/1", &[secret])
}

/// Sent back through the side channel when the inviter has no hub.
#[derive(Clone, PartialEq, Debug)]
pub struct Reply {
    pub pool: Hash,
    pub head: Hash,
    pub tickets: Vec<Ticket>,
    /// Proves the replier saw the invite: keyed BLAKE3 over the fields above.
    pub mac: Hash,
    pub signer: Key,
    pub sig: Sig,
}

impl Reply {
    fn mac_input(pool: &Hash, head: &Hash, tickets: &[Ticket]) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(pool).fixed(head);
        write_tickets(&mut w, tickets);
        w.finish()
    }
    pub fn mac_for(secret: &[u8; 16], pool: &Hash, head: &Hash, tickets: &[Ticket]) -> Hash {
        let key = blake3_tagged("saymore/reply-key/1", &[secret]);
        blake3_keyed(&key, &Self::mac_input(pool, head, tickets))
    }
    pub fn body(&self) -> Vec<u8> {
        let mut v = Self::mac_input(&self.pool, &self.head, &self.tickets);
        v.extend_from_slice(&self.mac);
        v.extend_from_slice(&self.signer);
        v
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.body();
        v.extend_from_slice(&self.sig);
        v
    }
    pub fn decode(buf: &[u8]) -> Result<Reply, Error> {
        let mut r = Reader::new(buf);
        let rep = Reply {
            pool: r.fixed()?,
            head: r.fixed()?,
            tickets: read_tickets(&mut r)?,
            mac: r.fixed()?,
            signer: r.fixed()?,
            sig: r.fixed()?,
        };
        r.end()?;
        if !verify(&rep.signer, TAG_REPLY, &rep.body(), &rep.sig) {
            return Err(Error::BadSignature);
        }
        Ok(rep)
    }
    pub fn check_mac(&self, secret: &[u8; 16]) -> bool {
        Self::mac_for(secret, &self.pool, &self.head, &self.tickets) == self.mac
    }
}
