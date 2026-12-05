// SPDX-License-Identifier: AGPL-3.0-only
//! Conversations, channel rosters and signed messages (docs/PLAN.md §8).
//!
//! Every message is signed by its author's instance key, so integrity holds end to end even
//! when a hub stores and forwards it. A message's ID is the BLAKE3 hash of its body.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;
use crate::crypto::{Hash, Key, Sig, blake3, blake3_tagged, verify};
use crate::wire::{Reader, Writer};

pub const TAG_MSG: &str = "saymore/msg/1";
pub const TAG_ROSTER: &str = "saymore/roster/1";
/// Most members a channel can start with.
pub const MAX_MEMBERS: usize = 64;

/// A 1:1 conversation between two pools has a fixed ID.
pub fn dm_id(a: &Hash, b: &Hash) -> Hash {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    blake3_tagged("saymore/dm/1", &[lo, hi])
}

/// A channel's member list, fixed for its whole life (D6). Members can only leave.
#[derive(Clone, PartialEq, Debug)]
pub struct Roster {
    pub creator: Hash,
    /// Sorted, unique, and including the creator.
    pub members: Vec<Hash>,
    pub ts: u64,
    pub nonce: [u8; 16],
    pub signer: Key,
    pub sig: Sig,
}

impl Roster {
    pub fn body(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.creator).count(self.members.len());
        for m in &self.members {
            w.fixed(m);
        }
        w.u64(self.ts).fixed(&self.nonce).fixed(&self.signer);
        w.finish()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.body();
        v.extend_from_slice(&self.sig);
        v
    }
    /// Decodes and checks shape and signature. The caller must still check that `signer` is
    /// an active device of `creator`'s pool.
    pub fn decode(buf: &[u8]) -> Result<Roster, Error> {
        let mut r = Reader::new(buf);
        let creator = r.fixed()?;
        let n = r.count()?;
        if !(2..=MAX_MEMBERS).contains(&n) {
            return Err(Error::BadValue);
        }
        let mut members: Vec<Hash> = Vec::with_capacity(n);
        for _ in 0..n {
            let m: Hash = r.fixed()?;
            if members.last().is_some_and(|p| *p >= m) {
                return Err(Error::BadValue);
            }
            members.push(m);
        }
        let ro = Roster {
            creator,
            members,
            ts: r.u64()?,
            nonce: r.fixed()?,
            signer: r.fixed()?,
            sig: r.fixed()?,
        };
        r.end()?;
        if !ro.members.contains(&ro.creator) {
            return Err(Error::BadValue);
        }
        if !verify(&ro.signer, TAG_ROSTER, &ro.body(), &ro.sig) {
            return Err(Error::BadSignature);
        }
        Ok(ro)
    }
    pub fn id(&self) -> Hash {
        blake3_tagged("saymore/channel/1", &[&self.body()])
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum Content {
    Text(String),
    Attachment {
        hash: Hash,
        size: u64,
        mime: String,
        name: String,
    },
    /// Signed receipt: these messages reached a device of the author's pool.
    Delivered(Vec<Hash>),
    /// Opt-in read receipt (D11).
    Read(Vec<Hash>),
    /// The author's pool leaves the channel for good (D6).
    Leave,
    /// A single-use private-chat invite for one channel member (D12).
    PrivateInvite(Vec<u8>),
    /// Data synced between the devices of one pool (contact and channel names, which stay on
    /// the receiving side). Only valid in the pool's own conversation, `dm_id(pool, pool)`.
    Sync(Vec<u8>),
    /// Any other content, encrypted on the author's device (D41): AES-256-GCM under the
    /// conversation key `kid` names, with the message's conv, pool, author and ts as associated
    /// data. Hubs see only this.
    Sealed {
        kid: [u8; 16],
        nonce: [u8; 12],
        ct: Vec<u8>,
    },
    /// A new channel key `kid`, wrapped for each member pool: (pool, the box key it is wrapped
    /// to, 48 bytes of AES-GCM ciphertext) under a key agreed between `eph` and that box key.
    Keys {
        kid: [u8; 16],
        eph: Key,
        wraps: Vec<(Hash, Key, [u8; 48])>,
    },
}

impl Content {
    /// What a hub accepts from now on (D41): only encrypted content, channel keys, and the
    /// leave record it acts on.
    pub fn hub_visible(&self) -> bool {
        matches!(
            self,
            Content::Sealed { .. } | Content::Keys { .. } | Content::Leave
        )
    }
}

impl Content {
    fn write(&self, w: &mut Writer) {
        match self {
            Content::Text(t) => {
                w.u8(1).str(t);
            }
            Content::Attachment {
                hash,
                size,
                mime,
                name,
            } => {
                w.u8(2).fixed(hash).u64(*size).str(mime).str(name);
            }
            Content::Delivered(ids) | Content::Read(ids) => {
                w.u8(if matches!(self, Content::Delivered(_)) {
                    3
                } else {
                    4
                })
                .count(ids.len());
                for id in ids {
                    w.fixed(id);
                }
            }
            Content::Leave => {
                w.u8(5);
            }
            Content::PrivateInvite(b) => {
                w.u8(6).bytes(b);
            }
            Content::Sync(b) => {
                w.u8(7).bytes(b);
            }
            Content::Sealed { kid, nonce, ct } => {
                w.u8(8).fixed(kid).fixed(nonce).bytes(ct);
            }
            Content::Keys { kid, eph, wraps } => {
                w.u8(9).fixed(kid).fixed(eph).count(wraps.len());
                for (p, k, ct) in wraps {
                    w.fixed(p).fixed(k).fixed(ct);
                }
            }
        }
    }
    fn read(r: &mut Reader) -> Result<Content, Error> {
        Ok(match r.u8()? {
            1 => Content::Text(r.str()?),
            2 => Content::Attachment {
                hash: r.fixed()?,
                size: r.u64()?,
                mime: r.str()?,
                name: r.str()?,
            },
            k @ (3 | 4) => {
                let n = r.count()?;
                let mut ids = Vec::with_capacity(n);
                for _ in 0..n {
                    ids.push(r.fixed()?);
                }
                if k == 3 {
                    Content::Delivered(ids)
                } else {
                    Content::Read(ids)
                }
            }
            5 => Content::Leave,
            6 => Content::PrivateInvite(r.bytes_vec()?),
            7 => Content::Sync(r.bytes_vec()?),
            8 => Content::Sealed {
                kid: r.fixed()?,
                nonce: r.fixed()?,
                ct: r.bytes_vec()?,
            },
            9 => {
                let kid = r.fixed()?;
                let eph = r.fixed()?;
                let n = r.count()?;
                if n > MAX_MEMBERS {
                    return Err(Error::BadValue);
                }
                let mut wraps = Vec::with_capacity(n);
                for _ in 0..n {
                    wraps.push((r.fixed()?, r.fixed()?, r.fixed()?));
                }
                Content::Keys { kid, eph, wraps }
            }
            _ => return Err(Error::BadValue),
        })
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Message {
    pub conv: Hash,
    pub pool: Hash,
    pub author: Key,
    pub ts: u64,
    pub content: Content,
    pub sig: Sig,
}

impl Message {
    pub fn body(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.conv)
            .fixed(&self.pool)
            .fixed(&self.author)
            .u64(self.ts);
        self.content.write(&mut w);
        w.finish()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.body();
        v.extend_from_slice(&self.sig);
        v
    }
    /// Decodes and checks the signature. The caller must still check that `author` belongs to
    /// `pool` (`PoolState::accepts_author`) and that `pool` participates in `conv`.
    pub fn decode(buf: &[u8]) -> Result<Message, Error> {
        if buf.len() < 64 {
            return Err(Error::Truncated);
        }
        let (body, sig) = buf.split_at(buf.len() - 64);
        let mut r = Reader::new(body);
        let m = Message {
            conv: r.fixed()?,
            pool: r.fixed()?,
            author: r.fixed()?,
            ts: r.u64()?,
            content: Content::read(&mut r)?,
            sig: sig.try_into().unwrap(),
        };
        r.end()?;
        if !verify(&m.author, TAG_MSG, body, &m.sig) {
            return Err(Error::BadSignature);
        }
        Ok(m)
    }
    pub fn id(&self) -> Hash {
        blake3(&self.body())
    }
}
