// SPDX-License-Identifier: AGPL-3.0-only
//! BLAKE3 hashing and Ed25519 verification (D17).
//!
//! Verification is consensus-critical: every instance must agree on which operations and
//! messages are valid, so devices (through WASM) and hubs both use `ed25519-dalek`'s
//! `verify_strict`, which rejects non-canonical and small-order encodings.

use ed25519_dalek::{Signature, VerifyingKey};

pub type Key = [u8; 32];
pub type Hash = [u8; 32];
pub type Sig = [u8; 64];

pub fn blake3(data: &[u8]) -> Hash {
    *blake3::hash(data).as_bytes()
}

pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> Hash {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Hashes a domain tag and its fields, each length-prefixed, so different record types can
/// never collide.
pub fn blake3_tagged(tag: &str, parts: &[&[u8]]) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(&(tag.len() as u32).to_be_bytes());
    h.update(tag.as_bytes());
    for p in parts {
        h.update(&(p.len() as u32).to_be_bytes());
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// The bytes that get signed: a domain tag, then the record body.
pub fn signing_input(tag: &str, body: &[u8]) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec::Vec::with_capacity(tag.len() + 4 + body.len());
    v.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    v.extend_from_slice(tag.as_bytes());
    v.extend_from_slice(body);
    v
}

pub fn verify(key: &Key, tag: &str, body: &[u8], sig: &Sig) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(key) else {
        return false;
    };
    let s = Signature::from_bytes(sig);
    vk.verify_strict(&signing_input(tag, body), &s).is_ok()
}

#[cfg(feature = "sign")]
pub fn public_key(seed: &[u8; 32]) -> Key {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

#[cfg(feature = "sign")]
pub fn sign(seed: &[u8; 32], tag: &str, body: &[u8]) -> Sig {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed)
        .sign(&signing_input(tag, body))
        .to_bytes()
}
