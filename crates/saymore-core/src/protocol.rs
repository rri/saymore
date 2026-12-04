// SPDX-License-Identifier: AGPL-3.0-only
// Identity Pool Quorum, 1-Hour Grace Forgetting, Most-Active-Key Fork Resolution, & Domain Separation

use core::cmp::Ordering;
use crate::curve::{ed25519_verify, x25519};
use crate::hash::blake3_hash;

pub const GRACE_WINDOW_MS: u64 = 3_600_000; // 1 hour (3,600 seconds)

/// Locked Decision 7.3a: Majority quorum or 3 identities, whichever is smaller.
#[inline]
pub fn quorum_required(active_keys_count: usize) -> usize {
    if active_keys_count <= 1 {
        1
    } else {
        let majority = (active_keys_count / 2) + 1;
        if majority < 3 { majority } else { 3 }
    }
}

/// Locked Decision 7.3b: Omitted keys remain accepted during the 1-hour grace window, then are forgotten.
#[inline]
pub fn is_key_accepted(is_in_active_set: bool, omitted_at_ms: Option<u64>, now_ms: u64) -> bool {
    if is_in_active_set {
        return true;
    }
    match omitted_at_ms {
        Some(omitted_ts) => now_ms.saturating_sub(omitted_ts) < GRACE_WINDOW_MS,
        None => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerActivity {
    pub verified_events: u64,
    pub last_active_ts: u64,
    pub pubkey_blake3: [u8; 32],
}

/// Locked Decision 7.3c: Most active key breaks ties between competing manifests at the same epoch.
/// Sub-tie-breakers: latest verified timestamp, then lexicographically lowest BLAKE3(pubkey).
pub fn compare_signer_priority(a: &SignerActivity, b: &SignerActivity) -> Ordering {
    match a.verified_events.cmp(&b.verified_events) {
        Ordering::Equal => match a.last_active_ts.cmp(&b.last_active_ts) {
            Ordering::Equal => b.pubkey_blake3.cmp(&a.pubkey_blake3), // lower hash wins
            other => other,
        },
        other => other,
    }
}

/// Domain-separated X25519 shared key derivation for pairwise E2EE.
pub fn derive_pairwise_key(
    my_x25519_secret: &[u8; 32],
    peer_x25519_pub: &[u8; 32],
    context: &[u8],
) -> Option<[u8; 32]> {
    let raw_shared = x25519(my_x25519_secret, peer_x25519_pub)?;
    let mut kdf_in = [0u8; 96];
    kdf_in[..16].copy_from_slice(b"saymore-v1-ecdh-kdf");
    kdf_in[16..48].copy_from_slice(&raw_shared);
    let ctx_hash = blake3_hash(context);
    kdf_in[48..80].copy_from_slice(&ctx_hash);
    Some(blake3_hash(&kdf_in[..80]))
}

/// Domain-separated verification of a single-use channel invite redemption proof.
pub fn verify_channel_invite_redemption(
    invite_pubkey: &[u8; 32],
    channel_id: &[u8],
    invite_id: &[u8],
    newcomer_pool_id: &[u8; 32],
    invite_sig: &[u8; 64],
) -> bool {
    let mut preimage = [0u8; 112];
    preimage[..16].copy_from_slice(b"saymore-v1-chan-inv");
    preimage[16..48].copy_from_slice(&blake3_hash(channel_id));
    preimage[48..80].copy_from_slice(&blake3_hash(invite_id));
    preimage[80..112].copy_from_slice(newcomer_pool_id);
    ed25519_verify(invite_pubkey, &preimage, invite_sig)
}
