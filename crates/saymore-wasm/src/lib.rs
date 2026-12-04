// SPDX-License-Identifier: AGPL-3.0-only
#![no_std]

use core::cell::UnsafeCell;
use saymore_core::aead::{aead_decrypt_in_place, aead_encrypt_in_place};
use saymore_core::curve::{ed25519_pubkey, ed25519_sign, ed25519_verify, x25519_pubkey};
use saymore_core::hash::blake3_hash;
use saymore_core::protocol::{derive_pairwise_key, is_key_accepted, quorum_required};

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

// Single-threaded WASM linear-memory scratch buffer (72 KiB fits 64 KiB media chunks + headers/tags)
const SCRATCH_CAP: usize = 73_728;

struct ScratchBuf(UnsafeCell<[u8; SCRATCH_CAP]>);
unsafe impl Sync for ScratchBuf {}

static SCRATCH: ScratchBuf = ScratchBuf(UnsafeCell::new([0u8; SCRATCH_CAP]));

#[inline]
fn check_range(off: usize, len: usize) -> bool {
    match off.checked_add(len) {
        Some(end) => end <= SCRATCH_CAP,
        None => false,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_scratch_ptr() -> *mut u8 {
    SCRATCH.0.get() as *mut u8
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_scratch_cap() -> usize {
    SCRATCH_CAP
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_blake3(in_off: usize, in_len: usize, out_off: usize) -> u32 {
    if !check_range(in_off, in_len) || !check_range(out_off, 32) {
        return 0;
    }
    let buf = unsafe { &mut *SCRATCH.0.get() };
    let digest = blake3_hash(&buf[in_off..in_off + in_len]);
    buf[out_off..out_off + 32].copy_from_slice(&digest);
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_ed25519_pubkey(seed_off: usize, out_off: usize) -> u32 {
    if !check_range(seed_off, 32) || !check_range(out_off, 32) {
        return 0;
    }
    let buf = unsafe { &mut *SCRATCH.0.get() };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&buf[seed_off..seed_off + 32]);
    let pk = ed25519_pubkey(&seed);
    buf[out_off..out_off + 32].copy_from_slice(&pk);
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_ed25519_sign(
    seed_off: usize,
    msg_off: usize,
    msg_len: usize,
    sig_out_off: usize,
) -> u32 {
    if !check_range(seed_off, 32) || !check_range(msg_off, msg_len) || !check_range(sig_out_off, 64) {
        return 0;
    }
    let buf = unsafe { &mut *SCRATCH.0.get() };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&buf[seed_off..seed_off + 32]);
    let sig = ed25519_sign(&seed, &buf[msg_off..msg_off + msg_len]);
    buf[sig_out_off..sig_out_off + 64].copy_from_slice(&sig);
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_ed25519_verify(
    pub_off: usize,
    msg_off: usize,
    msg_len: usize,
    sig_off: usize,
) -> u32 {
    if !check_range(pub_off, 32) || !check_range(msg_off, msg_len) || !check_range(sig_off, 64) {
        return 0;
    }
    let buf = unsafe { &*SCRATCH.0.get() };
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&buf[pub_off..pub_off + 32]);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&buf[sig_off..sig_off + 64]);
    if ed25519_verify(&pk, &buf[msg_off..msg_off + msg_len], &sig) {
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_x25519_pubkey(sec_off: usize, out_off: usize) -> u32 {
    if !check_range(sec_off, 32) || !check_range(out_off, 32) {
        return 0;
    }
    let buf = unsafe { &mut *SCRATCH.0.get() };
    let mut sec = [0u8; 32];
    sec.copy_from_slice(&buf[sec_off..sec_off + 32]);
    let pk = x25519_pubkey(&sec);
    buf[out_off..out_off + 32].copy_from_slice(&pk);
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_ecdh_derive(
    sec_off: usize,
    pub_off: usize,
    ctx_off: usize,
    ctx_len: usize,
    out_off: usize,
) -> u32 {
    if !check_range(sec_off, 32)
        || !check_range(pub_off, 32)
        || !check_range(ctx_off, ctx_len)
        || !check_range(out_off, 32)
    {
        return 0;
    }
    let buf = unsafe { &mut *SCRATCH.0.get() };
    let mut sec = [0u8; 32];
    sec.copy_from_slice(&buf[sec_off..sec_off + 32]);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&buf[pub_off..pub_off + 32]);
    match derive_pairwise_key(&sec, &pk, &buf[ctx_off..ctx_off + ctx_len]) {
        Some(derived) => {
            buf[out_off..out_off + 32].copy_from_slice(&derived);
            1
        }
        None => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_aead_seal(
    key_off: usize,
    nonce_off: usize,
    aad_off: usize,
    aad_len: usize,
    buf_off: usize,
    buf_len: usize,
    tag_out_off: usize,
) -> u32 {
    if !check_range(key_off, 32)
        || !check_range(nonce_off, 12)
        || !check_range(aad_off, aad_len)
        || !check_range(buf_off, buf_len)
        || !check_range(tag_out_off, 16)
    {
        return 0;
    }
    // Disallow aad overlapping mutable ciphertext buffer
    let aad_end = aad_off + aad_len;
    let buf_end = buf_off + buf_len;
    if aad_len > 0 && buf_len > 0 && aad_off < buf_end && buf_off < aad_end {
        return 0;
    }

    let mem = unsafe { &mut *SCRATCH.0.get() };
    let mut key = [0u8; 32];
    key.copy_from_slice(&mem[key_off..key_off + 32]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&mem[nonce_off..nonce_off + 12]);

    // Copy AAD up to 256 bytes safely onto stack so mutable borrow of mem[buf_off..buf_end] is alias-free
    if aad_len > 256 {
        return 0;
    }
    let mut aad_stack = [0u8; 256];
    aad_stack[..aad_len].copy_from_slice(&mem[aad_off..aad_end]);

    let tag = aead_encrypt_in_place(&key, &nonce, &aad_stack[..aad_len], &mut mem[buf_off..buf_end]);
    mem[tag_out_off..tag_out_off + 16].copy_from_slice(&tag);
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_aead_open(
    key_off: usize,
    nonce_off: usize,
    aad_off: usize,
    aad_len: usize,
    buf_off: usize,
    buf_len: usize,
    tag_off: usize,
) -> u32 {
    if !check_range(key_off, 32)
        || !check_range(nonce_off, 12)
        || !check_range(aad_off, aad_len)
        || !check_range(buf_off, buf_len)
        || !check_range(tag_off, 16)
        || aad_len > 256
    {
        return 0;
    }
    let aad_end = aad_off + aad_len;
    let buf_end = buf_off + buf_len;
    if aad_len > 0 && buf_len > 0 && aad_off < buf_end && buf_off < aad_end {
        return 0;
    }

    let mem = unsafe { &mut *SCRATCH.0.get() };
    let mut key = [0u8; 32];
    key.copy_from_slice(&mem[key_off..key_off + 32]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&mem[nonce_off..nonce_off + 12]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&mem[tag_off..tag_off + 16]);
    let mut aad_stack = [0u8; 256];
    aad_stack[..aad_len].copy_from_slice(&mem[aad_off..aad_end]);

    if aead_decrypt_in_place(&key, &nonce, &aad_stack[..aad_len], &mut mem[buf_off..buf_end], &tag) {
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_quorum_required(active_count: usize) -> usize {
    quorum_required(active_count)
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_is_key_accepted(
    in_active: u32,
    has_omitted: u32,
    omitted_ms: u64,
    now_ms: u64,
) -> u32 {
    let om = if has_omitted != 0 { Some(omitted_ms) } else { None };
    if is_key_accepted(in_active != 0, om, now_ms) { 1 } else { 0 }
}
