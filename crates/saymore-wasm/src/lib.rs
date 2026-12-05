// SPDX-License-Identifier: AGPL-3.0-only
//! The browser's view of the protocol core (D17): BLAKE3, strict Ed25519 verification and
//! validation of pool logs and signed records. Devices *sign* with WebCrypto; every
//! consensus-critical *check* runs here, so browsers and hubs reach identical verdicts.
//!
//! Calling convention: JS copies inputs into memory from `saymore_alloc`, calls a function, reads
//! any output from `saymore_result_ptr`/`saymore_result_len`, and frees its inputs. Functions return
//! 0 on success or an `saymore_core::Error` code.
#![cfg_attr(target_arch = "wasm32", no_std)]

extern crate alloc;

mod qr;

use alloc::vec::Vec;
use core::cell::RefCell;

use saymore_core::attest::Attest;
use saymore_core::crypto::{blake3, blake3_keyed, verify};
use saymore_core::link::{Invite, Reply};
use saymore_core::msg::{Message, Roster};
use saymore_core::pool::{decode_log, encode_log, merge, replay};

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOC: Bump = Bump;

/// Wasm is single-threaded; this wrapper only exists so the cell can be a static.
struct Single<T>(RefCell<T>);
unsafe impl<T> Sync for Single<T> {}
static RESULT: Single<Vec<u8>> = Single(RefCell::new(Vec::new()));

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }
}

fn set_result(v: Vec<u8>) {
    *RESULT.0.borrow_mut() = v;
}

fn code(r: Result<(), saymore_core::Error>) -> u32 {
    match r {
        Ok(()) => 0,
        Err(e) => e as u32,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn saymore_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}

/// # Safety
/// `ptr` and `len` must come from one earlier `saymore_alloc` call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn saymore_free(ptr: *mut u8, len: usize) {
    unsafe { drop(Vec::from_raw_parts(ptr, 0, len.max(1))) }
}

#[unsafe(no_mangle)]
pub extern "C" fn saymore_result_ptr() -> *const u8 {
    RESULT.0.borrow().as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn saymore_result_len() -> usize {
    RESULT.0.borrow().len()
}

/// BLAKE3 of the input; result: 32 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_blake3(ptr: *const u8, len: usize) -> u32 {
    set_result(blake3(input(ptr, len)).to_vec());
    0
}

/// Keyed BLAKE3: the first 32 input bytes are the key.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_blake3_keyed(ptr: *const u8, len: usize) -> u32 {
    let d = input(ptr, len);
    if d.len() < 32 {
        return saymore_core::Error::Truncated as u32;
    }
    set_result(blake3_keyed(d[..32].try_into().unwrap(), &d[32..]).to_vec());
    0
}

/// Strict Ed25519 verification. Input: key (32) ‖ signature (64) ‖ tag length (u32 BE) ‖ tag ‖
/// body. Returns 0 if valid.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_verify(ptr: *const u8, len: usize) -> u32 {
    let d = input(ptr, len);
    if d.len() < 100 {
        return saymore_core::Error::Truncated as u32;
    }
    let tl = u32::from_be_bytes(d[96..100].try_into().unwrap()) as usize;
    if d.len() < 100 + tl {
        return saymore_core::Error::Truncated as u32;
    }
    let Ok(tag) = core::str::from_utf8(&d[100..100 + tl]) else {
        return saymore_core::Error::BadUtf8 as u32;
    };
    let ok = verify(
        d[..32].try_into().unwrap(),
        tag,
        &d[100 + tl..],
        d[32..96].try_into().unwrap(),
    );
    if ok {
        0
    } else {
        saymore_core::Error::BadSignature as u32
    }
}

/// Replays a pool log (as `encode_log`) at time `now` (ms). Result: the encoded `PoolState`.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_pool_replay(ptr: *const u8, len: usize, now: u64) -> u32 {
    code(
        decode_log(input(ptr, len))
            .and_then(|ops| replay(&ops, now))
            .map(|s| set_result(s.encode())),
    )
}

/// Merges two logs of one pool (fork choice plus moved joins, D33). Input: length of the
/// first log (u32 BE) ‖ first log ‖ second log. Result: the merged log.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_pool_merge(ptr: *const u8, len: usize, now: u64) -> u32 {
    let d = input(ptr, len);
    if d.len() < 4 {
        return saymore_core::Error::Truncated as u32;
    }
    let la = u32::from_be_bytes(d[..4].try_into().unwrap()) as usize;
    if d.len() < 4 + la {
        return saymore_core::Error::Truncated as u32;
    }
    code((|| {
        let a = decode_log(&d[4..4 + la])?;
        let b = decode_log(&d[4 + la..])?;
        let (sa, sb) = (replay(&a, now)?, replay(&b, now)?);
        if sa.pool != sb.pool {
            return Err(saymore_core::Error::BadValue);
        }
        set_result(encode_log(&merge(&a, &b, now)?));
        Ok(())
    })())
}

/// Reads a QR code from a grayscale image (D34). Input: `w`×`h` bytes, one per pixel. Result:
/// the code's payload. Returns 1 when no code could be read.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_qr_decode(ptr: *const u8, len: usize, w: u32, h: u32) -> u32 {
    let (w, h) = (w as usize, h as usize);
    if len < w * h {
        return saymore_core::Error::Truncated as u32;
    }
    match qr::decode(w, h, input(ptr, len)) {
        Some(d) => {
            set_result(d);
            0
        }
        None => 1,
    }
}

/// Checks a message's encoding and signature. Result: its 32-byte ID.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_message_check(ptr: *const u8, len: usize) -> u32 {
    code(Message::decode(input(ptr, len)).map(|m| set_result(m.id().to_vec())))
}

/// Checks a roster. Result: the channel ID.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_roster_check(ptr: *const u8, len: usize) -> u32 {
    code(Roster::decode(input(ptr, len)).map(|r| set_result(r.id().to_vec())))
}

/// Checks an invite's encoding and signature. Result: its redeem token.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_invite_check(ptr: *const u8, len: usize) -> u32 {
    code(Invite::decode(input(ptr, len)).map(|i| set_result(i.redeem_token().to_vec())))
}

/// Checks a reply against the invite secret: input is secret (16) ‖ reply.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_reply_check(ptr: *const u8, len: usize) -> u32 {
    let d = input(ptr, len);
    if d.len() < 16 {
        return saymore_core::Error::Truncated as u32;
    }
    code(Reply::decode(&d[16..]).and_then(|r| {
        if r.check_mac(d[..16].try_into().unwrap()) {
            Ok(())
        } else {
            Err(saymore_core::Error::BadSignature)
        }
    }))
}

/// Checks an attestation. Input: my key (32) ‖ my fp (32) ‖ observed peer fp (32) ‖ attest.
#[unsafe(no_mangle)]
pub extern "C" fn saymore_attest_check(ptr: *const u8, len: usize, now: u64) -> u32 {
    let d = input(ptr, len);
    if d.len() < 96 {
        return saymore_core::Error::Truncated as u32;
    }
    code(Attest::decode(&d[96..]).and_then(|a| {
        a.check(
            d[..32].try_into().unwrap(),
            d[32..64].try_into().unwrap(),
            d[64..96].try_into().unwrap(),
            now,
        )
    }))
}

/// A bump allocator over the wasm heap: the web app makes few, short-lived calls, and each
/// call's garbage is small. `saymore_reset` (called between operations) reclaims everything except
/// the result buffer's contents, which JS copies out first.
#[cfg(target_arch = "wasm32")]
struct Bump;

#[cfg(target_arch = "wasm32")]
static HEAP: Single<(usize, usize)> = Single(RefCell::new((0, 0)));

#[cfg(target_arch = "wasm32")]
unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let mut h = HEAP.0.borrow_mut();
        if h.0 == 0 {
            let base = core::arch::wasm32::memory_size(0) * 65536;
            *h = (base, base);
        }
        let start = (h.0 + layout.align() - 1) & !(layout.align() - 1);
        let end = start + layout.size();
        let have = core::arch::wasm32::memory_size(0) * 65536;
        if end > have {
            let pages = (end - have).div_ceil(65536);
            if core::arch::wasm32::memory_grow(0, pages) == usize::MAX {
                return core::ptr::null_mut();
            }
        }
        h.0 = end;
        start as *mut u8
    }
    unsafe fn dealloc(&self, _: *mut u8, _: core::alloc::Layout) {}
}

/// Frees everything allocated so far. Only call when no inputs are in flight; the result is
/// cleared too.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn saymore_reset() {
    core::mem::forget(core::mem::take(&mut *RESULT.0.borrow_mut()));
    let mut h = HEAP.0.borrow_mut();
    h.0 = h.1;
}
