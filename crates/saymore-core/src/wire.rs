// SPDX-License-Identifier: AGPL-3.0-only
//! The canonical wire encoding (D16): length-prefixed binary records.
//!
//! Every value has exactly one encoding, so signatures can be checked over the exact bytes:
//! - integers are big-endian and fixed width (`u8`, `u16`, `u32`, `u64`);
//! - fixed byte arrays (keys, hashes, signatures) are written as-is;
//! - variable byte strings and UTF-8 strings are a `u32` length followed by the bytes;
//! - lists are a `u32` count followed by the items.
//!
//! The web app mirrors this encoder in `web/src/wire.ts`; golden vectors keep the two in step.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;

/// Upper bound on any single length or count, so a hostile length can't make a reader allocate
/// or loop excessively.
pub const MAX_LEN: u32 = 16 * 1024 * 1024;

#[derive(Default)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32);
        self.buf.extend_from_slice(v);
        self
    }
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }
    pub fn count(&mut self, n: usize) -> &mut Self {
        self.u32(n as u32)
    }
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub fn position(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.remaining() < n {
            return Err(Error::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()?;
        if n > MAX_LEN {
            return Err(Error::TooLong);
        }
        self.take(n as usize)
    }
    pub fn bytes_vec(&mut self) -> Result<Vec<u8>, Error> {
        Ok(self.bytes()?.to_vec())
    }
    pub fn str(&mut self) -> Result<String, Error> {
        let b = self.bytes()?;
        core::str::from_utf8(b)
            .map(String::from)
            .map_err(|_| Error::BadUtf8)
    }
    pub fn count(&mut self) -> Result<usize, Error> {
        let n = self.u32()?;
        // Every item takes at least one byte, so a count can't exceed what is left.
        if n > MAX_LEN || n as usize > self.remaining() {
            return Err(Error::TooLong);
        }
        Ok(n as usize)
    }
    /// Fails unless the whole input was consumed: trailing bytes would give one value two
    /// encodings.
    pub fn end(&self) -> Result<(), Error> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Error::Trailing)
        }
    }
}
