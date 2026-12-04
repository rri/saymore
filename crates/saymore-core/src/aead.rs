// SPDX-License-Identifier: AGPL-3.0-only
// RFC 8439 ChaCha20-Poly1305 Authenticated Encryption with Associated Data (AEAD)

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let mut w = state;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = w[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
    let mut counter = initial_counter;
    let mut offset = 0usize;
    while offset < buf.len() {
        let stream = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        let take = core::cmp::min(64, buf.len() - offset);
        for i in 0..take {
            buf[offset + i] ^= stream[i];
        }
        offset += take;
    }
}

// Poly1305 using 26-bit limbs (radix 2^26) for overflow-free 64-bit arithmetic
struct Poly1305 {
    r: [u64; 5],
    s: [u32; 4],
    h: [u64; 5],
}

impl Poly1305 {
    fn new(otk: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([otk[0], otk[1], otk[2], otk[3]]) as u64;
        let t1 = u32::from_le_bytes([otk[4], otk[5], otk[6], otk[7]]) as u64;
        let t2 = u32::from_le_bytes([otk[8], otk[9], otk[10], otk[11]]) as u64;
        let t3 = u32::from_le_bytes([otk[12], otk[13], otk[14], otk[15]]) as u64;

        let r0 = t0 & 0x3ffffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
        let r4 = (t3 >> 8) & 0x00fffff;

        let s = [
            u32::from_le_bytes([otk[16], otk[17], otk[18], otk[19]]),
            u32::from_le_bytes([otk[20], otk[21], otk[22], otk[23]]),
            u32::from_le_bytes([otk[24], otk[25], otk[26], otk[27]]),
            u32::from_le_bytes([otk[28], otk[29], otk[30], otk[31]]),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s,
            h: [0; 5],
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u64) {
        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) as u64;
        let t1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]) as u64;
        let t2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) as u64;
        let t3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) as u64;

        let h0 = self.h[0] + (t0 & 0x3ffffff);
        let h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x3ffffff);
        let h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x3ffffff);
        let h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x3ffffff);
        let h4 = self.h[4] + (t3 >> 8) + (hibit << 24);

        let [r0, r1, r2, r3, r4] = self.r;
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let mut d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26; d0 &= 0x3ffffff; d1 += c;
        c = d1 >> 26; d1 &= 0x3ffffff; d2 += c;
        c = d2 >> 26; d2 &= 0x3ffffff; d3 += c;
        c = d3 >> 26; d3 &= 0x3ffffff; d4 += c;
        c = d4 >> 26; d4 &= 0x3ffffff; d0 += c * 5;
        c = d0 >> 26; d0 &= 0x3ffffff; d1 += c;

        self.h = [d0, d1, d2, d3, d4];
    }

    fn update_padded(&mut self, data: &[u8]) {
        let mut offset = 0usize;
        while offset + 16 <= data.len() {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[offset..offset + 16]);
            self.process_block(&blk, 1);
            offset += 16;
        }
        if offset < data.len() {
            let mut blk = [0u8; 16];
            let rem = data.len() - offset;
            blk[..rem].copy_from_slice(&data[offset..]);
            self.process_block(&blk, 1);
        }
    }

    fn finalize(self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
        c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
        c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
        c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

        let mut g0 = h0.wrapping_add(5); c = g0 >> 26; g0 &= 0x3ffffff;
        let mut g1 = h1.wrapping_add(c); c = g1 >> 26; g1 &= 0x3ffffff;
        let mut g2 = h2.wrapping_add(c); c = g2 >> 26; g2 &= 0x3ffffff;
        let mut g3 = h3.wrapping_add(c); c = g3 >> 26; g3 &= 0x3ffffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let f0 = ((h0 | (h1 << 26)) & 0xffffffff) + (self.s[0] as u64);
        let f1 = (((h1 >> 6) | (h2 << 20)) & 0xffffffff) + (self.s[1] as u64) + (f0 >> 32);
        let f2 = (((h2 >> 12) | (h3 << 14)) & 0xffffffff) + (self.s[2] as u64) + (f1 >> 32);
        let f3 = (((h3 >> 18) | (h4 << 8)) & 0xffffffff) + (self.s[3] as u64) + (f2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);

    let mut poly = Poly1305::new(&otk);
    poly.update_padded(aad);
    poly.update_padded(ciphertext);

    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly.process_block(&lens, 1);
    poly.finalize()
}

pub fn aead_encrypt_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> [u8; 16] {
    chacha20_xor(key, 1, nonce, buffer);
    compute_aead_tag(key, nonce, aad, buffer)
}

pub fn aead_decrypt_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    expected_tag: &[u8; 16],
) -> bool {
    let actual_tag = compute_aead_tag(key, nonce, aad, buffer);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= actual_tag[i] ^ expected_tag[i];
    }
    if diff != 0 {
        return false;
    }
    chacha20_xor(key, 1, nonce, buffer);
    true
}
