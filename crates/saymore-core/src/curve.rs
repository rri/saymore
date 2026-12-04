// SPDX-License-Identifier: AGPL-3.0-only
// RFC 7748 X25519 & RFC 8032 Ed25519 over GF(2^255 - 19) (TweetNaCl / 16-limb radix-2^16 representation)

use crate::hash::Sha512;

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

// d = -121665 / 121666 mod p
const ED25519_D: Fe = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
const ED25519_D2: Fe = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
];
// sqrt(-1) mod p
const SQRT_M1: Fe = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];
const BASE_X: Fe = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const BASE_Y: Fe = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
];
const _121665: Fe = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

// Group order L = 2^252 + 27742317777372353535851937790883648493
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[inline]
fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

#[inline]
fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(a: &Fe) -> Fe {
    let mut c = *a;
    for i in (0..=253).rev() {
        c = fe_sq(&c);
        if i != 2 && i != 4 {
            c = fe_mul(&c, a);
        }
    }
    c
}

fn fe_pow2523(a: &Fe) -> Fe {
    let mut c = *a;
    for i in (0..=250).rev() {
        c = fe_sq(&c);
        if i != 1 {
            c = fe_mul(&c, a);
        }
    }
    c
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, b: i64) {
    let mask = !(b - 1);
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (s[2 * i] as i64) | ((s[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_to_bytes(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = (t[i] >> 8) as u8;
    }
    out
}

// ---- RFC 7748 X25519 ----

pub fn x25519(scalar: &[u8; 32], point_u: &[u8; 32]) -> Option<[u8; 32]> {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x1 = fe_from_bytes(point_u);
    let mut a = FE_ONE;
    let mut b = x1;
    let mut c = FE_ZERO;
    let mut d = FE_ONE;

    for i in (0..255).rev() {
        let bit = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        fe_cswap(&mut a, &mut b, bit);
        fe_cswap(&mut c, &mut d, bit);

        let e = fe_add(&a, &c);
        let a_minus_c = fe_sub(&a, &c);
        let cb = fe_add(&b, &d);
        let b_minus_d = fe_sub(&b, &d);

        let da = fe_mul(&b_minus_d, &e);
        let cb_mul = fe_mul(&cb, &a_minus_c);
        let aa = fe_sq(&e);
        let bb = fe_sq(&a_minus_c);
        let f = fe_sub(&aa, &bb);

        a = fe_mul(&aa, &bb);
        b = fe_sq(&fe_add(&da, &cb_mul));
        d = fe_mul(&x1, &fe_sq(&fe_sub(&da, &cb_mul)));
        c = fe_mul(&f, &fe_add(&aa, &fe_mul(&_121665, &f)));

        fe_cswap(&mut a, &mut b, bit);
        fe_cswap(&mut c, &mut d, bit);
    }

    let out = fe_to_bytes(&fe_mul(&a, &fe_inv(&c)));
    let mut nonzero = 0u8;
    for byte in &out {
        nonzero |= *byte;
    }
    if nonzero == 0 {
        None
    } else {
        Some(out)
    }
}

pub fn x25519_pubkey(secret: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(secret, &base).unwrap_or([0u8; 32])
}

// ---- RFC 8032 Ed25519 ----

#[derive(Clone, Copy)]
struct GePoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl GePoint {
    fn neutral() -> Self {
        Self {
            x: FE_ZERO,
            y: FE_ONE,
            z: FE_ONE,
            t: FE_ZERO,
        }
    }

    fn basepoint() -> Self {
        Self {
            x: BASE_X,
            y: BASE_Y,
            z: FE_ONE,
            t: fe_mul(&BASE_X, &BASE_Y),
        }
    }
}

fn ge_cswap(p: &mut GePoint, q: &mut GePoint, b: i64) {
    fe_cswap(&mut p.x, &mut q.x, b);
    fe_cswap(&mut p.y, &mut q.y, b);
    fe_cswap(&mut p.z, &mut q.z, b);
    fe_cswap(&mut p.t, &mut q.t, b);
}

fn ge_add(p: &GePoint, q: &GePoint) -> GePoint {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, &q.t), &ED25519_D2);
    let d = fe_mul(&p.z, &fe_add(&q.z, &q.z));
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    GePoint {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

fn ge_scalarmult(point: &GePoint, scalar: &[u8; 32]) -> GePoint {
    let mut q = GePoint::neutral();
    let mut p = *point;
    for i in (0..=255).rev() {
        let bit = ((scalar[i >> 3] >> (i & 7)) & 1) as i64;
        ge_cswap(&mut q, &mut p, bit);
        p = ge_add(&p, &q);
        q = ge_add(&q, &q);
        ge_cswap(&mut q, &mut p, bit);
    }
    q
}

fn ge_to_bytes(p: &GePoint) -> [u8; 32] {
    let zi = fe_inv(&p.z);
    let x = fe_to_bytes(&fe_mul(&p.x, &zi));
    let mut y = fe_to_bytes(&fe_mul(&p.y, &zi));
    y[31] ^= (x[0] & 1) << 7;
    y
}

fn is_canonical_fe_bytes(s: &[u8; 32]) -> bool {
    // Must represent y < 2^255 - 19 (ignoring sign bit 255)
    let mut c = *s;
    c[31] &= 0x7f;
    // Check if c >= p = 2^255 - 19
    if c[31] < 0x7f {
        return true;
    }
    for i in (1..31).rev() {
        if c[i] < 0xff {
            return true;
        }
    }
    c[0] < 0xed
}

fn is_all_zero_32(b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for byte in b {
        acc |= *byte;
    }
    acc == 0
}

fn ge_from_bytes(s: &[u8; 32]) -> Option<GePoint> {
    if !is_canonical_fe_bytes(s) {
        return None;
    }
    let y = fe_from_bytes(s);
    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &FE_ONE);
    let v = fe_add(&fe_mul(&y2, &ED25519_D), &FE_ONE);

    let v3 = fe_mul(&v, &fe_sq(&v));
    let v7 = fe_mul(&v, &fe_sq(&v3));
    let uv7 = fe_mul(&u, &v7);
    let mut x = fe_mul(&fe_mul(&u, &v3), &fe_pow2523(&uv7));

    let vxx = fe_mul(&v, &fe_sq(&x));
    if !is_all_zero_32(&fe_to_bytes(&fe_sub(&vxx, &u))) {
        if is_all_zero_32(&fe_to_bytes(&fe_add(&vxx, &u))) {
            x = fe_mul(&x, &SQRT_M1);
        } else {
            return None;
        }
    }

    let x_bytes = fe_to_bytes(&x);
    let sign = (s[31] >> 7) & 1;
    if is_all_zero_32(&x_bytes) && sign == 1 {
        return None;
    }
    if (x_bytes[0] & 1) != sign {
        x = fe_sub(&FE_ZERO, &x);
    }

    Some(GePoint {
        x,
        y,
        z: FE_ONE,
        t: fe_mul(&x, &y),
    })
}

fn reduce_mod_l(x_in: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = x_in[i] as i64;
    }
    for i in (32..64).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * (L_BYTES[j - (i - 32)] as i64);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * (L_BYTES[j] as i64);
        carry = x[j] >> 8;
        x[j] &= 0xff;
    }
    for j in 0..32 {
        x[j] -= carry * (L_BYTES[j] as i64);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        out[i] = (x[i] & 0xff) as u8;
    }
    out
}

fn is_canonical_scalar(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] < L_BYTES[i] {
            return true;
        }
        if s[i] > L_BYTES[i] {
            return false;
        }
    }
    false
}

pub fn ed25519_pubkey(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(seed);
    let mut d = h.finalize();
    d[0] &= 248;
    d[31] &= 63;
    d[31] |= 64;

    let mut a = [0u8; 32];
    a.copy_from_slice(&d[..32]);
    let pub_pt = ge_scalarmult(&GePoint::basepoint(), &a);
    ge_to_bytes(&pub_pt)
}

pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut h1 = Sha512::new();
    h1.update(seed);
    let mut d = h1.finalize();
    d[0] &= 248;
    d[31] &= 63;
    d[31] |= 64;

    let mut a = [0u8; 32];
    a.copy_from_slice(&d[..32]);
    let pubkey = ge_to_bytes(&ge_scalarmult(&GePoint::basepoint(), &a));

    let mut h2 = Sha512::new();
    h2.update(&d[32..64]);
    h2.update(msg);
    let r = reduce_mod_l(&h2.finalize());
    let r_pt = ge_to_bytes(&ge_scalarmult(&GePoint::basepoint(), &r));

    let mut h3 = Sha512::new();
    h3.update(&r_pt);
    h3.update(&pubkey);
    h3.update(msg);
    let k = reduce_mod_l(&h3.finalize());

    let mut s_wide = [0u8; 64];
    for i in 0..32 {
        s_wide[i] = r[i];
    }
    let mut mul_acc = [0u64; 64];
    for i in 0..32 {
        mul_acc[i] = s_wide[i] as u64;
    }
    for i in 0..32 {
        for j in 0..32 {
            mul_acc[i + j] += (k[i] as u64) * (a[j] as u64);
        }
    }
    for i in 0..63 {
        mul_acc[i + 1] += mul_acc[i] >> 8;
        s_wide[i] = (mul_acc[i] & 0xff) as u8;
    }
    s_wide[63] = (mul_acc[63] & 0xff) as u8;

    let s = reduce_mod_l(&s_wide);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_pt);
    sig[32..].copy_from_slice(&s);
    sig
}

pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..64]);
    if !is_canonical_scalar(&s) {
        return false;
    }
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);

    let a_pt = match ge_from_bytes(pubkey) {
        Some(pt) => pt,
        None => return false,
    };
    // Verify R is a valid curve point too
    let r_decoded = match ge_from_bytes(&r_bytes) {
        Some(pt) => pt,
        None => return false,
    };

    let mut h = Sha512::new();
    h.update(&r_bytes);
    h.update(pubkey);
    h.update(msg);
    let k = reduce_mod_l(&h.finalize());

    // Cofactorless / standard check: [S]B == R + [k]A  <=>  [S]B - [k]A == R
    let neg_a = GePoint {
        x: fe_sub(&FE_ZERO, &a_pt.x),
        y: a_pt.y,
        z: a_pt.z,
        t: fe_sub(&FE_ZERO, &a_pt.t),
    };
    let sb = ge_scalarmult(&GePoint::basepoint(), &s);
    let minus_ka = ge_scalarmult(&neg_a, &k);
    let expected_r = ge_add(&sb, &minus_ka);

    // Constant-time compare encoded R bytes (plus ensure canonical R matched r_decoded)
    let encoded = ge_to_bytes(&expected_r);
    let canonical_r = ge_to_bytes(&r_decoded);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= (encoded[i] ^ r_bytes[i]) | (canonical_r[i] ^ r_bytes[i]);
    }
    diff == 0
}
