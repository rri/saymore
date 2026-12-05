// SPDX-License-Identifier: AGPL-3.0-only
//! A QR code reader for camera frames (D34): no dependencies, error correction level L, byte,
//! numeric and alphanumeric data, versions 1–20 (what saymore's encoder in `web/src/qr.ts`
//! writes).
//!
//! Steps: adaptive threshold → finder patterns (1:1:3:1:1 runs, cross-checked) → module size
//! and version → alignment pattern → perspective transform → module grid → format and version
//! information → unmask and read codewords → Reed–Solomon → data segments. A mirrored code is
//! read by transposing the grid.

use alloc::vec;
use alloc::vec::Vec;

pub const MAX_VERSION: usize = 20;

/// Error correction level L, per version: (EC codewords per block, data codewords per block,
/// one entry per block).
fn blocks_l(v: usize) -> (usize, &'static [usize]) {
    match v {
        1 => (7, &[19]),
        2 => (10, &[34]),
        3 => (15, &[55]),
        4 => (20, &[80]),
        5 => (26, &[108]),
        6 => (18, &[68, 68]),
        7 => (20, &[78, 78]),
        8 => (24, &[97, 97]),
        9 => (30, &[116, 116]),
        10 => (18, &[68, 68, 69, 69]),
        11 => (20, &[81, 81, 81, 81]),
        12 => (24, &[92, 92, 93, 93]),
        13 => (26, &[107, 107, 107, 107]),
        14 => (30, &[115, 115, 115, 116]),
        15 => (22, &[87, 87, 87, 87, 87, 88]),
        16 => (24, &[98, 98, 98, 98, 98, 99]),
        17 => (28, &[107, 108, 108, 108, 108, 108]),
        18 => (30, &[120, 120, 120, 120, 120, 121]),
        19 => (28, &[113, 113, 113, 114, 114, 114, 114]),
        _ => (28, &[107, 107, 107, 108, 108, 108, 108, 108]),
    }
}

/// Centre coordinates of the alignment patterns along one axis.
pub fn align_positions(v: usize) -> Vec<usize> {
    if v == 1 {
        return Vec::new();
    }
    let size = 17 + 4 * v;
    let n = v / 7 + 2;
    let step = if v == 32 {
        26
    } else {
        (v * 4 + n * 2 + 1) / (n * 2 - 2) * 2
    };
    let mut out = vec![0; n];
    out[0] = 6;
    let mut pos = size - 7;
    for i in (1..n).rev() {
        out[i] = pos;
        pos -= step;
    }
    out
}

// ---- GF(256) and Reed–Solomon -------------------------------------------------------------------

struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf {
    fn new() -> Gf {
        let mut g = Gf {
            exp: [0; 512],
            log: [0; 256],
        };
        let mut x: u16 = 1;
        for i in 0..255 {
            g.exp[i] = x as u8;
            g.log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            g.exp[i] = g.exp[i - 255];
        }
        g
    }
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[self.log[a as usize] as usize + self.log[b as usize] as usize]
        }
    }
    fn inv(&self, a: u8) -> u8 {
        self.exp[255 - self.log[a as usize] as usize]
    }
    /// α^e for any integer e.
    fn pow_a(&self, e: i32) -> u8 {
        self.exp[e.rem_euclid(255) as usize]
    }
    /// Evaluates a polynomial given lowest degree first.
    fn eval_low(&self, p: &[u8], x: u8) -> u8 {
        let mut y = 0;
        for &c in p.iter().rev() {
            y = self.mul(y, x) ^ c;
        }
        y
    }
}

/// Corrects a block in place: `block` is data ‖ EC, first byte the highest-degree coefficient,
/// with generator roots α^0 … α^(ec-1). Returns false if it can't be corrected.
pub fn rs_correct(block: &mut [u8], ec: usize) -> bool {
    let g = Gf::new();
    let n = block.len();
    // Syndromes S_k = r(α^k).
    let mut s = vec![0u8; ec];
    let mut any = false;
    for (k, sk) in s.iter_mut().enumerate() {
        let x = g.pow_a(k as i32);
        let mut y = 0u8;
        for &c in block.iter() {
            y = g.mul(y, x) ^ c;
        }
        *sk = y;
        any |= y != 0;
    }
    if !any {
        return true;
    }
    // Berlekamp–Massey; polynomials lowest degree first.
    let mut c = vec![1u8];
    let mut b = vec![1u8];
    let mut l = 0usize;
    let mut m = 1usize;
    let mut bb = 1u8;
    for i in 0..ec {
        let mut d = s[i];
        for j in 1..=l.min(c.len() - 1) {
            d ^= g.mul(c[j], s[i - j]);
        }
        if d == 0 {
            m += 1;
            continue;
        }
        let coef = g.mul(d, g.inv(bb));
        let t = c.clone();
        if c.len() < b.len() + m {
            c.resize(b.len() + m, 0);
        }
        for (j, &bj) in b.iter().enumerate() {
            c[j + m] ^= g.mul(coef, bj);
        }
        if 2 * l <= i {
            l = i + 1 - l;
            b = t;
            bb = d;
            m = 1;
        } else {
            m += 1;
        }
    }
    c.truncate(l + 1);
    if l == 0 || 2 * l > ec {
        return false;
    }
    // Chien search: error at degree p where Λ(α^-p) = 0.
    let mut pos = Vec::new();
    for p in 0..n {
        if g.eval_low(&c, g.pow_a(-(p as i32))) == 0 {
            pos.push(p);
        }
    }
    if pos.len() != l {
        return false;
    }
    // Ω = S·Λ mod x^ec; Forney (first root α^0): e = X·Ω(X⁻¹) / Λ'(X⁻¹).
    let mut omega = vec![0u8; ec];
    for (i, &si) in s.iter().enumerate() {
        for (j, &cj) in c.iter().enumerate() {
            if i + j < ec {
                omega[i + j] ^= g.mul(si, cj);
            }
        }
    }
    let deriv: Vec<u8> = (1..c.len())
        .map(|i| if i % 2 == 1 { c[i] } else { 0 })
        .collect();
    for &p in &pos {
        let x = g.pow_a(p as i32);
        let xi = g.inv(x);
        let den = g.eval_low(&deriv, xi);
        if den == 0 {
            return false;
        }
        let e = g.mul(g.mul(x, g.eval_low(&omega, xi)), g.inv(den));
        block[n - 1 - p] ^= e;
    }
    true
}

// ---- binarising -------------------------------------------------------------------------------

struct Bits {
    w: usize,
    h: usize,
    d: Vec<u8>,
}

impl Bits {
    /// Local thresholds over 8×8 blocks, averaged over each 5×5 neighbourhood of blocks.
    fn threshold(w: usize, h: usize, px: &[u8]) -> Bits {
        const B: usize = 8;
        let (bw, bh) = (w.div_ceil(B), h.div_ceil(B));
        let mut avg = vec![0u32; bw * bh];
        for by in 0..bh {
            for bx in 0..bw {
                let (mut sum, mut min, mut max, mut n) = (0u32, 255u32, 0u32, 0u32);
                for y in by * B..((by + 1) * B).min(h) {
                    for x in bx * B..((bx + 1) * B).min(w) {
                        let v = px[y * w + x] as u32;
                        sum += v;
                        min = min.min(v);
                        max = max.max(v);
                        n += 1;
                    }
                }
                let mut a = if max - min > 24 { sum / n } else { min / 2 };
                if max - min <= 24 && by > 0 && bx > 0 {
                    let nb = (avg[(by - 1) * bw + bx]
                        + 2 * avg[by * bw + bx - 1]
                        + avg[(by - 1) * bw + bx - 1])
                        / 4;
                    if min < nb {
                        a = nb;
                    }
                }
                avg[by * bw + bx] = a;
            }
        }
        let mut d = vec![0u8; w * h];
        for by in 0..bh {
            for bx in 0..bw {
                let (x0, x1) = (bx.saturating_sub(2), (bx + 2).min(bw - 1));
                let (y0, y1) = (by.saturating_sub(2), (by + 2).min(bh - 1));
                let (mut s, mut n) = (0u32, 0u32);
                for yy in y0..=y1 {
                    for xx in x0..=x1 {
                        s += avg[yy * bw + xx];
                        n += 1;
                    }
                }
                let t = s / n;
                for y in by * B..((by + 1) * B).min(h) {
                    for x in bx * B..((bx + 1) * B).min(w) {
                        d[y * w + x] = (px[y * w + x] as u32 <= t) as u8;
                    }
                }
            }
        }
        Bits { w, h, d }
    }
    fn dark(&self, x: i32, y: i32) -> bool {
        x >= 0
            && y >= 0
            && (x as usize) < self.w
            && (y as usize) < self.h
            && self.d[y as usize * self.w + x as usize] != 0
    }
}

// ---- finder patterns ------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Pt {
    x: f32,
    y: f32,
}

fn dist(a: Pt, b: Pt) -> f32 {
    libm_sqrt((a.x - b.x) * (a.x - b.x) + (a.y - b.y) * (a.y - b.y))
}

/// sqrt without std (Newton's method; plenty for pixel distances).
fn libm_sqrt(v: f32) -> f32 {
    if v <= 0.0 {
        return 0.0;
    }
    let mut x = if v > 1.0 { v / 2.0 } else { 1.0 };
    for _ in 0..30 {
        let nx = 0.5 * (x + v / x);
        if (nx - x).abs() < 1e-4 {
            return nx;
        }
        x = nx;
    }
    x
}

fn round(v: f32) -> i32 {
    if v >= 0.0 {
        (v + 0.5) as i32
    } else {
        -((-v + 0.5) as i32)
    }
}

#[derive(Clone, Copy, Debug)]
struct Finder {
    c: Pt,
    size: f32,
    count: u32,
}

fn ratio_ok(c: &[i32; 5], tol: f32) -> bool {
    let total: i32 = c.iter().sum();
    if total < 7 || c.contains(&0) {
        return false;
    }
    let m = total as f32 / 7.0;
    let v = m * tol;
    (c[0] as f32 - m).abs() < v
        && (c[1] as f32 - m).abs() < v
        && (c[2] as f32 - 3.0 * m).abs() < 3.0 * v
        && (c[3] as f32 - m).abs() < v
        && (c[4] as f32 - m).abs() < v
}

fn center_from_end(c: &[i32; 5], end: i32) -> f32 {
    (end - c[4] - c[3]) as f32 - c[2] as f32 / 2.0
}

/// Measures a 1:1:3:1:1 cross-section through (cx, cy) along (dx, dy). Returns the centre
/// of the middle dark run (in pixel coordinates along that axis) and the pattern's total
/// length, if the ratios hold and the length is close to `orig`.
fn run_center(
    b: &Bits,
    cx: i32,
    cy: i32,
    dx: i32,
    dy: i32,
    max: i32,
    orig: i32,
) -> Option<(f32, i32)> {
    if !b.dark(cx, cy) {
        return None;
    }
    let mut c = [0i32; 5];
    let step = |k: i32| (cx + dx * k, cy + dy * k);
    // Backwards: the rest of the centre run, then light, then dark.
    let mut k = 0;
    while b.dark(step(k).0, step(k).1) {
        c[2] += 1;
        k -= 1;
        if c[2] > 4 * max + 4 {
            return None;
        }
    }
    let start = k + 1;
    for (slot, want_dark) in [(1usize, false), (0, true)] {
        while in_img(b, step(k).0, step(k).1)
            && b.dark(step(k).0, step(k).1) == want_dark
            && c[slot] <= max
        {
            c[slot] += 1;
            k -= 1;
        }
        if c[slot] == 0 || c[slot] > max {
            return None;
        }
    }
    // Forwards.
    let mut k = 1;
    while b.dark(step(k).0, step(k).1) {
        c[2] += 1;
        k += 1;
        if c[2] > 4 * max + 4 {
            return None;
        }
    }
    let end = k - 1;
    for (slot, want_dark) in [(3usize, false), (4, true)] {
        while in_img(b, step(k).0, step(k).1)
            && b.dark(step(k).0, step(k).1) == want_dark
            && c[slot] <= max
        {
            c[slot] += 1;
            k += 1;
        }
        if c[slot] == 0 || c[slot] > max {
            return None;
        }
    }
    let total: i32 = c.iter().sum();
    if 5 * (total - orig).abs() >= 2 * orig || !ratio_ok(&c, 0.5) {
        return None;
    }
    let base = if dx != 0 { cx } else { cy };
    Some((
        ((base + start) as f32 + (base + end) as f32) / 2.0 + 0.5,
        total,
    ))
}

fn in_img(b: &Bits, x: i32, y: i32) -> bool {
    x >= 0 && y >= 0 && (x as usize) < b.w && (y as usize) < b.h
}

fn find_finders(b: &Bits) -> Vec<Finder> {
    let mut out: Vec<Finder> = Vec::new();
    let mut add = |c: Pt, size: f32| {
        for f in out.iter_mut() {
            if (f.c.x - c.x).abs() <= f.size
                && (f.c.y - c.y).abs() <= f.size
                && (f.size - size).abs() <= f.size.max(1.0)
            {
                let n = f.count as f32;
                f.c = Pt {
                    x: (f.c.x * n + c.x) / (n + 1.0),
                    y: (f.c.y * n + c.y) / (n + 1.0),
                };
                f.size = (f.size * n + size) / (n + 1.0);
                f.count += 1;
                return;
            }
        }
        out.push(Finder { c, size, count: 1 });
    };
    for y in 0..b.h as i32 {
        let mut c = [0i32; 5];
        let mut st = 0usize;
        let check = |c: &[i32; 5], end: i32, add: &mut dyn FnMut(Pt, f32)| {
            if !ratio_ok(c, 0.5) {
                return false;
            }
            let total: i32 = c.iter().sum();
            let cx = round(center_from_end(c, end) - 0.5);
            let Some((vy, vt)) = run_center(b, cx, y, 0, 1, c[2], total) else {
                return false;
            };
            let Some((hx, ht)) = run_center(b, cx, round(vy - 0.5), 1, 0, c[2], total) else {
                return false;
            };
            add(Pt { x: hx, y: vy }, (vt + ht) as f32 / 14.0);
            true
        };
        for x in 0..b.w as i32 {
            if b.dark(x, y) {
                if st & 1 == 1 {
                    st += 1;
                }
                c[st] += 1;
            } else if st & 1 == 0 {
                if st == 4 {
                    if check(&c, x, &mut add) {
                        c = [0; 5];
                        st = 0;
                    } else {
                        c = [c[2], c[3], c[4], 1, 0];
                        st = 3;
                    }
                } else {
                    st += 1;
                    c[st] += 1;
                }
            } else {
                c[st] += 1;
            }
        }
        if st == 4 {
            check(&c, b.w as i32, &mut add);
        }
    }
    out
}

/// Picks three finders that form a right isosceles triangle; returns (top-left, top-right,
/// bottom-left).
fn pick_three(fs: &[Finder]) -> Vec<[Pt; 3]> {
    let mut cand: Vec<Finder> = fs.iter().copied().filter(|f| f.count >= 2).collect();
    if cand.len() < 3 {
        cand = fs.to_vec();
    }
    cand.sort_by_key(|f| core::cmp::Reverse(f.count));
    cand.truncate(12);
    let mut best: Vec<(f32, [Pt; 3])> = Vec::new();
    for i in 0..cand.len() {
        for j in i + 1..cand.len() {
            for k in j + 1..cand.len() {
                let t = [cand[i], cand[j], cand[k]];
                let (smin, smax) = t
                    .iter()
                    .fold((f32::MAX, 0f32), |(a, b), f| (a.min(f.size), b.max(f.size)));
                if smax > 1.6 * smin {
                    continue;
                }
                // The right angle is opposite the longest side.
                let d = [
                    dist(t[1].c, t[2].c),
                    dist(t[0].c, t[2].c),
                    dist(t[0].c, t[1].c),
                ];
                let r = if d[0] >= d[1] && d[0] >= d[2] {
                    0
                } else if d[1] >= d[2] {
                    1
                } else {
                    2
                };
                let (a, bb) = (t[(r + 1) % 3].c, t[(r + 2) % 3].c);
                let tl = t[r].c;
                let (la, lb) = (dist(tl, a), dist(tl, bb));
                let hyp = d[r];
                if la < 7.0 * smin || lb < 7.0 * smin {
                    continue;
                }
                let skew = ((la - lb) / la.max(lb)).abs();
                let pyth = ((hyp * hyp - la * la - lb * lb) / (hyp * hyp)).abs();
                if skew > 0.5 || pyth > 0.5 {
                    continue;
                }
                let cross = (a.x - tl.x) * (bb.y - tl.y) - (a.y - tl.y) * (bb.x - tl.x);
                let (tr, bl) = if cross > 0.0 { (a, bb) } else { (bb, a) };
                best.push((skew + pyth, [tl, tr, bl]));
            }
        }
    }
    best.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(core::cmp::Ordering::Equal));
    best.truncate(3);
    best.into_iter().map(|(_, t)| t).collect()
}

/// Length of the black–white–black run from `from` toward `to`, from its centre to the outer
/// edge (3.5 modules for a finder), in pixels.
fn run_to_edge(b: &Bits, from: Pt, to: Pt) -> Option<f32> {
    let (dx, dy) = (to.x - from.x, to.y - from.y);
    let len = libm_sqrt(dx * dx + dy * dy);
    if len < 1.0 {
        return None;
    }
    let (ux, uy) = (dx / len, dy / len);
    let mut state = 0;
    let mut t = 0.0f32;
    while t < len {
        let d = b.dark(round(from.x + ux * t - 0.5), round(from.y + uy * t - 0.5));
        match (state, d) {
            (0, false) | (2, false) => state += 1,
            (1, true) => state = 2,
            _ => {}
        }
        if state == 3 {
            return Some(t);
        }
        t += 0.5;
    }
    None
}

fn module_size(b: &Bits, tl: Pt, tr: Pt, bl: Pt) -> Option<f32> {
    let mut sum = 0.0;
    let mut n = 0;
    for (a, c) in [(tl, tr), (tr, tl), (tl, bl), (bl, tl)] {
        let away = Pt {
            x: 2.0 * a.x - c.x,
            y: 2.0 * a.y - c.y,
        };
        if let (Some(r1), Some(r2)) = (run_to_edge(b, a, c), run_to_edge(b, a, away)) {
            sum += (r1 + r2) / 7.0;
            n += 1;
        }
    }
    if n == 0 { None } else { Some(sum / n as f32) }
}

// ---- alignment pattern --------------------------------------------------------------------------

/// Finds the alignment pattern near `est` by matching its 5×5 module template along the code's
/// module axes `ex` and `ey` (pixels per module, from the finders), so rotation doesn't matter.
fn find_alignment(b: &Bits, est: Pt, ex: Pt, ey: Pt) -> Option<Pt> {
    let ms = libm_sqrt(ex.x * ex.x + ex.y * ex.y);
    let r = round(6.0 * ms);
    let mut best: Option<(i32, f32, f32, f32, u32)> = None; // score, distance, sum x, sum y, n
    for oy in -r..=r {
        for ox in -r..=r {
            let c = Pt {
                x: est.x + ox as f32,
                y: est.y + oy as f32,
            };
            let mut score = 0;
            for dy in -2i32..=2 {
                for dx in -2i32..=2 {
                    let want = dx.abs().max(dy.abs()) != 1;
                    let px = c.x + dx as f32 * ex.x + dy as f32 * ey.x;
                    let py = c.y + dx as f32 * ex.y + dy as f32 * ey.y;
                    if b.dark(px as i32, py as i32) == want {
                        score += 1;
                    }
                }
            }
            if score < 23 {
                continue;
            }
            let d = dist(c, est);
            match &mut best {
                Some(bs) if score == bs.0 => {
                    // Average every position with the top score (the pattern's centre region).
                    bs.1 = bs.1.min(d);
                    bs.2 += c.x;
                    bs.3 += c.y;
                    bs.4 += 1;
                }
                Some(bs) if score < bs.0 => {}
                _ => best = Some((score, d, c.x, c.y, 1)),
            }
        }
    }
    best.map(|(_, _, sx, sy, n)| Pt {
        x: sx / n as f32,
        y: sy / n as f32,
    })
}

// ---- perspective ----------------------------------------------------------------------------------

type M3 = [f32; 9];

fn square_to_quad(q: [Pt; 4]) -> M3 {
    let [p0, p1, p2, p3] = q;
    let dx3 = p0.x - p1.x + p2.x - p3.x;
    let dy3 = p0.y - p1.y + p2.y - p3.y;
    if dx3.abs() < 1e-6 && dy3.abs() < 1e-6 {
        return [
            p1.x - p0.x,
            p3.x - p0.x,
            p0.x,
            p1.y - p0.y,
            p3.y - p0.y,
            p0.y,
            0.0,
            0.0,
            1.0,
        ];
    }
    let (dx1, dx2, dy1, dy2) = (p1.x - p2.x, p3.x - p2.x, p1.y - p2.y, p3.y - p2.y);
    let den = dx1 * dy2 - dx2 * dy1;
    let g = (dx3 * dy2 - dx2 * dy3) / den;
    let h = (dx1 * dy3 - dx3 * dy1) / den;
    [
        p1.x - p0.x + g * p1.x,
        p3.x - p0.x + h * p3.x,
        p0.x,
        p1.y - p0.y + g * p1.y,
        p3.y - p0.y + h * p3.y,
        p0.y,
        g,
        h,
        1.0,
    ]
}

fn adjugate(m: &M3) -> M3 {
    [
        m[4] * m[8] - m[5] * m[7],
        m[2] * m[7] - m[1] * m[8],
        m[1] * m[5] - m[2] * m[4],
        m[5] * m[6] - m[3] * m[8],
        m[0] * m[8] - m[2] * m[6],
        m[2] * m[3] - m[0] * m[5],
        m[3] * m[7] - m[4] * m[6],
        m[1] * m[6] - m[0] * m[7],
        m[0] * m[4] - m[1] * m[3],
    ]
}

fn mul3(a: &M3, b: &M3) -> M3 {
    let mut r = [0.0; 9];
    for i in 0..3 {
        for j in 0..3 {
            r[i * 3 + j] = (0..3).map(|k| a[i * 3 + k] * b[k * 3 + j]).sum();
        }
    }
    r
}

fn apply(m: &M3, x: f32, y: f32) -> Pt {
    let w = m[6] * x + m[7] * y + m[8];
    Pt {
        x: (m[0] * x + m[1] * y + m[2]) / w,
        y: (m[3] * x + m[4] * y + m[5]) / w,
    }
}

/// The transform from module coordinates to image pixels, through four matching points.
fn transform(from: [Pt; 4], to: [Pt; 4]) -> M3 {
    mul3(&square_to_quad(to), &adjugate(&square_to_quad(from)))
}

// ---- reading the grid ---------------------------------------------------------------------------

struct Grid {
    n: usize,
    m: Vec<u8>,
}

impl Grid {
    fn get(&self, r: usize, c: usize) -> u8 {
        self.m[r * self.n + c]
    }
    fn transposed(&self) -> Grid {
        let mut m = vec![0; self.n * self.n];
        for r in 0..self.n {
            for c in 0..self.n {
                m[c * self.n + r] = self.get(r, c);
            }
        }
        Grid { n: self.n, m }
    }
}

fn sample(b: &Bits, t: &M3, n: usize) -> Grid {
    let mut m = vec![0u8; n * n];
    for r in 0..n {
        for c in 0..n {
            let p = apply(t, c as f32 + 0.5, r as f32 + 0.5);
            m[r * n + c] = b.dark(p.x as i32, p.y as i32) as u8;
        }
    }
    Grid { n, m }
}

fn format_code(ec: u32, mask: u32) -> u32 {
    let data = (ec << 3) | mask;
    let mut rem = data << 10;
    for i in (10..15).rev() {
        if (rem >> i) & 1 == 1 {
            rem ^= 0x537 << (i - 10);
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn version_code(v: u32) -> u32 {
    let mut rem = v << 12;
    for i in (12..18).rev() {
        if (rem >> i) & 1 == 1 {
            rem ^= 0x1f25 << (i - 12);
        }
    }
    (v << 12) | rem
}

/// The mask number, if the format information says level L.
fn read_format(g: &Grid) -> Option<u32> {
    let n = g.n;
    let bit = |r: usize, c: usize| g.get(r, c) as u32;
    let mut f1 = 0u32;
    for i in 0..6 {
        f1 |= bit(i, 8) << i;
    }
    f1 |= bit(7, 8) << 6 | bit(8, 8) << 7 | bit(8, 7) << 8;
    for i in 9..15 {
        f1 |= bit(8, 14 - i) << i;
    }
    let mut f2 = 0u32;
    for i in 0..8 {
        f2 |= bit(8, n - 1 - i) << i;
    }
    for i in 8..15 {
        f2 |= bit(n - 15 + i, 8) << i;
    }
    let mut best = (u32::MAX, 0, 0);
    for ec in 0..4 {
        for mask in 0..8 {
            let code = format_code(ec, mask);
            for f in [f1, f2] {
                let d = (code ^ f).count_ones();
                if d < best.0 {
                    best = (d, ec, mask);
                }
            }
        }
    }
    (best.0 <= 3 && best.1 == 1).then_some(best.2)
}

fn read_version(g: &Grid) -> Option<usize> {
    let n = g.n;
    let (mut v1, mut v2) = (0u32, 0u32);
    for i in 0..18 {
        let a = n - 11 + i % 3;
        let b = i / 3;
        v1 |= (g.get(b, a) as u32) << i;
        v2 |= (g.get(a, b) as u32) << i;
    }
    let mut best = (u32::MAX, 0);
    for v in 7..=40u32 {
        let code = version_code(v);
        for x in [v1, v2] {
            let d = (code ^ x).count_ones();
            if d < best.0 {
                best = (d, v);
            }
        }
    }
    (best.0 <= 3).then_some(best.1 as usize)
}

fn function_map(v: usize) -> Vec<bool> {
    let n = 17 + 4 * v;
    let mut f = vec![false; n * n];
    let mut set = |r: usize, c: usize| f[r * n + c] = true;
    for r in 0..9 {
        for c in 0..9 {
            set(r, c);
        }
        for c in n - 8..n {
            set(r, c);
        }
    }
    for r in n - 8..n {
        for c in 0..9 {
            set(r, c);
        }
    }
    for i in 0..n {
        set(6, i);
        set(i, 6);
    }
    let al = align_positions(v);
    for (i, &ar) in al.iter().enumerate() {
        for (j, &ac) in al.iter().enumerate() {
            if (i == 0 && j == 0) || (i == 0 && j == al.len() - 1) || (i == al.len() - 1 && j == 0)
            {
                continue;
            }
            for r in ar - 2..=ar + 2 {
                for c in ac - 2..=ac + 2 {
                    set(r, c);
                }
            }
        }
    }
    if v >= 7 {
        for i in 0..6 {
            for j in n - 11..n - 8 {
                set(i, j);
                set(j, i);
            }
        }
    }
    f
}

fn masked(mask: u32, r: usize, c: usize) -> bool {
    match mask {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => (r / 2 + c / 3).is_multiple_of(2),
        5 => (r * c) % 2 + (r * c) % 3 == 0,
        6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
        _ => ((r + c) % 2 + (r * c) % 3).is_multiple_of(2),
    }
}

/// Reads, corrects and parses the grid's data. Returns the payload bytes.
fn read_data(g: &Grid, v: usize) -> Option<Vec<u8>> {
    let mask = read_format(g)?;
    let n = g.n;
    let func = function_map(v);
    let (ec, blocks) = blocks_l(v);
    let total: usize = blocks.iter().sum::<usize>() + ec * blocks.len();
    let mut cw = vec![0u8; total];
    let mut bit = 0usize;
    let mut up = true;
    let mut right = n as i32 - 1;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for vert in 0..n {
            let r = if up { n - 1 - vert } else { vert };
            for j in 0..2 {
                let c = right as usize - j;
                if func[r * n + c] {
                    continue;
                }
                if bit < total * 8 {
                    let d = g.get(r, c) ^ masked(mask, r, c) as u8;
                    cw[bit / 8] |= d << (7 - bit % 8);
                }
                bit += 1;
            }
        }
        up = !up;
        right -= 2;
    }
    if bit < total * 8 {
        return None;
    }
    // De-interleave, correct, and concatenate the data codewords.
    let maxd = *blocks.iter().max()?;
    let mut bl: Vec<Vec<u8>> = blocks.iter().map(|&d| Vec::with_capacity(d + ec)).collect();
    let mut i = 0;
    for col in 0..maxd {
        for (k, &d) in blocks.iter().enumerate() {
            if col < d {
                bl[k].push(cw[i]);
                i += 1;
            }
        }
    }
    for _ in 0..ec {
        for b in bl.iter_mut() {
            b.push(cw[i]);
            i += 1;
        }
    }
    let mut data = Vec::new();
    for (k, b) in bl.iter_mut().enumerate() {
        if !rs_correct(b, ec) {
            return None;
        }
        data.extend_from_slice(&b[..blocks[k]]);
    }
    parse_segments(&data, v)
}

struct BitReader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn left(&self) -> usize {
        self.d.len() * 8 - self.pos
    }
    fn read(&mut self, n: usize) -> Option<u32> {
        if n > self.left() {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | ((self.d[self.pos / 8] >> (7 - self.pos % 8)) & 1) as u32;
            self.pos += 1;
        }
        Some(v)
    }
}

fn parse_segments(d: &[u8], v: usize) -> Option<Vec<u8>> {
    const ALNUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    let mut r = BitReader { d, pos: 0 };
    let mut out = Vec::new();
    let big = v >= 10;
    loop {
        if r.left() < 4 {
            break;
        }
        match r.read(4)? {
            0 => break,
            1 => {
                let mut n = r.read(if big { 12 } else { 10 })? as usize;
                while n >= 3 {
                    let x = r.read(10)?;
                    out.extend_from_slice(&[
                        b'0' + (x / 100) as u8,
                        b'0' + (x / 10 % 10) as u8,
                        b'0' + (x % 10) as u8,
                    ]);
                    n -= 3;
                }
                if n == 2 {
                    let x = r.read(7)?;
                    out.extend_from_slice(&[b'0' + (x / 10) as u8, b'0' + (x % 10) as u8]);
                } else if n == 1 {
                    out.push(b'0' + r.read(4)? as u8);
                }
            }
            2 => {
                let mut n = r.read(if big { 11 } else { 9 })? as usize;
                while n >= 2 {
                    let x = r.read(11)? as usize;
                    out.extend_from_slice(&[*ALNUM.get(x / 45)?, *ALNUM.get(x % 45)?]);
                    n -= 2;
                }
                if n == 1 {
                    out.push(*ALNUM.get(r.read(6)? as usize)?);
                }
            }
            4 => {
                let n = r.read(if big { 16 } else { 8 })? as usize;
                for _ in 0..n {
                    out.push(r.read(8)? as u8);
                }
            }
            7 => {
                // ECI: skip its designator.
                let first = r.read(8)?;
                if first & 0x80 != 0 {
                    r.read(if first & 0x40 == 0 { 8 } else { 16 })?;
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

// ---- top level ------------------------------------------------------------------------------------

fn try_version(b: &Bits, tl: Pt, tr: Pt, bl: Pt, v: usize) -> Option<Vec<u8>> {
    let n = 17 + 4 * v;
    let nf = n as f32;
    let corner = Pt {
        x: tr.x - tl.x + bl.x,
        y: tr.y - tl.y + bl.y,
    };
    let (src4, dst4) = if v >= 2 {
        let k = 1.0 - 3.0 / (nf - 7.0);
        let est = Pt {
            x: tl.x + k * (corner.x - tl.x),
            y: tl.y + k * (corner.y - tl.y),
        };
        let span = nf - 7.0;
        let ex = Pt {
            x: (tr.x - tl.x) / span,
            y: (tr.y - tl.y) / span,
        };
        let ey = Pt {
            x: (bl.x - tl.x) / span,
            y: (bl.y - tl.y) / span,
        };
        match find_alignment(b, est, ex, ey) {
            Some(a) => (
                Pt {
                    x: nf - 6.5,
                    y: nf - 6.5,
                },
                a,
            ),
            None => (
                Pt {
                    x: nf - 3.5,
                    y: nf - 3.5,
                },
                corner,
            ),
        }
    } else {
        (
            Pt {
                x: nf - 3.5,
                y: nf - 3.5,
            },
            corner,
        )
    };
    let t = transform(
        [
            Pt { x: 3.5, y: 3.5 },
            Pt {
                x: nf - 3.5,
                y: 3.5,
            },
            src4,
            Pt {
                x: 3.5,
                y: nf - 3.5,
            },
        ],
        [tl, tr, dst4, bl],
    );
    let g = sample(b, &t, n);
    for g in [g.transposed(), g] {
        if read_format(&g).is_none() {
            continue;
        }
        if v >= 7 {
            match read_version(&g) {
                Some(rv) if rv == v => {}
                Some(rv) if rv <= MAX_VERSION => return try_version(b, tl, tr, bl, rv),
                _ => continue,
            }
        }
        if let Some(d) = read_data(&g, v) {
            return Some(d);
        }
    }
    None
}

/// Finds and reads one QR code in a grayscale image (`w`×`h`, one byte per pixel).
pub fn decode(w: usize, h: usize, px: &[u8]) -> Option<Vec<u8>> {
    if w < 21 || h < 21 || px.len() < w * h {
        return None;
    }
    let b = Bits::threshold(w, h, px);
    let fs = find_finders(&b);
    for [tl, tr, bl] in pick_three(&fs) {
        let Some(ms) = module_size(&b, tl, tr, bl) else {
            continue;
        };
        let modules = (dist(tl, tr) + dist(tl, bl)) / (2.0 * ms) + 7.0;
        let est = round(modules);
        let v0 = ((est - 17 + 2).div_euclid(4)).clamp(1, MAX_VERSION as i32) as usize;
        let mut tried = Vec::new();
        for dv in [0i32, -1, 1, -2, 2] {
            let v = v0 as i32 + dv;
            if v < 1 || v > MAX_VERSION as i32 || tried.contains(&v) {
                continue;
            }
            tried.push(v);
            if let Some(d) = try_version(&b, tl, tr, bl, v as usize) {
                return Some(d);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gf_encode(data: &[u8], ec: usize) -> Vec<u8> {
        let g = Gf::new();
        // Generator with roots α^0..α^(ec-1), highest degree first.
        let mut gpoly = vec![1u8];
        for i in 0..ec {
            let mut next = vec![0u8; gpoly.len() + 1];
            for (j, &c) in gpoly.iter().enumerate() {
                next[j] ^= c;
                next[j + 1] ^= g.mul(c, g.pow_a(i as i32));
            }
            gpoly = next;
        }
        let mut rem = vec![0u8; ec];
        for &d in data {
            let f = d ^ rem[0];
            rem.rotate_left(1);
            rem[ec - 1] = 0;
            for j in 0..ec {
                rem[j] ^= g.mul(gpoly[j + 1], f);
            }
        }
        let mut out = data.to_vec();
        out.extend(rem);
        out
    }

    #[test]
    fn reed_solomon_corrects_up_to_half_the_ec_bytes() {
        let data: Vec<u8> = (0..87u32).map(|i| (i * 37 + 11) as u8).collect();
        let good = gf_encode(&data, 22);
        let mut b = good.clone();
        assert!(rs_correct(&mut b, 22));
        assert_eq!(b, good);
        for errs in [1usize, 5, 11] {
            let mut b = good.clone();
            for k in 0..errs {
                let l = b.len();
                b[(k * 13 + 3) % l] ^= (k as u8).wrapping_mul(29) | 1;
            }
            assert!(rs_correct(&mut b, 22), "{errs} errors");
            assert_eq!(b, good);
        }
        let mut b = good.clone();
        for k in 0..12 {
            b[k * 7] ^= 0x5a;
        }
        assert!(!rs_correct(&mut b, 22) || b != good);
    }

    #[test]
    fn tables_are_consistent() {
        for v in 1..=MAX_VERSION {
            let (ec, bl) = blocks_l(v);
            let n = 17 + 4 * v;
            let func = function_map(v).iter().filter(|&&f| f).count();
            // Every non-function module except the remainder bits holds a codeword bit.
            let data_modules = n * n - func;
            let total = bl.iter().sum::<usize>() + ec * bl.len();
            assert!(
                data_modules / 8 == total,
                "version {v}: {} vs {total}",
                data_modules / 8
            );
        }
        assert_eq!(align_positions(14), vec![6, 26, 46, 66]);
        assert_eq!(align_positions(15), vec![6, 26, 48, 70]);
        assert_eq!(align_positions(20), vec![6, 34, 62, 90]);
    }
}
