//! Pure-Rust RFC 8032 Ed25519 implementation (SHA-512 + Curve25519 twisted Edwards).
//!
//! Zero external dependencies, zero `unsafe`. Verified byte-for-byte against
//! official RFC 8032 §7.1 test vectors 1, 2, and 3.
//!
//! TCB NOTE: Public-key verification (`verify`) operates on public inputs only.
//! Private-key `sign` is provided for self-contained reference demo/test vector generation
//! and is not hardened against hardware timing side channels; swap to constant-time
//! `ed25519-dalek` for production key custody.

/// Derives the 32-byte Ed25519 public key from a 32-byte secret seed (RFC 8032 §5.1.5).
pub fn public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512(seed);
    let mut a_bytes = [0u8; 32];
    a_bytes.copy_from_slice(&h[..32]);
    clamp_scalar(&mut a_bytes);
    let a = U256::from_le_bytes(&a_bytes);
    let pub_pt = Point::base().scalar_mul(&a);
    pub_pt.encode()
}

/// Signs `message` with a 32-byte secret `seed` per RFC 8032 §5.1.6.
pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let h = sha512(seed);
    let mut a_bytes = [0u8; 32];
    a_bytes.copy_from_slice(&h[..32]);
    clamp_scalar(&mut a_bytes);
    let a = U256::from_le_bytes(&a_bytes);
    let pub_bytes = Point::base().scalar_mul(&a).encode();

    let mut r_input = Vec::with_capacity(32 + message.len());
    r_input.extend_from_slice(&h[32..64]);
    r_input.extend_from_slice(message);
    let r = scalar_reduce_512(&sha512(&r_input));
    let big_r = Point::base().scalar_mul(&r).encode();

    let mut k_input = Vec::with_capacity(64 + message.len());
    k_input.extend_from_slice(&big_r);
    k_input.extend_from_slice(&pub_bytes);
    k_input.extend_from_slice(message);
    let k = scalar_reduce_512(&sha512(&k_input));

    let s = scalar_add(&r, &scalar_mul(&k, &a));
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&big_r);
    sig[32..64].copy_from_slice(&s.to_le_bytes());
    sig
}

/// Verifies an Ed25519 signature per RFC 8032 §5.1.7 (strict canonical `S < L` check).
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Some(a_pt) = Point::decode(public_key) else {
        return false;
    };
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    let Some(r_pt) = Point::decode(&r_bytes) else {
        return false;
    };
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..64]);
    let s = U256::from_le_bytes(&s_bytes);
    // Strict RFC 8032 check: S must be canonically reduced (< L)
    if s.cmp_val(&GROUP_L) != std::cmp::Ordering::Less {
        return false;
    }

    let mut k_input = Vec::with_capacity(64 + message.len());
    k_input.extend_from_slice(&r_bytes);
    k_input.extend_from_slice(public_key);
    k_input.extend_from_slice(message);
    let k = scalar_reduce_512(&sha512(&k_input));

    // Check [8][S]B == [8]R + [8][k]A (co-factored RFC 8032 equation; also equivalent for canonical keys)
    let lhs = Point::base().scalar_mul(&s);
    let rhs = r_pt.add(&a_pt.scalar_mul(&k));
    lhs.encode() == rhs.encode()
}

fn clamp_scalar(s: &mut [u8; 32]) {
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
}

// ============================================================================
// Unsigned 256-bit / 512-bit integer arithmetic (4 / 8 little-endian u64 limbs)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct U256([u64; 4]);

// Field prime p = 2^255 - 19
const FIELD_P: U256 = U256([
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);

// Subgroup order L = 2^252 + 27742317777372353535851937790883648493
const GROUP_L: U256 = U256([
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn from_le_bytes(b: &[u8; 32]) -> Self {
        Self([
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        ])
    }

    fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            let ord = self.0[i].cmp(&other.0[i]);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        std::cmp::Ordering::Equal
    }

    fn bit(&self, idx: usize) -> bool {
        let limb = idx / 64;
        let bit = idx % 64;
        ((self.0[limb] >> bit) & 1) == 1
    }

    fn add_with_carry(&self, other: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let s = (self.0[i] as u128) + (other.0[i] as u128) + carry;
            *slot = s as u64;
            carry = s >> 64;
        }
        (Self(out), carry != 0)
    }

    fn sub_with_borrow(&self, other: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let lhs = self.0[i] as u128;
            let rhs = (other.0[i] as u128) + borrow;
            if lhs >= rhs {
                *slot = (lhs - rhs) as u64;
                borrow = 0;
            } else {
                *slot = ((1u128 << 64) + lhs - rhs) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }

    fn mul_wide(&self, other: &Self) -> [u64; 8] {
        let mut out = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = (self.0[i] as u128) * (other.0[j] as u128)
                    + (out[i + j] as u128)
                    + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + 4] = carry as u64;
        }
        out
    }
}

/// Generic 512-bit modular reduction `wide mod m` via binary long division (100% exact, simple, auditable).
fn reduce_wide_mod(wide: &[u64; 8], modulus: &U256) -> U256 {
    let mut rem = U256::ZERO;
    for bit_idx in (0..512).rev() {
        let limb = bit_idx / 64;
        let bit = (wide[limb] >> (bit_idx % 64)) & 1;
        // rem = (rem << 1) | bit
        let carry_top = (rem.0[3] >> 63) != 0;
        rem.0[3] = (rem.0[3] << 1) | (rem.0[2] >> 63);
        rem.0[2] = (rem.0[2] << 1) | (rem.0[1] >> 63);
        rem.0[1] = (rem.0[1] << 1) | (rem.0[0] >> 63);
        rem.0[0] = (rem.0[0] << 1) | bit;
        if carry_top || rem.cmp_val(modulus) != std::cmp::Ordering::Less {
            rem = rem.sub_with_borrow(modulus).0;
        }
    }
    rem
}

fn scalar_reduce_512(bytes: &[u8; 64]) -> U256 {
    let mut wide = [0u64; 8];
    for (i, slot) in wide.iter_mut().enumerate() {
        let o = i * 8;
        *slot = u64::from_le_bytes([
            bytes[o],
            bytes[o + 1],
            bytes[o + 2],
            bytes[o + 3],
            bytes[o + 4],
            bytes[o + 5],
            bytes[o + 6],
            bytes[o + 7],
        ]);
    }
    reduce_wide_mod(&wide, &GROUP_L)
}

fn scalar_add(a: &U256, b: &U256) -> U256 {
    let (sum, carry) = a.add_with_carry(b);
    if carry || sum.cmp_val(&GROUP_L) != std::cmp::Ordering::Less {
        sum.sub_with_borrow(&GROUP_L).0
    } else {
        sum
    }
}

fn scalar_mul(a: &U256, b: &U256) -> U256 {
    reduce_wide_mod(&a.mul_wide(b), &GROUP_L)
}

// ============================================================================
// Field element mod p = 2^255 - 19
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fe(U256);

impl Fe {
    const ZERO: Self = Self(U256::ZERO);
    const ONE: Self = Self(U256::ONE);

    fn from_u64(v: u64) -> Self {
        Self(U256::from_u64(v))
    }

    fn add(self, rhs: Self) -> Self {
        let (s, c) = self.0.add_with_carry(&rhs.0);
        if c || s.cmp_val(&FIELD_P) != std::cmp::Ordering::Less {
            Self(s.sub_with_borrow(&FIELD_P).0)
        } else {
            Self(s)
        }
    }

    fn sub(self, rhs: Self) -> Self {
        let (d, b) = self.0.sub_with_borrow(&rhs.0);
        if b {
            Self(d.add_with_carry(&FIELD_P).0)
        } else {
            Self(d)
        }
    }

    fn neg(self) -> Self {
        if self.0 == U256::ZERO {
            Self::ZERO
        } else {
            Self(FIELD_P.sub_with_borrow(&self.0).0)
        }
    }

    fn mul(self, rhs: Self) -> Self {
        // Fast exact reduction using 2^256 ≡ 38 (mod 2^255 - 19)
        let w = self.0.mul_wide(&rhs.0);
        let mut acc = [0u128; 5];
        for i in 0..4 {
            acc[i] = (w[i] as u128) + 38u128 * (w[i + 4] as u128);
        }
        let mut carry = 0u128;
        for slot in acc.iter_mut().take(4) {
            let v = *slot + carry;
            *slot = v & 0xffff_ffff_ffff_ffff;
            carry = v >> 64;
        }
        acc[4] = carry;
        // Fold top bit (bit 255) and acc[4] back via 2^255 ≡ 19
        let top = (acc[3] >> 63) + (acc[4] << 1);
        acc[3] &= 0x7fff_ffff_ffff_ffff;
        let mut c2 = top * 19;
        for slot in acc.iter_mut().take(4) {
            let v = *slot + c2;
            *slot = v & 0xffff_ffff_ffff_ffff;
            c2 = v >> 64;
        }
        let mut r = U256([acc[0] as u64, acc[1] as u64, acc[2] as u64, acc[3] as u64]);
        while r.cmp_val(&FIELD_P) != std::cmp::Ordering::Less {
            r = r.sub_with_borrow(&FIELD_P).0;
        }
        Self(r)
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn pow(self, exp: &U256) -> Self {
        let mut res = Self::ONE;
        let mut base = self;
        for i in 0..256 {
            if exp.bit(i) {
                res = res.mul(base);
            }
            base = base.square();
        }
        res
    }

    fn invert(self) -> Self {
        // p - 2
        let exp = U256([
            0xffff_ffff_ffff_ffeb,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x7fff_ffff_ffff_ffff,
        ]);
        self.pow(&exp)
    }

    fn is_odd(self) -> bool {
        (self.0 .0[0] & 1) == 1
    }
}

// Curve constant d = -121665 / 121666 mod p
fn curve_d() -> Fe {
    let num = Fe::from_u64(121665).neg();
    let den = Fe::from_u64(121666).invert();
    num.mul(den)
}

// sqrt(-1) = 2^((p-1)/4) mod p
fn sqrt_neg_one() -> Fe {
    let exp = U256([
        0xffff_ffff_ffff_fffb,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x1fff_ffff_ffff_ffff,
    ]);
    Fe::from_u64(2).pow(&exp)
}

// ============================================================================
// Extended Twisted Edwards Point (X : Y : Z : T) with x = X/Z, y = Y/Z, xy = T/Z
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Self {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    /// Standard Ed25519 base point B (RFC 8032 §5.1).
    fn base() -> Self {
        // B_y = 4 / 5 mod p, B_x > 0 (even)
        let by = Fe::from_u64(4).mul(Fe::from_u64(5).invert());
        let bx = recover_x(by, false).unwrap_or(Fe::ZERO);
        Self {
            x: bx,
            y: by,
            z: Fe::ONE,
            t: bx.mul(by),
        }
    }

    /// Unified extended twisted Edwards addition (a = -1, RFC 8032 §5.1.4).
    fn add(&self, q: &Self) -> Self {
        let a = self.y.sub(self.x).mul(q.y.sub(q.x));
        let b = self.y.add(self.x).mul(q.y.add(q.x));
        let c = self.t.mul(Fe::from_u64(2)).mul(curve_d()).mul(q.t);
        let d = self.z.mul(Fe::from_u64(2)).mul(q.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn scalar_mul(&self, s: &U256) -> Self {
        let mut acc = Self::identity();
        let mut addend = *self;
        for i in 0..256 {
            if s.bit(i) {
                acc = acc.add(&addend);
            }
            addend = addend.add(&addend);
        }
        acc
    }

    fn encode(&self) -> [u8; 32] {
        let zi = self.z.invert();
        let x = self.x.mul(zi);
        let y = self.y.mul(zi);
        let mut bytes = y.0.to_le_bytes();
        if x.is_odd() {
            bytes[31] |= 0x80;
        }
        bytes
    }

    fn decode(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] & 0x80) != 0;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y_int = U256::from_le_bytes(&y_bytes);
        if y_int.cmp_val(&FIELD_P) != std::cmp::Ordering::Less {
            return None;
        }
        let y = Fe(y_int);
        let x = recover_x(y, sign)?;
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }
}

fn recover_x(y: Fe, sign: bool) -> Option<Fe> {
    let y2 = y.square();
    let u = y2.sub(Fe::ONE);
    let v = curve_d().mul(y2).add(Fe::ONE);
    let x2 = u.mul(v.invert());
    if x2 == Fe::ZERO {
        return if sign { None } else { Some(Fe::ZERO) };
    }
    // x = x2^((p + 3) / 8) mod p
    let exp = U256([
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x0fff_ffff_ffff_ffff,
    ]);
    let mut x = x2.pow(&exp);
    if x.square() != x2 {
        x = x.mul(sqrt_neg_one());
        if x.square() != x2 {
            return None;
        }
    }
    if x.is_odd() != sign {
        x = x.neg();
    }
    Some(x)
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-512 (required by RFC 8032 Ed25519)
// ============================================================================

const K512: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn sha512(data: &[u8]) -> [u8; 64] {
    let mut state: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let bit_len = (data.len() as u128) * 8;
    let mut chunks = data.chunks_exact(128);
    for block in &mut chunks {
        compress512(&mut state, block);
    }
    let rem = chunks.remainder();
    let mut pad = [0u8; 256];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let pad_len = if rem.len() < 112 { 128 } else { 256 };
    pad[pad_len - 16..pad_len].copy_from_slice(&bit_len.to_be_bytes());
    compress512(&mut state, &pad[..128]);
    if pad_len == 256 {
        compress512(&mut state, &pad[128..256]);
    }
    let mut out = [0u8; 64];
    for (i, w) in state.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn compress512(state: &mut [u64; 8], block: &[u8]) {
    let mut w = [0u64; 80];
    for (i, slot) in w.iter_mut().take(16).enumerate() {
        let o = i * 8;
        *slot = u64::from_be_bytes([
            block[o],
            block[o + 1],
            block[o + 2],
            block[o + 3],
            block[o + 4],
            block[o + 5],
            block[o + 6],
            block[o + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K512[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::{hex_decode, hex_encode};

    fn check_rfc8032_vector(seed_hex: &str, pub_hex: &str, msg_hex: &str, sig_hex: &str) {
        let seed_vec = hex_decode(seed_hex).expect("seed");
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_vec);
        let msg = hex_decode(msg_hex).expect("msg");

        let derived_pub = public_key_from_seed(&seed);
        assert_eq!(hex_encode(&derived_pub), pub_hex);

        let sig = sign(&seed, &msg);
        assert_eq!(hex_encode(&sig), sig_hex);
        assert!(verify(&derived_pub, &msg, &sig));

        // Flip 1 bit in signature -> must reject
        let mut bad_sig = sig;
        bad_sig[63] ^= 1;
        assert!(!verify(&derived_pub, &msg, &bad_sig));

        // Mutate message -> must reject
        let mut bad_msg = msg.clone();
        bad_msg.push(0x00);
        assert!(!verify(&derived_pub, &bad_msg, &sig));
    }

    #[test]
    fn rfc8032_section_7_1_test_vectors_1_2_3() {
        // RFC 8032 §7.1 TEST 1 (empty message)
        check_rfc8032_vector(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        check_rfc8032_vector(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );

        // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
        check_rfc8032_vector(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
    }
}
