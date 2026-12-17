//! Small fixed-size integers: 256-bit values modulo the secp256k1 group order q (the search uses these),
//! and 512-bit values for the derivation. Own code.

use std::cmp::Ordering;

/// A 256-bit value, four 64-bit limbs, most significant limb first (so the derived `Ord` is numeric order).
pub type U256 = [u64; 4];

/// q, the order of the secp256k1 group.
pub const Q: U256 = [0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFE, 0xBAAE_DCE6_AF48_A03B, 0xBFD2_5E8C_D036_4141];
pub const ZERO: U256 = [0; 4];

pub fn from_be(b: &[u8; 32]) -> U256 {
    let mut out = [0u64; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        *limb = u64::from_be_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    out
}

pub fn to_be(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&a[i].to_be_bytes());
    }
    out
}

fn add(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut carry = false;
    for i in (0..4).rev() {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry as u64);
        out[i] = s2;
        carry = c1 || c2;
    }
    (out, carry)
}

fn sub(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in (0..4).rev() {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow as u64);
        out[i] = d2;
        borrow = b1 || b2;
    }
    (out, borrow)
}

/// a mod q for any 256-bit a (a < 2q always holds for 256-bit values).
#[inline]
pub fn reduce(a: &U256) -> U256 {
    if *a >= Q { sub(a, &Q).0 } else { *a }
}

/// (a + b) mod q, for a, b < q.
#[inline]
pub fn add_mod(a: &U256, b: &U256) -> U256 {
    let (s, c) = add(a, b);
    if c || s >= Q { sub(&s, &Q).0 } else { s }
}

/// (a - b) mod q, for a, b < q.
#[inline]
pub fn sub_mod(a: &U256, b: &U256) -> U256 {
    let (d, br) = sub(a, b);
    if br { add(&d, &Q).0 } else { d }
}

pub fn neg_mod(a: &U256) -> U256 {
    if *a == ZERO { ZERO } else { sub(&Q, a).0 }
}

/// 2^k as a U256 (k <= 255). Used for the window bounds.
pub fn pow2(k: u32) -> U256 {
    let mut out = [0u64; 4];
    out[3 - (k / 64) as usize] = 1u64 << (k % 64);
    out
}

pub fn minus_one(a: &U256) -> U256 {
    sub(a, &[0, 0, 0, 1]).0
}

pub fn plain_sub(a: &U256, b: &U256) -> U256 {
    let (d, br) = sub(a, b);
    assert!(!br, "underflow");
    d
}

pub fn plain_add(a: &U256, b: &U256) -> U256 {
    let (s, c) = add(a, b);
    assert!(!c, "overflow");
    s
}

pub fn bits(a: &U256) -> u32 {
    for i in 0..4 {
        if a[i] != 0 {
            return 64 * (4 - i as u32) - a[i].leading_zeros();
        }
    }
    0
}

/// Minimal big-endian bytes of a positive integer, with a 0x00 in front if the top bit is set (a DER INTEGER body).
pub fn der_int(a: &U256) -> Vec<u8> {
    let b = to_be(a);
    let first = b.iter().position(|&x| x != 0).unwrap_or(31);
    let mut out = Vec::with_capacity(33);
    if b[first] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&b[first..]);
    out
}

// ------------------------------------------------------------------ 512-bit, for the derivation only

/// A 512-bit value, eight limbs, LEAST significant first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct B512(pub [u64; 8]);

impl B512 {
    pub fn zero() -> Self { B512([0; 8]) }
    pub fn from_u64(v: u64) -> Self { let mut x = [0; 8]; x[0] = v; B512(x) }

    pub fn from_be(bytes: &[u8]) -> Self {
        assert!(bytes.len() <= 64);
        let mut buf = [0u8; 64];
        buf[64 - bytes.len()..].copy_from_slice(bytes);
        let mut x = [0u64; 8];
        for i in 0..8 {
            x[7 - i] = u64::from_be_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
        }
        B512(x)
    }

    pub fn from_u256(a: &U256) -> Self {
        let mut x = [0u64; 8];
        for i in 0..4 { x[i] = a[3 - i]; }
        B512(x)
    }

    pub fn to_u256(&self) -> U256 {
        assert!(self.0[4..].iter().all(|&v| v == 0), "value does not fit in 256 bits");
        [self.0[3], self.0[2], self.0[1], self.0[0]]
    }

    pub fn add(&self, o: &B512) -> B512 {
        let mut out = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let s = self.0[i] as u128 + o.0[i] as u128 + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        assert!(carry == 0, "overflow");
        B512(out)
    }

    pub fn sub(&self, o: &B512) -> B512 {
        let mut out = [0u64; 8];
        let mut borrow = false;
        for i in 0..8 {
            let (d1, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow as u64);
            out[i] = d2;
            borrow = b1 || b2;
        }
        assert!(!borrow, "underflow");
        B512(out)
    }

    pub fn mul_small(&self, m: u64) -> B512 {
        let mut out = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let p = self.0[i] as u128 * m as u128 + carry;
            out[i] = p as u64;
            carry = p >> 64;
        }
        assert!(carry == 0, "overflow");
        B512(out)
    }

    /// (quotient, remainder) of a division by a small number.
    pub fn div_small(&self, d: u64) -> (B512, u64) {
        let mut out = [0u64; 8];
        let mut rem = 0u128;
        for i in (0..8).rev() {
            let cur = (rem << 64) | self.0[i] as u128;
            out[i] = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        (B512(out), rem as u64)
    }

    fn bit(&self, i: usize) -> bool { (self.0[i / 64] >> (i % 64)) & 1 == 1 }

    fn shl1_or(&self, low: bool) -> B512 {
        let mut out = [0u64; 8];
        let mut carry = low as u64;
        for i in 0..8 {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        B512(out)
    }

    /// self mod m, by long division one bit at a time. m must be below 2^511.
    pub fn rem(&self, m: &B512) -> B512 {
        assert!(m.0[7] >> 63 == 0 && *m != B512::zero());
        let mut r = B512::zero();
        for i in (0..512).rev() {
            r = r.shl1_or(self.bit(i));
            if r.cmp(m) != Ordering::Less {
                r = r.sub(m);
            }
        }
        r
    }
}

impl PartialOrd for B512 {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) }
}
impl Ord for B512 {
    fn cmp(&self, o: &Self) -> Ordering {
        for i in (0..8).rev() {
            match self.0[i].cmp(&o.0[i]) {
                Ordering::Equal => continue,
                x => return x,
            }
        }
        Ordering::Equal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modular() {
        let a = minus_one(&Q);
        assert_eq!(add_mod(&a, &[0, 0, 0, 1]), ZERO);
        assert_eq!(sub_mod(&ZERO, &[0, 0, 0, 1]), a);
        assert_eq!(neg_mod(&[0, 0, 0, 5]), plain_sub(&Q, &[0, 0, 0, 5]));
        let big = B512::from_be(&[0xff; 64]);
        let m = B512::from_u256(&Q);
        let r = big.rem(&m);
        assert!(r < m);
        assert_eq!(B512::from_u64(1000).div_small(7), (B512::from_u64(142), 6));
    }
}
