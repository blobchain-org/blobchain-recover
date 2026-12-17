//! The lock: layouts (paper of 2026-12-04, Table 1, p. 28), the derivation of the scalars from a seed (one domain tag
//! for each use: "pqsb-vault/1", "blobchain/vault/1", "caliber/rootlock/1"), the script of the paper's Appendix C
//! (p. 43-44), the BIP-143 digests, and the witness. This is the 79- and 110-commitment construction that was spent on
//! mainnet (blocks 978,542 and 978,653), not the 113-commitment lock of the paper of 2026-12-07.

use bitcoin::hashes::{hash160, sha256, sha256d, sha512, Hash, HashEngine, Hmac, HmacEngine};
use bitcoin::secp256k1::{self, All, PublicKey, Scalar, Secp256k1, SecretKey};

use crate::num::{self, B512, U256};

pub const TAG: &[u8] = b"pqsb-vault/1";

// ------------------------------------------------------------------ layouts

#[derive(Clone, Debug)]
pub struct Layout {
    pub name: String,
    /// The level byte that goes into the lock key (0x50, 0x58, 0x5b for 80, 88, 91; 0 or D_1 for test layouts).
    pub level_byte: u8,
    /// N, the number of commitments.
    pub n: usize,
    /// c, the number of pinned positions.
    pub c: usize,
    /// D_1 .. D_h, the exact byte length of the short signature T at each position.
    pub d: Vec<usize>,
    /// Expected tries from the paper (Table 1, p. 28), or None for a test layout.
    pub paper_log2_tries: Option<f64>,
    pub test_only: bool,
}

impl Layout {
    pub fn h(&self) -> usize { self.d.len() }

    /// "80", "88", "91", "test" (59 bytes at each of 9 positions), "test-57" / "test-58" (first position shorter),
    /// or "test-110" / "test-110-57" (110 commitments, 8 positions, test lengths).
    pub fn parse(s: &str) -> Result<Layout, String> {
        let mk = |name: &str, lb: u8, n: usize, d: Vec<usize>, t: Option<f64>, test: bool| Layout {
            name: name.to_string(), level_byte: lb, n, c: 4, d, paper_log2_tries: t, test_only: test,
        };
        let nine = |first: usize| { let mut v = vec![59usize; 9]; v[0] = first; v };
        Ok(match s {
            "80" => mk("80", 0x50, 79, nine(56), Some(31.79), false),
            "88" => mk("88", 0x58, 79, nine(55), Some(39.79), false),
            "91" => { let mut v = vec![59usize; 8]; v[0] = 54; mk("91", 0x5b, 110, v, Some(42.64), false) }
            "test" => mk("test", 0x00, 79, nine(59), None, true),
            "test-58" => mk("test-58", 58, 79, nine(58), None, true),
            "test-57" => mk("test-57", 57, 79, nine(57), None, true),
            // the 110-commitment, 8-position script of level 91 at test lengths
            "test-110" => mk("test-110", 110, 110, vec![59usize; 8], None, true),
            "test-110-57" => { let mut v = vec![59usize; 8]; v[0] = 57; mk("test-110-57", 111, 110, v, None, true) }
            _ => return Err(format!("unknown level {s:?}: use 80, 88, 91, or a test level (test, test-58, test-57, test-110, test-110-57)")),
        })
    }
}

// ------------------------------------------------------------------ fixed public values (paper 5.2.1, 5.2.3)

/// kappa = 2^-1 mod q = (q + 1) / 2.
pub const KAPPA: [u8; 32] = hex32("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1");
/// r^-1 mod q, where r = x(kappa G) mod q. Checked at start-up by `Consts::new`.
pub const RINV: [u8; 32] = hex32("8eb3eaf183366f8dec875d3d1a86c367b75ca84a06febfc7bd1b542981399a44");

const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}
const fn nib(c: u8) -> u8 {
    match c { b'0'..=b'9' => c - b'0', b'a'..=b'f' => c - b'a' + 10, _ => panic!("hex") }
}

pub struct Consts {
    pub secp: Secp256k1<All>,
    pub rx: U256,
    pub rx_der: Vec<u8>,
    pub kappa: Scalar,
    pub rinv: Scalar,
}

impl Consts {
    pub fn new() -> Consts {
        let secp = Secp256k1::new();
        let k = SecretKey::from_slice(&KAPPA).unwrap();
        let rpoint = PublicKey::from_secret_key(&secp, &k).serialize();
        let rx = num::reduce(&num::from_be(rpoint[1..].try_into().unwrap()));
        // r * r^-1 = 1 and 2 * kappa = 1 (mod q)
        let rx_key = SecretKey::from_slice(&num::to_be(&rx)).unwrap();
        let one = rx_key.mul_tweak(&Scalar::from_be_bytes(RINV).unwrap()).unwrap();
        assert_eq!(one.secret_bytes(), num::to_be(&[0, 0, 0, 1]), "RINV constant");
        let two_k = k.mul_tweak(&Scalar::from_be_bytes(num::to_be(&[0, 0, 0, 2])).unwrap()).unwrap();
        assert_eq!(two_k.secret_bytes(), num::to_be(&[0, 0, 0, 1]), "KAPPA constant");
        let rx_der = num::der_int(&rx);
        assert_eq!(rx_der.len(), 21, "the paper says Len(r) = 21 bytes (5.2.4, p. 23)");
        Consts {
            secp, rx, rx_der,
            kappa: Scalar::from_be_bytes(KAPPA).unwrap(),
            rinv: Scalar::from_be_bytes(RINV).unwrap(),
        }
    }

    /// DER(r, v) followed by the hash-type byte 0x01.
    pub fn der_sig(&self, v: &U256) -> Vec<u8> {
        let sb = num::der_int(v);
        let mut body = vec![0x02, self.rx_der.len() as u8];
        body.extend_from_slice(&self.rx_der);
        body.push(0x02);
        body.push(sb.len() as u8);
        body.extend_from_slice(&sb);
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out.push(0x01);
        out
    }
}

/// (lo, hi): the second number t of a short signature T = DER(r, t) ++ 01 has exactly D - 28 bytes (paper 5.2.4, p. 23).
pub fn t_bounds(d: usize) -> (U256, U256) {
    let b = (d - 28) as u32;
    (num::pow2(8 * b - 9), num::minus_one(&num::pow2(8 * b - 1)))
}

/// L = 2^247 - 1: the half-width of the window of the longest (59-byte) short signature.
pub fn l_window() -> U256 { t_bounds(59).1 }

// ------------------------------------------------------------------ the derivation "pqsb-vault/1"

fn hmac512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut e = HmacEngine::<sha512::Hash>::new(key);
    for p in parts { e.input(p); }
    Hmac::<sha512::Hash>::from_engine(e).to_byte_array()
}

pub fn lock_key(child_entropy: &[u8; 32], level_byte: u8, pubkey: &[u8; 33]) -> [u8; 64] {
    lock_key_in(TAG, child_entropy, level_byte, pubkey, &[])
}

/// The lock key in a domain. `extra` is appended to the message (the vault puts the lock index there; the original vault tool
/// and its vectors use none).
pub fn lock_key_in(domain: &[u8], seed: &[u8; 32], level_byte: u8, pubkey: &[u8; 33], extra: &[u8]) -> [u8; 64] {
    hmac512(seed, &[domain, b"\x00lock\x00", &[level_byte], extra, pubkey])
}

fn prf(domain: &[u8], key: &[u8; 64], label: &[u8], i: u32) -> B512 {
    B512::from_be(&hmac512(key, &[domain, b"\x00", label, b"\x00", &i.to_be_bytes()]))
}

/// N scalars, one in each of N cells of [1, (q-1)/2], in a secret order, each with a margin L at both ends.
pub fn derive_scalars(key: &[u8; 64], n: usize) -> Vec<U256> { derive_scalars_in(TAG, key, n) }

/// `derive_scalars` in a domain.
pub fn derive_scalars_in(domain: &[u8], key: &[u8; 64], n: usize) -> Vec<U256> {
    let half = B512::from_u256(&num::plain_sub(&num::Q, &[0, 0, 0, 1])).div_small(2).0;
    let l = B512::from_u256(&l_window());
    let cell = half.div_small(n as u64).0;
    let span = cell.sub(&l.mul_small(2));
    let mut perm: Vec<u64> = (0..n as u64).collect();
    for i in (1..n).rev() {
        let j = prf(domain, key, b"shuffle", i as u32).div_small(i as u64 + 1).1 as usize;
        perm.swap(i, j);
    }
    (0..n)
        .map(|j| {
            cell.mul_small(perm[j]).add(&B512::from_u64(1)).add(&l).add(&prf(domain, key, b"scalar", j as u32).rem(&span)).to_u256()
        })
        .collect()
}

/// The creation self-test. Returns the bit length of the smallest gap between the 2N signed scalars.
pub fn check_scalars(s: &[U256]) -> Result<u32, String> {
    let half = B512::from_u256(&num::plain_sub(&num::Q, &[0, 0, 0, 1])).div_small(2).0.to_u256();
    if s.iter().any(|x| *x == num::ZERO || *x > half) {
        return Err("a scalar is outside 1 .. (q-1)/2".into());
    }
    let mut signed: Vec<U256> = s.iter().copied().chain(s.iter().map(num::neg_mod)).collect();
    signed.sort();
    let mut min_gap = num::plain_add(&num::plain_sub(&num::Q, &signed[signed.len() - 1]), &signed[0]);
    for w in signed.windows(2) {
        let g = num::plain_sub(&w[1], &w[0]);
        if g < min_gap { min_gap = g; }
    }
    let two_l = num::plain_add(&l_window(), &l_window());
    if min_gap <= two_l {
        return Err("two windows overlap".into());
    }
    Ok(num::bits(&min_gap))
}

// ------------------------------------------------------------------ script (paper Appendix C, p. 43-44)

const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_DROP: u8 = 0x75;
const OP_2DROP: u8 = 0x6d;
const OP_OVER: u8 = 0x78;
const OP_PICK: u8 = 0x79;
const OP_ROLL: u8 = 0x7a;
const OP_SIZE: u8 = 0x82;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_ADD: u8 = 0x93;
const OP_RIPEMD160: u8 = 0xa6;
const OP_HASH160: u8 = 0xa9;
pub const OP_CODESEPARATOR: u8 = 0xab;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;

/// A minimal script number (CScriptNum).
pub fn scriptnum(v: i64) -> Vec<u8> {
    if v == 0 { return vec![]; }
    let mut out = Vec::new();
    let mut a = v.unsigned_abs();
    while a > 0 { out.push((a & 0xff) as u8); a >>= 8; }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if v < 0 { 0x80 } else { 0 });
    } else if v < 0 {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

fn push(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut out = Vec::with_capacity(n + 3);
    if n == 0 { out.push(OP_0); }
    else if n <= 75 { out.push(n as u8); }
    else if n <= 255 { out.push(0x4c); out.push(n as u8); }
    else { out.push(0x4d); out.extend_from_slice(&(n as u16).to_le_bytes()); }
    out.extend_from_slice(data);
    out
}

fn num_op(v: i64) -> Vec<u8> {
    if v == 0 { vec![OP_0] } else if (1..=16).contains(&v) { vec![OP_1 + (v as u8) - 1] } else { push(&scriptnum(v)) }
}

/// Opcodes with their byte offsets: (offset, opcode, total length of the item).
pub fn parse_script(s: &[u8]) -> Result<Vec<(usize, u8, usize)>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let o = s[i];
        let len = match o {
            1..=0x4b => 1 + o as usize,
            0x4c => 2 + *s.get(i + 1).ok_or("truncated")? as usize,
            0x4d => 3 + u16::from_le_bytes([*s.get(i + 1).ok_or("truncated")?, *s.get(i + 2).ok_or("truncated")?]) as usize,
            0x4e => return Err("OP_PUSHDATA4 is not used by the lock".into()),
            _ => 1,
        };
        if i + len > s.len() { return Err("truncated push".into()); }
        out.push((i, o, len));
        i += len;
    }
    Ok(out)
}

/// Opcodes that count toward the limit of 201 (those above OP_16).
pub fn count_ops(s: &[u8]) -> usize {
    parse_script(s).map(|v| v.iter().filter(|(_, o, _)| *o > 0x60).count()).unwrap_or(usize::MAX)
}

/// Where the script code of each digest z_0 .. z_h begins: 0, then just after each OP_CODESEPARATOR.
pub fn cuts(s: &[u8]) -> Vec<usize> {
    let mut v = vec![0];
    for (i, o, _) in parse_script(s).unwrap() {
        if o == OP_CODESEPARATOR { v.push(i + 1); }
    }
    v
}

/// The script of Appendix C. coms[0] is pool place 0 and is pushed last. The ordinary key check comes last.
pub fn lock_script(coms: &[[u8; 20]], pubkey: &[u8; 33], d: &[usize], c: usize) -> Vec<u8> {
    let n = coms.len() as i64;
    let h = d.len();
    let c64 = c as i64;
    let mut s = Vec::new();
    for j in (0..coms.len()).rev() {
        s.extend(push(&coms[j]));
    }
    for l in 1..=h as i64 {
        if l <= c64 {
            let i = l;
            s.extend(num_op(n + 2 * i - 2)); s.extend([OP_PICK, OP_ROLL]);
            s.extend(num_op(n + 2 * i)); s.extend([OP_PICK, OP_HASH160, OP_EQUALVERIFY]);
            s.extend(num_op(n + 2 * i - 3)); s.push(OP_ROLL);
            if i > 1 { s.extend(num_op(i - 1)); s.push(OP_ADD); }
            s.push(OP_ROLL); s.extend(num_op(n + 2 * i + 1)); s.extend([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY]);
        } else {
            s.extend(num_op(n + 3 * l - c64 - 3)); s.extend([OP_ROLL, OP_ROLL]);
            s.extend(num_op(n + 3 * l - c64 - 2)); s.extend([OP_PICK, OP_HASH160, OP_EQUALVERIFY]);
        }
    }
    let left = coms.len() - h - c;
    s.extend(std::iter::repeat(OP_2DROP).take(left / 2));
    s.extend(std::iter::repeat(OP_DROP).take(left % 2));
    for &dl in d {
        s.push(OP_OVER); s.extend(num_op(3)); s.extend([OP_PICK, OP_CHECKSIGVERIFY]);
        s.extend(num_op(3)); s.extend([OP_PICK, OP_SIZE]); s.extend(num_op(dl as i64));
        s.extend([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY]);
        s.extend([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY]);
    }
    s.extend(push(pubkey));
    s.push(OP_CHECKSIG);
    s
}

// ------------------------------------------------------------------ one lock

pub struct Lock {
    pub layout: Layout,
    pub pubkey: [u8; 33],
    pub scalars: Vec<U256>,
    pub openings: Vec<Vec<u8>>,
    pub coms: Vec<[u8; 20]>,
    pub tags: Vec<[u8; 32]>,
    pub script: Vec<u8>,
    pub cuts: Vec<usize>,
    pub spk: Vec<u8>,
    pub gap_bits: u32,
    /// The domain tag and the lock key, when the lock was derived from a seed (they give the search's start point).
    pub domain: Vec<u8>,
    pub key: Option<[u8; 64]>,
}

impl Drop for Lock {
    /// Best effort: overwrite the secrets before the memory is freed.
    fn drop(&mut self) {
        for s in self.scalars.iter_mut() { unsafe { std::ptr::write_volatile(s, [0; 4]); } }
        for o in self.openings.iter_mut() { for b in o.iter_mut() { unsafe { std::ptr::write_volatile(b, 0); } } }
        if let Some(k) = self.key.as_mut() { for b in k.iter_mut() { unsafe { std::ptr::write_volatile(b, 0); } } }
    }
}

impl Lock {
    /// Derive the lock from the child entropy, the ordinary public key and the layout, and run the self-test.
    pub fn derive(k: &Consts, child_entropy: &[u8; 32], pubkey: &[u8; 33], layout: &Layout) -> Result<Lock, String> {
        Lock::derive_in(k, TAG, child_entropy, pubkey, layout, &[])
    }

    /// Derive in a domain, with `extra` in the lock key (see `lock_key_in`).
    pub fn derive_in(k: &Consts, domain: &[u8], seed: &[u8; 32], pubkey: &[u8; 33], layout: &Layout, extra: &[u8]) -> Result<Lock, String> {
        let key = lock_key_in(domain, seed, layout.level_byte, pubkey, extra);
        let scalars = derive_scalars_in(domain, &key, layout.n);
        let mut lock = Lock::from_scalars(k, scalars, pubkey, layout)?;
        lock.domain = domain.to_vec();
        lock.key = Some(key);
        Ok(lock)
    }

    pub fn from_scalars(k: &Consts, scalars: Vec<U256>, pubkey: &[u8; 33], layout: &Layout) -> Result<Lock, String> {
        let gap_bits = check_scalars(&scalars)?;
        let openings: Vec<Vec<u8>> = scalars.iter().map(|s| k.der_sig(s)).collect();
        let coms: Vec<[u8; 20]> = openings.iter().map(|o| hash160::Hash::hash(o).to_byte_array()).collect();
        let tags: Vec<[u8; 32]> = openings.iter().map(|o| sha256::Hash::hash(o).to_byte_array()).collect();
        let script = lock_script(&coms, pubkey, &layout.d, layout.c);
        let cuts = cuts(&script);
        let mut spk = vec![0x00, 0x20];
        spk.extend_from_slice(&sha256::Hash::hash(&script).to_byte_array());
        let lock = Lock { layout: layout.clone(), pubkey: *pubkey, scalars, openings, coms, tags, script, cuts, spk, gap_bits, domain: Vec::new(), key: None };
        lock.self_test()?;
        Ok(lock)
    }

    fn self_test(&self) -> Result<(), String> {
        let mut c = self.coms.clone();
        c.sort();
        c.dedup();
        if c.len() != self.layout.n { return Err("two commitments are equal".into()); }
        if self.openings.iter().any(|o| o.len() > 60) { return Err("an opening is longer than 60 bytes".into()); }
        if count_ops(&self.script) != 201 { return Err(format!("{} counted operations, not 201", count_ops(&self.script))); }
        let mut tail = vec![0x21];
        tail.extend_from_slice(&self.pubkey);
        tail.push(OP_CHECKSIG);
        if !self.script.ends_with(&tail) { return Err("the script does not end with <P> OP_CHECKSIG".into()); }
        if self.cuts.len() != self.layout.h() + 1 { return Err("wrong number of separators".into()); }
        if self.script.len() > 3600 { return Err("script above the standard P2WSH limit of 3,600 bytes".into()); }
        Ok(())
    }

    /// The 37-byte script code of the last digest: OP_CHECKSIGVERIFY OP_CHECKSIGVERIFY <P> OP_CHECKSIG.
    pub fn tail(&self) -> &[u8] { &self.script[*self.cuts.last().unwrap()..] }
}

// ------------------------------------------------------------------ the spending transaction and BIP 143

/// The one-input spend (the lock must be the only input: a second input could be voided after the openings are shown).
/// Any number of outputs. The nonce is (sequence, locktime), as in the authors' mainnet spends (paper of 2026-12-04,
/// Remark 3, p. 15, and §8.1, p. 34: outside the nonce model of the proof).
#[derive(Clone, Debug)]
pub struct Spend {
    pub prev_txid_le: [u8; 32],
    pub prev_vout: u32,
    pub amount: u64,
    /// (value, scriptPubKey) of each output, in order.
    pub outputs: Vec<(u64, Vec<u8>)>,
    pub sequence: u32,
    pub locktime: u32,
}

pub fn varint(n: usize) -> Vec<u8> {
    if n < 0xfd { vec![n as u8] }
    else if n <= 0xffff { let mut v = vec![0xfd]; v.extend_from_slice(&(n as u16).to_le_bytes()); v }
    else { let mut v = vec![0xfe]; v.extend_from_slice(&(n as u32).to_le_bytes()); v }
}

impl Spend {
    pub fn outpoint(&self) -> Vec<u8> {
        let mut v = self.prev_txid_le.to_vec();
        v.extend_from_slice(&self.prev_vout.to_le_bytes());
        v
    }

    /// The outputs, serialized one after the other, without their count (the BIP-143 hashOutputs preimage).
    pub fn outputs_ser(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for (value, spk) in &self.outputs {
            v.extend_from_slice(&value.to_le_bytes());
            v.extend(varint(spk.len()));
            v.extend_from_slice(spk);
        }
        v
    }

    /// The fee: the spent amount less the outputs. None if the outputs are larger.
    pub fn fee(&self) -> Option<u64> {
        let out: u64 = self.outputs.iter().map(|o| o.0).sum();
        self.amount.checked_sub(out)
    }

    /// The BIP-143 preimage WITHOUT its last 8 bytes (nLockTime and the hash type), for one script code.
    pub fn preimage_head(&self, script_code: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(script_code.len() + 160);
        p.extend_from_slice(&2i32.to_le_bytes());
        p.extend_from_slice(&sha256d::Hash::hash(&self.outpoint()).to_byte_array());
        p.extend_from_slice(&sha256d::Hash::hash(&self.sequence.to_le_bytes()).to_byte_array());
        p.extend(self.outpoint());
        p.extend(varint(script_code.len()));
        p.extend_from_slice(script_code);
        p.extend_from_slice(&self.amount.to_le_bytes());
        p.extend_from_slice(&self.sequence.to_le_bytes());
        p.extend_from_slice(&sha256d::Hash::hash(&self.outputs_ser()).to_byte_array());
        p
    }

    /// The digest for one script code, hash type ALL, as 32 big-endian bytes (the ECDSA message).
    pub fn digest(&self, script_code: &[u8]) -> [u8; 32] {
        let mut p = self.preimage_head(script_code);
        p.extend_from_slice(&self.locktime.to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes());
        sha256d::Hash::hash(&p).to_byte_array()
    }

    /// The unsigned transaction (no witness), version 2.
    pub fn serialize(&self, witness: Option<&[Vec<u8>]>) -> Vec<u8> {
        let mut b = 2i32.to_le_bytes().to_vec();
        if witness.is_some() { b.extend([0x00, 0x01]); }
        b.push(1);
        b.extend(self.outpoint());
        b.push(0);
        b.extend_from_slice(&self.sequence.to_le_bytes());
        b.extend(varint(self.outputs.len()));
        b.extend(self.outputs_ser());
        if let Some(w) = witness {
            b.extend(varint(w.len()));
            for item in w { b.extend(varint(item.len())); b.extend_from_slice(item); }
        }
        b.extend_from_slice(&self.locktime.to_le_bytes());
        b
    }
}

impl Lock {
    pub fn digests(&self, sp: &Spend) -> Vec<U256> {
        self.cuts.iter().map(|&at| num::reduce(&num::from_be(&sp.digest(&self.script[at..])))).collect()
    }
}

// ------------------------------------------------------------------ the solution and the witness (paper 5.2.3, 6.2)

/// For each position: (entry j, sign e = +1 or -1).
pub type Solution = Vec<(usize, i8)>;

impl Lock {
    /// The pool rule (paper 6.2, App. C): the index that each position gives, and the entry that each pin takes.
    pub fn picks(&self, entries: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
        let mut pool: Vec<usize> = (0..self.layout.n).collect();
        let (mut idx, mut pins) = (Vec::new(), Vec::new());
        for (l0, &ent) in entries.iter().enumerate() {
            let l = l0 + 1;
            let d = pool.iter().position(|&x| x == ent)?;
            pool.remove(d);
            idx.push(d);
            if l <= self.layout.c {
                let at = d + l - 1;
                if at >= pool.len() || entries[l..].contains(&pool[at]) { return None; }
                pins.push(pool.remove(at));
            }
        }
        Some((idx, pins))
    }

    /// The number of orders of the opened entries that the script takes with only the shown tags (paper 6.2).
    pub fn arrangements(&self, entries: &[usize], pins: &[usize]) -> u64 {
        fn fact(k: usize) -> u64 { (1..=k as u64).product() }
        fn go(lk: &Lock, l: usize, pool: Vec<usize>, used: Vec<usize>, shown: Vec<usize>, opened: &[usize], tagged: &[usize]) -> u64 {
            if l > lk.layout.c { return fact(lk.layout.h() - lk.layout.c); }
            let mut total = 0;
            for &g in opened {
                if used.contains(&g) { continue; }
                let mut p2 = pool.clone();
                let d = p2.iter().position(|&x| x == g).unwrap();
                p2.remove(d);
                let at = d + l - 1;
                if at < p2.len() && tagged.contains(&p2[at]) && !shown.contains(&p2[at]) {
                    let pin = p2.remove(at);
                    let mut u2 = used.clone(); u2.push(g);
                    let mut s2 = shown.clone(); s2.push(pin);
                    total += go(lk, l + 1, p2, u2, s2, opened, tagged);
                }
            }
            total
        }
        go(self, 1, (0..self.layout.n).collect(), vec![], vec![], entries, pins)
    }

    /// True if a candidate choice meets the pins and leaves (h - c)! arrangements or fewer.
    pub fn accept(&self, sol: &Solution) -> bool {
        let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
        let mut u = entries.clone();
        u.sort();
        u.dedup();
        if u.len() != entries.len() { return false; }
        match self.picks(&entries) {
            None => false,
            Some((_, pins)) => {
                let lim: u64 = (1..=(self.layout.h() - self.layout.c) as u64).product();
                self.arrangements(&entries, &pins) <= lim
            }
        }
    }

    /// (T, A, B) of one position: t = |2(z_l - z_(l-1)) + e s|, A = (e s R - z_(l-1) G)/r, B = (-e s R - z_l G)/r.
    /// None if A or B is the point at infinity.
    pub fn position_items(&self, k: &Consts, zprev: &U256, znext: &U256, s: &U256, e: i8) -> Option<(Vec<u8>, [u8; 33], [u8; 33])> {
        let d = num::sub_mod(znext, zprev);
        let d = num::add_mod(&d, &d);
        let es = if e > 0 { *s } else { num::neg_mod(s) };
        let t = num::add_mod(&d, &es);
        let t = std::cmp::min(t, num::neg_mod(&t));
        // c = e s kappa (mod q); e s R = c G
        let c = SecretKey::from_slice(&num::to_be(&es)).ok()?.mul_tweak(&k.kappa).ok()?;
        let cv = num::from_be(&c.secret_bytes());
        let a = num::sub_mod(&cv, zprev);
        let b = num::sub_mod(&num::neg_mod(&cv), znext);
        let a = SecretKey::from_slice(&num::to_be(&a)).ok()?.mul_tweak(&k.rinv).ok()?;
        let b = SecretKey::from_slice(&num::to_be(&b)).ok()?.mul_tweak(&k.rinv).ok()?;
        Some((k.der_sig(&t), PublicKey::from_secret_key(&k.secp, &a).serialize(), PublicKey::from_secret_key(&k.secp, &b).serialize()))
    }

    /// The witness stack, bottom first: the ordinary signature, the groups of positions h .. 1, the script.
    pub fn witness(&self, k: &Consts, sp: &Spend, sol: &Solution, ordinary_sig: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let z = self.digests(sp);
        let entries: Vec<usize> = sol.iter().map(|x| x.0).collect();
        let (idx, pins) = self.picks(&entries).ok_or("the pool rule fails")?;
        let mut groups = Vec::new();
        for (l0, &(j, e)) in sol.iter().enumerate() {
            let (t, a, b) = self.position_items(k, &z[l0], &z[l0 + 1], &self.scalars[j], e).ok_or("A or B is the point at infinity")?;
            if t.len() != self.layout.d[l0] { return Err(format!("position {}: T has {} bytes, not {}", l0 + 1, t.len(), self.layout.d[l0])); }
            let mut g: Vec<Vec<u8>> = Vec::new();
            if l0 < self.layout.c { g.push(self.tags[pins[l0]].to_vec()); }
            g.extend([t, a.to_vec(), self.openings[j].clone(), b.to_vec(), scriptnum(idx[l0] as i64)]);
            groups.push(g);
        }
        let mut w = vec![ordinary_sig.to_vec()];
        for g in groups.into_iter().rev() { w.extend(g); }
        w.push(self.script.clone());
        Ok(w)
    }

    /// Verify an ordinary signature (DER ++ 0x01) for the lock key at the last digest. Requires low S.
    pub fn check_ordinary_sig(&self, secp: &Secp256k1<impl secp256k1::Verification>, sp: &Spend, sig: &[u8]) -> Result<(), String> {
        if sig.last() != Some(&0x01) { return Err("the hash type is not ALL (0x01)".into()); }
        let s = secp256k1::ecdsa::Signature::from_der(&sig[..sig.len() - 1]).map_err(|e| format!("DER: {e}"))?;
        let mut low = s;
        low.normalize_s();
        if low != s { return Err("high S: not standard".into()); }
        let z = sp.digest(self.tail());
        let msg = secp256k1::Message::from_digest(z);
        let pk = PublicKey::from_slice(&self.pubkey).map_err(|e| e.to_string())?;
        secp.verify_ecdsa(&msg, &s, &pk).map_err(|_| "the ordinary signature is not valid at the last digest".to_string())
    }
}

