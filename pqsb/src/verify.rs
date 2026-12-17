//! The verifier: read a lock script back into its parts, and check a finished spend without the consensus library.
//!
//! `parse_script` reverses the builder of Appendix C (paper of 2026-12-04, p. 43-44): the N commitment pushes, the
//! counts of positions and pins, the exact length D of each short signature, and the ordinary key. A script that the
//! builder does not give again byte for byte is refused, so a parsed script is a script of this construction.
//!
//! `check_spend` checks what Script checks, in our own terms: the pool rule (§6.2, p. 26), each opening against its
//! commitment, each pin tag against RIPEMD-160 of its commitment, the exact length of each T, the four ECDSA relations
//! of each position (§5.2.3, p. 21), and the ordinary signature at the last digest. With the `consensus` feature,
//! `consensus_check` also runs libbitcoinconsensus 25.1.

use bitcoin::hashes::{hash160, ripemd160, Hash};
use bitcoin::secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1, Verification};

use crate::lock::{count_ops, cuts, lock_script, parse_script as parse_ops, Spend, OP_CODESEPARATOR};

/// The public parts of a lock, read from its script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLock {
    /// coms[0] is pool place 0 (pushed last).
    pub coms: Vec<[u8; 20]>,
    pub pubkey: [u8; 33],
    /// D_1 .. D_h.
    pub d: Vec<usize>,
    pub c: usize,
}

impl ParsedLock {
    pub fn n(&self) -> usize { self.coms.len() }
    pub fn h(&self) -> usize { self.d.len() }
}

/// Read a lock script. Refused unless the builder gives the same bytes again.
pub fn parse_script(script: &[u8]) -> Result<ParsedLock, String> {
    let ops = parse_ops(script)?;
    let mut coms_rev = Vec::new();
    let mut i = 0;
    while i < ops.len() && ops[i].1 == 0x14 {
        let (at, _, len) = ops[i];
        coms_rev.push(<[u8; 20]>::try_from(&script[at + 1..at + len]).unwrap());
        i += 1;
    }
    let coms: Vec<[u8; 20]> = coms_rev.into_iter().rev().collect();
    let c = ops.iter().filter(|o| o.1 == 0xa6).count();
    // D: the number pushed right after each OP_SIZE
    let mut d = Vec::new();
    for w in ops.windows(2) {
        if w[0].1 == 0x82 {
            let (at, op, _) = w[1];
            let v = match op {
                0x51..=0x60 => (op - 0x50) as usize,
                1 => script[at + 1] as usize,
                _ => return Err("the length after OP_SIZE is not a one-byte number".into()),
            };
            d.push(v);
        }
    }
    let seps = ops.iter().filter(|o| o.1 == OP_CODESEPARATOR).count();
    if seps != d.len() { return Err("separators and positions differ in number".into()); }
    if script.len() < 35 || script[script.len() - 35] != 0x21 || *script.last().unwrap() != 0xac {
        return Err("the script does not end with <33-byte key> OP_CHECKSIG".into());
    }
    let pubkey: [u8; 33] = script[script.len() - 34..script.len() - 1].try_into().unwrap();
    if coms.len() < d.len() + c { return Err("fewer commitments than positions and pins".into()); }
    let again = lock_script(&coms, &pubkey, &d, c);
    if again != script { return Err("the builder does not give this script again: not this construction".into()); }
    Ok(ParsedLock { coms, pubkey, d, c })
}

/// The witness of one position, as read from a spend.
#[derive(Clone, Debug)]
pub struct PositionItems {
    pub tag: Option<Vec<u8>>,
    pub t: Vec<u8>,
    pub a: Vec<u8>,
    pub opening: Vec<u8>,
    pub b: Vec<u8>,
    pub index: Vec<u8>,
}

fn script_num(v: &[u8]) -> Result<usize, String> {
    if v.is_empty() { return Ok(0); }
    if v.len() > 2 { return Err("index too long".into()); }
    if v.last().unwrap() & 0x80 != 0 { return Err("negative index".into()); }
    if *v.last().unwrap() == 0 && (v.len() == 1 || v[v.len() - 2] & 0x80 == 0) { return Err("index not minimal".into()); }
    Ok(v.iter().rev().fold(0usize, |acc, &b| (acc << 8) | b as usize))
}

/// Split a witness: (ordinary signature, the groups of positions 1 .. h, the script).
pub fn split_witness(w: &[Vec<u8>]) -> Result<(Vec<u8>, Vec<PositionItems>, ParsedLock), String> {
    let script = w.last().ok_or("empty witness")?;
    let p = parse_script(script)?;
    let want = 1 + 5 * p.h() + p.c + 1;
    if w.len() != want { return Err(format!("{} witness items, the lock needs {want}", w.len())); }
    let mut groups = Vec::new();
    let mut i = 1;
    // bottom first: groups h .. 1
    for l in (1..=p.h()).rev() {
        let tag = if l <= p.c { i += 1; Some(w[i - 1].clone()) } else { None };
        groups.push(PositionItems { tag, t: w[i].clone(), a: w[i + 1].clone(), opening: w[i + 2].clone(), b: w[i + 3].clone(), index: w[i + 4].clone() });
        i += 5;
    }
    groups.reverse();
    Ok((w[0].clone(), groups, p))
}

fn verify(secp: &Secp256k1<impl Verification>, sig: &[u8], key: &[u8], z: &[u8; 32]) -> bool {
    let (Some(&1), Some(body)) = (sig.last(), sig.get(..sig.len().saturating_sub(1))) else { return false };
    let (Ok(s), Ok(pk)) = (Signature::from_der(body), PublicKey::from_slice(key)) else { return false };
    secp.verify_ecdsa(&Message::from_digest(*z), &s, &pk).is_ok()
}

/// Check a finished spend of a lock: `sp` with its nonce, and the witness. Ok gives the entries opened at positions
/// 1 .. h.
pub fn check_spend(secp: &Secp256k1<impl Verification>, sp: &Spend, w: &[Vec<u8>]) -> Result<Vec<usize>, String> {
    let (ordinary, groups, p) = split_witness(w)?;
    let script = w.last().unwrap();
    let cut = cuts(script);
    if count_ops(script) > 201 { return Err("more than 201 counted operations".into()); }
    let z: Vec<[u8; 32]> = cut.iter().map(|&at| sp.digest(&script[at..])).collect();
    // the pool rule, from the witness numbers
    let mut pool: Vec<usize> = (0..p.n()).collect();
    let mut entries = Vec::new();
    for (l0, g) in groups.iter().enumerate() {
        let l = l0 + 1;
        let idx = script_num(&g.index)?;
        if idx >= pool.len() { return Err(format!("position {l}: index outside the pool")); }
        let ent = pool.remove(idx);
        if hash160::Hash::hash(&g.opening).to_byte_array() != p.coms[ent] {
            return Err(format!("position {l}: the opening does not match commitment {ent}"));
        }
        if l <= p.c {
            let at = idx + l - 1;
            if at >= pool.len() { return Err(format!("pin {l}: outside the pool")); }
            let pin = pool.remove(at);
            let tag = g.tag.as_ref().ok_or("missing pin tag")?;
            if ripemd160::Hash::hash(tag).to_byte_array() != p.coms[pin] {
                return Err(format!("pin {l}: the tag does not match commitment {pin}"));
            }
        }
        if g.t.len() != p.d[l0] { return Err(format!("position {l}: T has {} bytes, not {}", g.t.len(), p.d[l0])); }
        // §5.2.3: with the paper's z0 = z_l and z1 = z_(l-1): Σ/A at z1, Σ/B at z0, T/A at z0, T/B at z1.
        let (zp, zn) = (&z[l0], &z[l0 + 1]);
        let ok = verify(secp, &g.opening, &g.a, zp) && verify(secp, &g.opening, &g.b, zn)
            && verify(secp, &g.t, &g.a, zn) && verify(secp, &g.t, &g.b, zp);
        if !ok { return Err(format!("position {l}: an ECDSA relation fails")); }
        entries.push(ent);
    }
    if !verify(secp, &ordinary, &p.pubkey, z.last().unwrap()) {
        return Err("the ordinary signature is not valid at the last digest".into());
    }
    Ok(entries)
}

/// libbitcoinconsensus 25.1 with every flag before Taproot, on a whole transaction.
#[cfg(feature = "consensus")]
pub fn consensus_check(tx: &[u8], vin: usize, spent_spk: &[u8], amount: u64) -> Result<(), String> {
    // P2SH, DERSIG, NULLDUMMY, CHECKLOCKTIMEVERIFY, CHECKSEQUENCEVERIFY, WITNESS: each flag before Taproot.
    let flags = bitcoinconsensus::VERIFY_P2SH | bitcoinconsensus::VERIFY_DERSIG | bitcoinconsensus::VERIFY_NULLDUMMY
        | bitcoinconsensus::VERIFY_CHECKLOCKTIMEVERIFY | bitcoinconsensus::VERIFY_CHECKSEQUENCEVERIFY | bitcoinconsensus::VERIFY_WITNESS;
    bitcoinconsensus::verify_with_flags(spent_spk, amount, tx, vin, flags).map_err(|e| format!("{e:?}"))
}
