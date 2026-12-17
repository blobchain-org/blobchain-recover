//! PQSB-segwit for Bitcoin: a P2WSH output whose one spend needs a hash-based one-time signature and an ordinary ECDSA
//! signature ("Practical Quantum Safe Bitcoin. Introspection Signatures", Espresso Systems, December 2026).
//!
//! # Which construction
//!
//! The 79-commitment lock (9 positions, 4 pins; levels 80 and 88) and the 110-commitment lock (8 positions, 4 pins;
//! level 91) of the paper of 2026-12-04 (SHA-256 `f2afb45f…a607a`), Table 1, p. 28, and Appendix C, p. 43-44. The
//! authors spent both on mainnet: `fa160ab0…57b4` (79 commitments, 88 bits, block 978,542) and `d3bbe667…5840`
//! (110 commitments, 91 bits, block 978,653). The paper of 2026-12-07 replaced them with a 113-commitment lock that
//! has run on regtest only; this crate does not build that lock.
//!
//! # Provenance and license
//!
//! MIT (`LICENSE`). The construction derives from the PQSB work of Espresso Systems (paper and repository, MIT since
//! 2026-12-07, commit `ef9130a`); their copyright notice is kept in `LICENSE` beside ours, and `LICENSE-ESPRESSO-MIT`
//! names the source of the mainnet spends under `tests/data`, which come from that repository and from the chain.
//!
//! # Use
//!
//! 1. Derive a lock: [`Lock::derive_in`] with a domain, a 32-byte seed, the ordinary public key and a [`Layout`].
//! 2. Pay to [`Lock::spk`] (P2WSH).
//! 3. Build the [`Spend`]: the lock as the only input, any outputs, a fee fixed now.
//! 4. [`find`] searches for the nonce and the openings on the processor.
//! 5. Sign [`Prepared::ordinary_digest`] with the ordinary key (ECDSA, low S, hash type ALL).
//! 6. [`Prepared::finish`] checks that signature, builds the witness and checks the whole spend.
//!
//! **Sign one transaction for each lock.** A second, different transaction shows more openings.

pub mod lock;
pub mod num;
pub mod search;
pub mod verify;

use std::sync::atomic::AtomicBool;
use std::time::Duration;

use bitcoin::hashes::{sha256d, Hash};

pub use lock::{Consts, Layout, Lock, Solution, Spend};

/// The domain tag of the Blobchain savings vault.
pub const VAULT_DOMAIN: &[u8] = b"blobchain/vault/1";
/// The domain tag of the Caliber root lock.
pub const ROOTLOCK_DOMAIN: &[u8] = b"caliber/rootlock/1";

/// A solved spend: the nonce and the openings. Nothing in it is signed yet.
#[derive(Clone, Debug)]
pub struct Prepared {
    pub spend: Spend,
    pub solution: Solution,
    pub index: u64,
    pub tries: u64,
    pub seconds: f64,
}

/// Search for the nonce of `base` (its sequence and locktime are replaced). The lock must come from
/// [`Lock::derive_in`], because the start point comes from its key. Deterministic: the same lock and transaction give
/// the same nonce. `threads`: processor threads. `cancel`: set it to stop. `stop_after`: give up after this time.
pub fn find(lock: &Lock, k: &Consts, base: &Spend, threads: usize, cancel: Option<&AtomicBool>, stop_after: Option<Duration>) -> Result<Prepared, String> {
    find_with_checkpoint(lock, k, base, threads, cancel, stop_after, &mut |_| {})
}

/// [`find`], with the search's checkpoint (the tries done, about every 20 s) passed to `checkpoint`: the wallet's
/// progress line.
pub fn find_with_checkpoint(lock: &Lock, k: &Consts, base: &Spend, threads: usize, cancel: Option<&AtomicBool>, stop_after: Option<Duration>, checkpoint: &mut dyn FnMut(u64)) -> Result<Prepared, String> {
    let key = lock.key.ok_or("the lock has no key: derive it with Lock::derive_in")?;
    if base.fee().is_none() { return Err("the outputs are larger than the spent amount".into()); }
    let start = search::start_point_in(&lock.domain, &key, base);
    let out = search::search_cancellable(lock, base, start, 0, threads, stop_after, false, k, checkpoint, cancel);
    let f = out.found.ok_or_else(|| format!("no solution after {} tries in {:.1} s (stopped)", out.tries, out.seconds))?;
    let mut spend = base.clone();
    spend.sequence = f.sequence;
    spend.locktime = f.locktime;
    Ok(Prepared { spend, solution: f.solution, index: f.index, tries: out.tries, seconds: out.seconds })
}

/// [`find`] on a GPU (or any [`search::Proposer`]): the processor tests each proposed nonce in full, and the GPU check
/// compares the proposer with the processor before the first job and each 10 minutes. A proposer that fails (or stops
/// because the person cancelled) ends the search with its reason.
pub fn find_with_proposer(lock: &Lock, k: &Consts, base: &Spend, threads: usize, checkpoint: &mut dyn FnMut(u64), gpu: &mut dyn search::Proposer) -> Result<Prepared, String> {
    let key = lock.key.ok_or("the lock has no key: derive it with Lock::derive_in")?;
    if base.fee().is_none() { return Err("the outputs are larger than the spent amount".into()); }
    let start = search::start_point_in(&lock.domain, &key, base);
    let (out, _) = search::search_gpu(lock, base, start, 0, None, false, false, threads, k, checkpoint, gpu).map_err(|f| f.reason)?;
    let f = out.found.ok_or_else(|| format!("no solution after {} tries in {:.1} s (stopped)", out.tries, out.seconds))?;
    let mut spend = base.clone();
    spend.sequence = f.sequence;
    spend.locktime = f.locktime;
    Ok(Prepared { spend, solution: f.solution, index: f.index, tries: out.tries, seconds: out.seconds })
}

impl Prepared {
    /// The digest that the ordinary key signs: BIP 143, hash type ALL, with the 37-byte tail as the script code.
    pub fn ordinary_digest(&self, lock: &Lock) -> [u8; 32] { self.spend.digest(lock.tail()) }

    /// The txid. The witness does not change it, so it is known before the ordinary signature.
    pub fn txid(&self) -> bitcoin::Txid { bitcoin::Txid::from_byte_array(sha256d::Hash::hash(&self.spend.serialize(None)).to_byte_array()) }

    /// Check the ordinary signature (DER and the hash-type byte 0x01), build the witness, check the whole spend, and
    /// return the signed transaction.
    pub fn finish(&self, lock: &Lock, k: &Consts, ordinary_sig: &[u8]) -> Result<Vec<u8>, String> {
        lock.check_ordinary_sig(&k.secp, &self.spend, ordinary_sig)?;
        let w = lock.witness(k, &self.spend, &self.solution, ordinary_sig)?;
        verify::check_spend(&k.secp, &self.spend, &w)?;
        Ok(self.spend.serialize(Some(&w)))
    }
}

/// The virtual size of a spend of this layout with the given outputs: from the measured weights, the witness items
/// at their exact lengths (the openings and the keys have fixed sizes, the index number at most 2 bytes).
pub fn spend_vsize(layout: &Layout, outputs: &[(u64, Vec<u8>)]) -> u64 {
    let h = layout.h() as u64;
    let c = layout.c as u64;
    let script = (layout.n as u64) * 21 + 200 + 37 + 15 * h; // upper bound of the script length
    let d: u64 = layout.d.iter().map(|&x| x as u64).sum();
    // items: ordinary sig 72, per position T(D) + A(33) + opening(<=60) + B(33) + index(<=2), each with a length byte
    let items = 1 + 72 + h * (5 + 33 + 60 + 33 + 2) + d + c * 33 + 3 + script;
    let witness = 2 + 3 + items; // marker+flag, count
    let outs: u64 = outputs.iter().map(|o| 8 + 1 + o.1.len() as u64).sum();
    let base = 4 + 1 + 41 + 1 + outs + 4;
    (base * 4 + witness).div_ceil(4)
}
