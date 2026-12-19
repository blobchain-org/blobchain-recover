// Copyright 2026 Blobchain. Licensed under the Apache License, Version 2.0 (see LICENSE).
//! Find and spend the PQSB savings vault's locks.
//!
//! Lock `i` is derived from two things:
//! - the vault lock seed, from the 24-word quantum vault and Lightning phrase ([`crate::phrase`]);
//! - the ordinary ECDSA key of the lock, at `m/1128352834'/2'/i'` (all hardened) of the person's bitcoin wallet, from
//!   the bitcoin wallet phrase it exports, 24 words ([`wallet_vault_key`]).
//!
//! The lock is `pqsb::Lock::derive_in(domain "blobchain/vault/1", seed, public key, layout, i as 4 big-endian bytes)`.
//! A spend has the lock coin as its only input and one output to your address; its one-time signature comes from a
//! search on the processor (`pqsb::find`): minutes on a laptop at level 80.

use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::{Network, ScriptBuf, Transaction};
use pqsb::{Consts, Layout, Lock, Spend, VAULT_DOMAIN};

use crate::chain::{Chain, Utxo};

/// Locks in a row with no history before the scan stops.
pub const GAP: u32 = 20;

/// The ECDSA key of lock `i` from the bitcoin wallet phrase (24 words): `m/1128352834'/2'/i'`.
pub fn wallet_vault_key(wallet_words: &str, i: u32) -> Result<SecretKey, String> {
    let master = Xpriv::new_master(Network::Bitcoin, &crate::onchain::bip39_seed(wallet_words)?).map_err(|e| e.to_string())?;
    let h = |x| ChildNumber::from_hardened_idx(x).map_err(|e| e.to_string());
    Ok(master.derive_priv(&Secp256k1::new(), &[h(1_128_352_834)?, h(2)?, h(i)?]).map_err(|e| e.to_string())?.private_key)
}

/// Lock `i`.
pub fn lock(lock_seed: &[u8; 32], wallet_words: &str, layout: &Layout, consts: &Consts, i: u32) -> Result<Lock, String> {
    let pk = wallet_vault_key(wallet_words, i)?.public_key(&Secp256k1::new()).serialize();
    Lock::derive_in(consts, VAULT_DOMAIN, lock_seed, &pk, layout, &i.to_be_bytes())
}

/// A lock with coins.
pub struct FoundLock {
    pub index: u32,
    pub script_pubkey: ScriptBuf,
    pub coins: Vec<Utxo>,
}

/// Scan locks 0, 1, 2, … until [`GAP`] locks in a row have no history.
pub fn find_locks(lock_seed: &[u8; 32], wallet_words: &str, layout_name: &str, chain: &dyn Chain) -> Result<Vec<FoundLock>, String> {
    let layout = Layout::parse(layout_name)?;
    let consts = Consts::new();
    let (mut i, mut empty, mut out) = (0u32, 0u32, Vec::new());
    while empty < GAP {
        let l = lock(lock_seed, wallet_words, &layout, &consts, i)?;
        let spk = ScriptBuf::from(l.spk.clone());
        if chain.has_history(&spk)? {
            empty = 0;
            let coins = chain.unspent(std::slice::from_ref(&spk))?;
            if !coins.is_empty() {
                out.push(FoundLock { index: i, script_pubkey: spk, coins });
            }
        } else {
            empty += 1;
        }
        i += 1;
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
/// Spend one lock coin to `dest` at `sat_per_vbyte`: the processor search (`threads`), then the ECDSA signature.
pub fn spend(lock_seed: &[u8; 32], wallet_words: &str, layout_name: &str, index: u32, coin: &Utxo, dest: &ScriptBuf, sat_per_vbyte: u64, threads: usize) -> Result<(Transaction, u64, f64), String> {
    use bitcoin::hashes::Hash;
    let layout = Layout::parse(layout_name)?;
    let consts = Consts::new();
    let l = lock(lock_seed, wallet_words, &layout, &consts, index)?;
    if l.spk != coin.script_pubkey.as_bytes() {
        return Err("the coin is not at this lock".into());
    }
    let fee = sat_per_vbyte * pqsb::spend_vsize(&layout, &[(0, dest.to_bytes())]);
    let amount = coin.value.checked_sub(fee).filter(|a| *a >= 330).ok_or_else(|| format!("{} sats do not cover the fee of {fee}", coin.value))?;
    let base = Spend { prev_txid_le: coin.outpoint.txid.to_byte_array(), prev_vout: coin.outpoint.vout, amount: coin.value, outputs: vec![(amount, dest.to_bytes())], sequence: 0, locktime: 0 };
    let p = pqsb::find(&l, &consts, &base, threads.max(1), None, None)?;
    let sk = wallet_vault_key(wallet_words, index)?;
    let mut sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(p.ordinary_digest(&l)), &sk).serialize_der().to_vec();
    sig.push(0x01);
    let raw = p.finish(&l, &consts, &sig)?;
    let tx: Transaction = bitcoin::consensus::deserialize(&raw).map_err(|e| e.to_string())?;
    Ok((tx, p.tries, p.seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP 39 vectors (entropy all zero), keys computed independently (pure-Python BIP 32).
    const W24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    const W12: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn the_vault_key_comes_from_the_24_word_wallet_phrase_and_12_words_are_refused() {
        let pk = |w: &str| hex::encode(wallet_vault_key(w, 0).unwrap().public_key(&Secp256k1::new()).serialize());
        assert_eq!(pk(W24), "039b4324cf9a24a1b66ec13e6de977dc72eb3a120f60bd77b151c4187d43b110a2");
        assert_eq!(pk(&format!("  {}  ", W24.to_uppercase())), pk(W24), "spacing and case do not matter");
        // A valid 12-word phrase is refused with a plain message.
        assert_eq!(wallet_vault_key(W12, 0).unwrap_err(), "The bitcoin wallet phrase has 24 words.");
        let (layout, consts) = (Layout::parse("test").unwrap(), Consts::new());
        assert!(lock(&[1; 32], W12, &layout, &consts, 0).is_err());
        assert!(lock(&[1; 32], W24, &layout, &consts, 0).is_ok());
        assert!(wallet_vault_key("abandon abandon", 0).is_err());
    }
}
