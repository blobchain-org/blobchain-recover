// Copyright 2026 Blobchain. Licensed under the Apache License, Version 2.0 (see LICENSE).
//! Find and spend the PQSB savings vault's locks.
//!
//! Lock `i` is derived from two things :
//! - the vault lock seed, from the 24-word recovery phrase ([`crate::phrase`]);
//! - the ordinary ECDSA key of the lock, at `m/1128352834'/2'/i'` (all hardened) of the person's Turnkey wallet, whose
//!   12-word phrase Turnkey exports ([`turnkey_vault_key`]).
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

/// The ECDSA key of lock `i` from the 12-word Turnkey phrase: `m/1128352834'/2'/i'`.
pub fn turnkey_vault_key(turnkey_words: &str, i: u32) -> Result<SecretKey, String> {
    let norm = turnkey_words.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let m = bip39::Mnemonic::parse_normalized(&norm).map_err(|e| format!("the Turnkey phrase is not valid: {e}"))?;
    let master = Xpriv::new_master(Network::Bitcoin, &m.to_seed("")).map_err(|e| e.to_string())?;
    let h = |x| ChildNumber::from_hardened_idx(x).map_err(|e| e.to_string());
    Ok(master.derive_priv(&Secp256k1::new(), &[h(1_128_352_834)?, h(2)?, h(i)?]).map_err(|e| e.to_string())?.private_key)
}

/// Lock `i`.
pub fn lock(lock_seed: &[u8; 32], turnkey_words: &str, layout: &Layout, consts: &Consts, i: u32) -> Result<Lock, String> {
    let pk = turnkey_vault_key(turnkey_words, i)?.public_key(&Secp256k1::new()).serialize();
    Lock::derive_in(consts, VAULT_DOMAIN, lock_seed, &pk, layout, &i.to_be_bytes())
}

/// A lock with coins.
pub struct FoundLock {
    pub index: u32,
    pub script_pubkey: ScriptBuf,
    pub coins: Vec<Utxo>,
}

/// Scan locks 0, 1, 2, … until [`GAP`] locks in a row have no history.
pub fn find_locks(lock_seed: &[u8; 32], turnkey_words: &str, layout_name: &str, chain: &dyn Chain) -> Result<Vec<FoundLock>, String> {
    let layout = Layout::parse(layout_name)?;
    let consts = Consts::new();
    let (mut i, mut empty, mut out) = (0u32, 0u32, Vec::new());
    while empty < GAP {
        let l = lock(lock_seed, turnkey_words, &layout, &consts, i)?;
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
pub fn spend(lock_seed: &[u8; 32], turnkey_words: &str, layout_name: &str, index: u32, coin: &Utxo, dest: &ScriptBuf, sat_per_vbyte: u64, threads: usize) -> Result<(Transaction, u64, f64), String> {
    use bitcoin::hashes::Hash;
    let layout = Layout::parse(layout_name)?;
    let consts = Consts::new();
    let l = lock(lock_seed, turnkey_words, &layout, &consts, index)?;
    if l.spk != coin.script_pubkey.as_bytes() {
        return Err("the coin is not at this lock".into());
    }
    let fee = sat_per_vbyte * pqsb::spend_vsize(&layout, &[(0, dest.to_bytes())]);
    let amount = coin.value.checked_sub(fee).filter(|a| *a >= 330).ok_or_else(|| format!("{} sats do not cover the fee of {fee}", coin.value))?;
    let base = Spend { prev_txid_le: coin.outpoint.txid.to_byte_array(), prev_vout: coin.outpoint.vout, amount: coin.value, outputs: vec![(amount, dest.to_bytes())], sequence: 0, locktime: 0 };
    let p = pqsb::find(&l, &consts, &base, threads.max(1), None, None)?;
    let sk = turnkey_vault_key(turnkey_words, index)?;
    let mut sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(p.ordinary_digest(&l)), &sk).serialize_der().to_vec();
    sig.push(0x01);
    let raw = p.finish(&l, &consts, &sig)?;
    let tx: Transaction = bitcoin::consensus::deserialize(&raw).map_err(|e| e.to_string())?;
    Ok((tx, p.tries, p.seconds))
}
