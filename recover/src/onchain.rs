// Copyright 2026 Blobchain. Licensed under the Apache License, Version 2.0 (see LICENSE).
//! List the BIP84 (native SegWit, `bc1q…`) coins of a seed: `m/84'/coin'/0'/chain/i`, chain 0 (receive) and 1
//! (change), until [`GAP`] addresses in a row have no history. Any standard wallet (Sparrow, Electrum, BlueWallet) can
//! restore the same coins from the same words.
//!
//! Two seeds hold the wallet's on-chain coins: the bitcoin wallet phrase (12 or 24 words, the everyday bitcoin wallet),
//! and the node seed of the quantum vault and Lightning phrase (the phone's Lightning wallet, where a channel close
//! lands).

use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{CompressedPublicKey, Network, ScriptBuf};

use crate::chain::{Chain, Utxo};

pub const GAP: u32 = 20;

/// The BIP84 script at `chain/i` of a BIP32 seed (64 bytes, or a BIP39 seed).
pub fn bip84_script(seed: &[u8], network: Network, chain: u32, i: u32) -> Result<ScriptBuf, String> {
    let secp = Secp256k1::new();
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    let path = [ChildNumber::Hardened { index: 84 }, ChildNumber::Hardened { index: coin }, ChildNumber::Hardened { index: 0 }, ChildNumber::Normal { index: chain }, ChildNumber::Normal { index: i }];
    let k = Xpriv::new_master(network, seed).and_then(|m| m.derive_priv(&secp, &path)).map_err(|e| e.to_string())?;
    Ok(ScriptBuf::new_p2wpkh(&CompressedPublicKey(k.private_key.public_key(&secp)).wpubkey_hash()))
}

/// The seed of a bitcoin wallet phrase: BIP 39, 12 or 24 words (15, 18 and 21 are taken too), no passphrase.
pub fn bip39_seed(words: &str) -> Result<[u8; 64], String> {
    let norm = words.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let m = bip39::Mnemonic::parse_normalized(&norm).map_err(|e| format!("the bitcoin wallet phrase is not valid: {e}"))?;
    Ok(m.to_seed(""))
}


/// The coins of a seed, with their paths.
pub fn coins(seed: &[u8], network: Network, chain: &dyn Chain) -> Result<Vec<(String, Utxo)>, String> {
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    let mut out = Vec::new();
    for c in 0..2u32 {
        let (mut i, mut empty) = (0u32, 0u32);
        while empty < GAP {
            let s = bip84_script(seed, network, c, i)?;
            if chain.has_history(&s)? {
                empty = 0;
                for u in chain.unspent(std::slice::from_ref(&s))? {
                    out.push((format!("m/84'/{coin}'/0'/{c}/{i}"), u));
                }
            } else {
                empty += 1;
            }
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip84_addresses_come_from_a_12_or_24_word_phrase() {
        let w24 = format!("{}art", "abandon ".repeat(23));
        let w12 = format!("{}about", "abandon ".repeat(11));
        let script = |w: &str| hex::encode(bip84_script(&bip39_seed(w).unwrap(), Network::Bitcoin, 0, 0).unwrap().as_bytes());
        // 24 words: computed independently (pure-Python BIP 32); 12 words: the BIP 84 test vector bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu.
        assert_eq!(script(&w24), "001416d630413cea75fd5ad88433cd815ae5ba1ba645");
        assert_eq!(script(&w12), "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2");
        assert!(bip39_seed("abandon abandon abandon").is_err());
    }
}
