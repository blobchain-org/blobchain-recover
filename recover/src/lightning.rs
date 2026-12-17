// Copyright 2026 Blobchain. Licensed under the Apache License, Version 2.0 (see LICENSE).
//! Lightning recovery from the node seed alone.
//!
//! The wallet's node is ldk-node 0.7.1, whose LDK `KeysManager` is built with `v2_remote_key_derivation`. So when the
//! peer (the Blobchain node) force-closes, the wallet's balance goes to a `to_remote` output paid to one of 1,000 static payment keys
//! that come from the seed alone: `m/8'/i'` (i = 0 to 999) under the BIP32 master of the LDK seed, where the LDK seed is
//! the secret of the BIP32 master of the 64-byte node seed (ldk-node's `builder.rs`).
//!
//! Steps:
//! 1. [`trigger_dlp_close`]: start a node from the seed with no channel state and connect to the Blobchain node. The Blobchain node sends
//!    `channel_reestablish`; the node, which knows no channel, answers with a `channel_reestablish` that shows it lost
//!    its state; the Blobchain node then force-closes and broadcasts its latest commitment (data-loss-protect).
//! 2. After that commitment confirms: [`find_to_remote`] scans the 2,000 possible scripts (anchor and static-remote-key
//!    forms) and [`sweep`] spends them to your address. The anchor form waits 1 block (`1 OP_CSV`).

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::opcodes::all::{OP_CHECKSIGVERIFY, OP_CSV};
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{Amount, CompressedPublicKey, Network, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

use crate::chain::{Chain, Utxo};

pub const STATIC_PAYMENT_KEY_COUNT: u32 = 1000;

/// The LDK seed of a 64-byte node seed: the secret of its BIP32 master (the network does not change it).
pub fn ldk_seed(node_seed: &[u8; 64]) -> [u8; 32] {
    Xpriv::new_master(Network::Bitcoin, node_seed).expect("a 64-byte seed").private_key.secret_bytes()
}

/// Static payment key `i` (0 to 999).
pub fn static_payment_key(node_seed: &[u8; 64], i: u32) -> SecretKey {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(Network::Testnet, &ldk_seed(node_seed)).expect("a 32-byte seed");
    master.derive_priv(&secp, &[ChildNumber::Hardened { index: 8 }, ChildNumber::Hardened { index: i }]).expect("hardened").private_key
}

/// The `to_remote` script of an anchor channel: `<key> OP_CHECKSIGVERIFY 1 OP_CSV`.
pub fn anchor_to_remote_script(key: &PublicKey) -> ScriptBuf {
    Builder::new().push_slice(key.serialize()).push_opcode(OP_CHECKSIGVERIFY).push_int(1).push_opcode(OP_CSV).into_script()
}

/// The form of a found output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// P2WSH of `<key> OP_CHECKSIGVERIFY 1 OP_CSV` (the wallet's channels: anchors).
    Anchor,
    /// P2WPKH (a static-remote-key channel without anchors).
    StaticRemote,
}

/// A `to_remote` output of the wallet, with the key index that spends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub utxo: Utxo,
    pub index: u32,
    pub form: Form,
}

/// Every script a force close by the peer can pay the wallet at: (script, key index, form).
pub fn possible_scripts(node_seed: &[u8; 64]) -> Vec<(ScriptBuf, u32, Form)> {
    let secp = Secp256k1::new();
    let mut v = Vec::with_capacity(2 * STATIC_PAYMENT_KEY_COUNT as usize);
    for i in 0..STATIC_PAYMENT_KEY_COUNT {
        let pk = static_payment_key(node_seed, i).public_key(&secp);
        v.push((ScriptBuf::new_p2wpkh(&CompressedPublicKey(pk).wpubkey_hash()), i, Form::StaticRemote));
        v.push((anchor_to_remote_script(&pk).to_p2wsh(), i, Form::Anchor));
    }
    v
}

/// The wallet's unspent `to_remote` outputs on the chain.
pub fn find_to_remote(node_seed: &[u8; 64], chain: &dyn Chain) -> Result<Vec<Found>, String> {
    let all = possible_scripts(node_seed);
    let scripts: Vec<ScriptBuf> = all.iter().map(|(s, _, _)| s.clone()).collect();
    let mut found = Vec::new();
    for chunk in scripts.chunks(500) {
        for u in chain.unspent(chunk)? {
            if let Some((_, i, f)) = all.iter().find(|(s, _, _)| *s == u.script_pubkey) {
                found.push(Found { utxo: u, index: *i, form: *f });
            }
        }
    }
    Ok(found)
}

/// One transaction that spends every found output to `dest`, at `sat_per_vbyte`.
pub fn sweep(node_seed: &[u8; 64], found: &[Found], dest: &ScriptBuf, sat_per_vbyte: u64) -> Result<Transaction, String> {
    if found.is_empty() {
        return Err("nothing to sweep".into());
    }
    let secp = Secp256k1::new();
    let total: u64 = found.iter().map(|f| f.utxo.value).sum();
    // vsize: 11 + per input (41 + witness/4, rounded up with a margin) + the output. Anchor witness: 1 + 1+73 + 1+37.
    let vsize: u64 = 11 + 9 + dest.len() as u64 + found.iter().map(|f| match f.form { Form::Anchor => 41 + 30, Form::StaticRemote => 41 + 27 }).sum::<u64>();
    let fee = vsize * sat_per_vbyte;
    let out = total.checked_sub(fee).filter(|v| *v >= 330).ok_or_else(|| format!("{total} sats do not cover the fee of {fee}"))?;
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: found.iter().map(|f| TxIn { previous_output: f.utxo.outpoint, script_sig: ScriptBuf::new(), sequence: match f.form { Form::Anchor => Sequence(1), Form::StaticRemote => Sequence::ENABLE_RBF_NO_LOCKTIME }, witness: Witness::new() }).collect(),
        output: vec![TxOut { value: Amount::from_sat(out), script_pubkey: dest.clone() }],
    };
    let unsigned = tx.clone();
    let mut cache = SighashCache::new(&unsigned);
    for (n, f) in found.iter().enumerate() {
        let sk = static_payment_key(node_seed, f.index);
        let pk = sk.public_key(&secp);
        let value = Amount::from_sat(f.utxo.value);
        let h = match f.form {
            Form::Anchor => cache.p2wsh_signature_hash(n, &anchor_to_remote_script(&pk), value, EcdsaSighashType::All).map_err(|e| e.to_string())?,
            Form::StaticRemote => cache.p2wpkh_signature_hash(n, &f.utxo.script_pubkey, value, EcdsaSighashType::All).map_err(|e| e.to_string())?,
        };
        let mut sig = secp.sign_ecdsa(&Message::from_digest(bitcoin::hashes::Hash::to_byte_array(h)), &sk).serialize_der().to_vec();
        sig.push(EcdsaSighashType::All as u8);
        let mut w = Witness::new();
        w.push(&sig);
        match f.form {
            Form::Anchor => w.push(anchor_to_remote_script(&pk).as_bytes()),
            Form::StaticRemote => w.push(pk.serialize()),
        }
        tx.input[n].witness = w;
    }
    Ok(tx)
}

/// Where the node reads the chain while it reconnects.
pub enum NodeChain {
    Esplora(String),
    Bitcoind { host: String, port: u16, user: String, password: String },
}

/// Start a node from the seed with no channel state (in `storage_dir`, a new empty folder), connect to the Blobchain node, and
/// keep it connected for `seconds` so that the Blobchain node sees the lost state and force-closes. Returns the node id.
pub fn trigger_dlp_close(node_seed: &[u8; 64], network: Network, chain: &NodeChain, lsp_node: &PublicKey, lsp_address: &str, storage_dir: &str, seconds: u64) -> Result<String, String> {
    use std::str::FromStr;
    let mut config = ldk_node::config::Config::default();
    config.network = network;
    config.storage_dir_path = storage_dir.to_string();
    config.listening_addresses = None;
    config.anchor_channels_config = Some(ldk_node::config::AnchorChannelsConfig { trusted_peers_no_reserve: vec![*lsp_node], ..Default::default() });
    let mut b = ldk_node::Builder::from_config(config);
    b.set_entropy_seed_bytes(*node_seed);
    match chain {
        NodeChain::Esplora(url) => {
            b.set_chain_source_esplora(url.clone(), None);
        }
        NodeChain::Bitcoind { host, port, user, password } => {
            b.set_chain_source_bitcoind_rpc(host.clone(), *port, user.clone(), password.clone());
        }
    }
    let node = b.build().map_err(|e| e.to_string())?;
    node.start().map_err(|e| e.to_string())?;
    let addr = ldk_node::lightning::ln::msgs::SocketAddress::from_str(lsp_address).map_err(|_| "the Blobchain node address".to_string())?;
    let r = node.connect(*lsp_node, addr, false).map_err(|e| e.to_string());
    let id = node.node_id().to_string();
    if r.is_ok() {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
    }
    let _ = node.stop();
    r.map(|_| id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scripts_cover_both_forms_of_every_key() {
        let seed = [7u8; 64];
        let all = possible_scripts(&seed);
        assert_eq!(all.len(), 2_000);
        assert!(all.iter().filter(|(_, _, f)| *f == Form::Anchor).all(|(s, _, _)| s.is_p2wsh()));
        assert_ne!(static_payment_key(&seed, 0), static_payment_key(&seed, 1));
        let s = anchor_to_remote_script(&static_payment_key(&seed, 0).public_key(&Secp256k1::new()));
        assert_eq!((s.len(), s.as_bytes()[34], s.as_bytes()[35], s.as_bytes()[36]), (37, 0xad, 0x51, 0xb2));
    }
}
