// Copyright 2026 Blobchain. Licensed under the Apache License, Version 2.0 (see LICENSE).
//! Chain backends: any Esplora server (mempool.space, blockstream.info, your own), or your own bitcoind.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use serde_json::{json, Value};
use std::str::FromStr;

/// An unspent output at a script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub value: u64,
    pub script_pubkey: ScriptBuf,
}

pub trait Chain {
    /// The unspent, confirmed outputs at these scripts.
    fn unspent(&self, scripts: &[ScriptBuf]) -> Result<Vec<Utxo>, String>;
    /// Whether a script ever received a coin (for the gap limit). The default looks at unspent outputs only.
    fn has_history(&self, script: &ScriptBuf) -> Result<bool, String> {
        Ok(!self.unspent(std::slice::from_ref(script))?.is_empty())
    }
    fn broadcast(&self, tx: &Transaction) -> Result<Txid, String>;
}

/// The Esplora script hash: SHA-256 of the script, reversed, hex.
pub fn scripthash(script: &ScriptBuf) -> String {
    let mut h = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    h.reverse();
    hex::encode(h)
}

/// An Esplora HTTP API, for example `https://mempool.space/api` or `https://blockstream.info/api`.
pub struct Esplora {
    pub base: String,
}

impl Esplora {
    fn get(&self, path: &str) -> Result<Value, String> {
        ureq::get(&format!("{}{path}", self.base.trim_end_matches('/'))).call().map_err(|e| e.to_string())?.into_json().map_err(|e| e.to_string())
    }
}

impl Chain for Esplora {
    fn unspent(&self, scripts: &[ScriptBuf]) -> Result<Vec<Utxo>, String> {
        let mut out = Vec::new();
        for s in scripts {
            for u in self.get(&format!("/scripthash/{}/utxo", scripthash(s)))?.as_array().cloned().unwrap_or_default() {
                if u["status"]["confirmed"] != true {
                    continue;
                }
                let (Some(txid), Some(vout), Some(value)) = (u["txid"].as_str().and_then(|t| Txid::from_str(t).ok()), u["vout"].as_u64(), u["value"].as_u64()) else { continue };
                out.push(Utxo { outpoint: OutPoint { txid, vout: vout as u32 }, value, script_pubkey: s.clone() });
            }
        }
        Ok(out)
    }
    fn has_history(&self, script: &ScriptBuf) -> Result<bool, String> {
        Ok(self.get(&format!("/scripthash/{}/txs", scripthash(script)))?.as_array().is_some_and(|a| !a.is_empty()))
    }
    fn broadcast(&self, tx: &Transaction) -> Result<Txid, String> {
        let t = ureq::post(&format!("{}/tx", self.base.trim_end_matches('/')))
            .send_string(&bitcoin::consensus::encode::serialize_hex(tx))
            .map_err(|e| e.to_string())?
            .into_string()
            .map_err(|e| e.to_string())?;
        Txid::from_str(t.trim()).map_err(|_| format!("the server answered {t}"))
    }
}

/// Your own bitcoind (RPC). `scantxoutset` reads the UTXO set; no wallet or index is needed.
pub struct Bitcoind {
    pub url: String,
    pub user: String,
    pub password: String,
}

impl Bitcoind {
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        use bitcoin::base64::Engine as _;
        let auth = bitcoin::base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", self.user, self.password));
        let r: Value = ureq::post(&self.url)
            .set("Authorization", &format!("Basic {auth}"))
            .send_json(json!({"jsonrpc": "1.0", "id": "recover", "method": method, "params": params}))
            .map_err(|e| e.to_string())?
            .into_json()
            .map_err(|e| e.to_string())?;
        if !r["error"].is_null() {
            return Err(r["error"].to_string());
        }
        Ok(r["result"].clone())
    }
}

impl Chain for Bitcoind {
    fn unspent(&self, scripts: &[ScriptBuf]) -> Result<Vec<Utxo>, String> {
        if scripts.is_empty() {
            return Ok(vec![]);
        }
        let descs: Vec<String> = scripts.iter().map(|s| format!("raw({})", hex::encode(s.as_bytes()))).collect();
        let r = self.call("scantxoutset", json!(["start", descs]))?;
        let mut out = Vec::new();
        for u in r["unspents"].as_array().cloned().unwrap_or_default() {
            let (Some(txid), Some(vout), Some(amount), Some(spk)) = (u["txid"].as_str().and_then(|t| Txid::from_str(t).ok()), u["vout"].as_u64(), u["amount"].as_f64(), u["scriptPubKey"].as_str()) else { continue };
            out.push(Utxo { outpoint: OutPoint { txid, vout: vout as u32 }, value: (amount * 1e8).round() as u64, script_pubkey: ScriptBuf::from(hex::decode(spk).unwrap_or_default()) });
        }
        Ok(out)
    }
    fn broadcast(&self, tx: &Transaction) -> Result<Txid, String> {
        let t = self.call("sendrawtransaction", json!([bitcoin::consensus::encode::serialize_hex(tx)]))?;
        Txid::from_str(t.as_str().unwrap_or_default()).map_err(|e| e.to_string())
    }
}
