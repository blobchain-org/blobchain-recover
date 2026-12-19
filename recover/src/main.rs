// Copyright 2026 Blobchain. Licensed under the Apache License, Version 2.0 (see LICENSE).
//! `blobchain-recover`: see the README at the top of the repository.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::str::FromStr;

use bitcoin::{Address, Network, ScriptBuf};
use blobchain_recover::chain::{Bitcoind, Chain, Esplora};
use blobchain_recover::{lightning, onchain, phrase, vault};

const HELP: &str = "blobchain-recover: recover a Blobchain wallet without Blobchain.

USAGE
  blobchain-recover <command> [options]

COMMANDS
  pq-key      Print your post-quantum (ML-DSA-87) public key (from the quantum vault and Lightning phrase).
  onchain     List the on-chain coins (BIP84) of the phone's Lightning wallet and, with --wallet-file, of your bitcoin wallet.
  vault       Find the savings vault's locks and send them to --to.
  lightning   Ask the Blobchain node to close the channel, then send your channel balance to --to.

OPTIONS
  --phrase-file FILE    The quantum vault and Lightning phrase, 24 words (or - to type it in).
  --wallet-file FILE    The bitcoin wallet phrase, 12 or 24 words: the words your bitcoin wallet exported (vault,
                        onchain).
  --network NAME        bitcoin (default), signet, testnet or regtest.
  --esplora URL         An Esplora server (default on bitcoin: https://mempool.space/api).
  --bitcoind URL        Your own bitcoind instead (http://HOST:PORT), with --rpc-user and --rpc-password.
  --to ADDRESS          Where to send the recovered bitcoin (an address of your own wallet).
  --fee-rate N          Network fee in sat/vB (default 5).
  --dry-run             Build and show the transaction, do not send it.
  --layout NAME         Vault lock layout (default 80).
  --threads N           Processor threads for the vault search (default: all).
  --node ID@HOST:PORT   The Blobchain Lightning node: its node id and address (lightning).
  --wait SECONDS        How long to stay connected to the Blobchain node (lightning, default 60).
  --sweep-only          Lightning: do not reconnect; only find the closed channel's balance and send it.
";

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

fn read_words(path: Option<&String>, what: &str) -> String {
    match path.map(String::as_str) {
        Some("-") | None => {
            eprint!("Type the {what}, then press Enter: ");
            let _ = std::io::stderr().flush();
            let mut s = String::new();
            std::io::stdin().lock().read_line(&mut s).unwrap_or_default();
            s
        }
        Some(p) => std::fs::read_to_string(p).unwrap_or_else(|e| die(&format!("cannot read {p}: {e}"))),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().cloned() else {
        print!("{HELP}");
        return;
    };
    let mut opt: HashMap<String, String> = HashMap::new();
    let mut i = 1;
    while i < args.len() {
        let k = args[i].trim_start_matches("--").to_string();
        if ["dry-run", "sweep-only", "help"].contains(&k.as_str()) {
            opt.insert(k, "1".into());
            i += 1;
        } else {
            let v = args.get(i + 1).cloned().unwrap_or_else(|| die(&format!("--{k} needs a value")));
            opt.insert(k, v);
            i += 2;
        }
    }
    if opt.contains_key("help") {
        print!("{HELP}");
        return;
    }
    let network = match opt.get("network").map(String::as_str).unwrap_or("bitcoin") {
        "bitcoin" | "mainnet" => Network::Bitcoin,
        "signet" => Network::Signet,
        "testnet" => Network::Testnet,
        "regtest" => Network::Regtest,
        n => die(&format!("unknown network {n}")),
    };
    let rpc_user = opt.get("rpc-user").cloned().unwrap_or_default();
    let rpc_password = opt.get("rpc-password").cloned().unwrap_or_default();
    let chain: Box<dyn Chain> = match (opt.get("esplora"), opt.get("bitcoind")) {
        (_, Some(url)) => Box::new(Bitcoind { url: url.clone(), user: rpc_user.clone(), password: rpc_password.clone() }),
        (Some(url), None) => Box::new(Esplora { base: url.clone() }),
        (None, None) if network == Network::Bitcoin => Box::new(Esplora { base: "https://mempool.space/api".into() }),
        (None, None) => die("give --esplora URL or --bitcoind URL for this network"),
    };
    let dest = || -> ScriptBuf {
        let a = opt.get("to").unwrap_or_else(|| die("give --to ADDRESS"));
        Address::from_str(a).ok().and_then(|a| a.require_network(network).ok()).unwrap_or_else(|| die("--to is not an address of this network")).script_pubkey()
    };
    let fee_rate: u64 = opt.get("fee-rate").map(|f| f.parse().unwrap_or_else(|_| die("--fee-rate is a number"))).unwrap_or(5);
    let dry = opt.contains_key("dry-run");
    let send = |tx: &bitcoin::Transaction| {
        let hex = bitcoin::consensus::encode::serialize_hex(tx);
        if dry {
            println!("transaction (not sent): {hex}");
        } else {
            match chain.broadcast(tx) {
                Ok(t) => println!("sent: {t}"),
                Err(e) => die(&format!("the network refused the transaction: {e}\n{hex}")),
            }
        }
    };
    let keys = || phrase::keys_from_phrase(&read_words(opt.get("phrase-file"), "quantum vault and Lightning phrase (24 words)")).unwrap_or_else(|e| die(&e));
    let wallet_file = opt.get("wallet-file").cloned();

    match cmd.as_str() {
        "pq-key" => {
            let k = keys();
            let pk = phrase::pq_public_key(&k.pq_seed);
            println!("ML-DSA-87 public key: {}", hex::encode(&pk));
            println!("pq_account (SHA-384): {}", phrase::pq_account(&pk));
        }
        "onchain" => {
            let k = keys();
            let mut seeds: Vec<(&str, Vec<u8>)> = vec![("Lightning wallet (from the quantum vault and Lightning phrase)", k.node_seed.to_vec())];
            if let Some(f) = &wallet_file {
                seeds.push(("Bitcoin wallet (the bitcoin wallet phrase)", onchain::bip39_seed(&read_words(Some(f), "bitcoin wallet phrase (12 or 24 words)")).unwrap_or_else(|e| die(&e)).to_vec()));
            }
            let mut total = 0u64;
            for (name, seed) in seeds {
                println!("{name}:");
                for (path, u) in onchain::coins(&seed, network, chain.as_ref()).unwrap_or_else(|e| die(&e)) {
                    println!("  {path}  {}  {} sats", u.outpoint, u.value);
                    total += u.value;
                }
            }
            println!("total: {total} sats");
        }
        "vault" => {
            let k = keys();
            let tk = read_words(wallet_file.as_ref(), "bitcoin wallet phrase (12 or 24 words)");
            let layout = opt.get("layout").cloned().unwrap_or_else(|| "80".into());
            let threads = opt.get("threads").and_then(|t| t.parse().ok()).unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
            let to = dest();
            let found = vault::find_locks(&k.vault_lock_seed, &tk, &layout, chain.as_ref()).unwrap_or_else(|e| die(&e));
            if found.is_empty() {
                println!("no vault lock with coins was found");
            }
            for l in found {
                for c in &l.coins {
                    println!("lock {}: {} sats at {}; searching (this can take minutes)...", l.index, c.value, c.outpoint);
                    let (tx, tries, secs) = vault::spend(&k.vault_lock_seed, &tk, &layout, l.index, c, &to, fee_rate, threads).unwrap_or_else(|e| die(&e));
                    println!("  found after {tries} tries in {secs:.0} s");
                    send(&tx);
                }
            }
        }
        "lightning" => {
            let k = keys();
            let to = dest();
            if !opt.contains_key("sweep-only") {
                let peer = opt.get("node").unwrap_or_else(|| die("give --node NODEID@HOST:PORT"));
                let (id, addr) = peer.split_once('@').unwrap_or_else(|| die("--node is NODEID@HOST:PORT"));
                let lsp_node = bitcoin::secp256k1::PublicKey::from_str(id).unwrap_or_else(|_| die("--node: the node id is not valid"));
                let node_chain = match (opt.get("esplora"), opt.get("bitcoind")) {
                    (_, Some(url)) => {
                        let hp = url.trim_start_matches("http://").trim_end_matches('/');
                        let (h, p) = hp.rsplit_once(':').unwrap_or_else(|| die("--bitcoind is http://HOST:PORT"));
                        lightning::NodeChain::Bitcoind { host: h.into(), port: p.parse().unwrap_or_else(|_| die("--bitcoind port")), user: rpc_user.clone(), password: rpc_password.clone() }
                    }
                    (Some(u), None) => lightning::NodeChain::Esplora(u.clone()),
                    (None, None) => lightning::NodeChain::Esplora("https://mempool.space/api".into()),
                };
                let dir = std::env::temp_dir().join(format!("blobchain-recover-{}", std::process::id()));
                let wait = opt.get("wait").and_then(|w| w.parse().ok()).unwrap_or(60);
                println!("connecting to the Blobchain node as the recovered node, for {wait} s...");
                let id = lightning::trigger_dlp_close(&k.node_seed, network, &node_chain, &lsp_node, addr, dir.to_str().unwrap_or("."), wait).unwrap_or_else(|e| die(&e));
                let _ = std::fs::remove_dir_all(dir);
                println!("node {id}: the Blobchain node should now close the channel. After its close confirms, run this again with --sweep-only.");
            }
            let found = lightning::find_to_remote(&k.node_seed, chain.as_ref()).unwrap_or_else(|e| die(&e));
            if found.is_empty() {
                println!("no channel balance found on the chain yet");
                return;
            }
            for f in &found {
                println!("found {} sats at {}", f.utxo.value, f.utxo.outpoint);
            }
            send(&lightning::sweep(&k.node_seed, &found, &to, fee_rate).unwrap_or_else(|e| die(&e)));
        }
        _ => print!("{HELP}"),
    }
}
