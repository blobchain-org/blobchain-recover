//! A lock on a real node: Bitcoin Core 30.2 in a private regtest container with no network. Fund a lock, spend it to a
//! P2WPKH output and a fresh lock, check `testmempoolaccept` under the default relay policy, mine, then spend the
//! fresh lock. A copy with one changed output and the old openings is refused.
//!
//! Run: `cargo test -p pqsb --release --test regtest -- --ignored --nocapture`
//! Level 80 instead of the test level: `PQSB_REGTEST_LEVEL=80` (a real search: minutes to hours on a processor).
//! Other image: `PQSB_NODE_IMAGE=<a Bitcoin Core image>`.

use std::process::Command;

use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, SecretKey};
use bitcoin::Transaction;
use pqsb::{find, Consts, Layout, Lock, Spend, VAULT_DOMAIN};
use serde_json::Value;

const NAME: &str = "pqsb-regtest";

struct Node;
impl Node {
    fn start(image: &str) -> Node {
        let _ = Command::new("docker").args(["rm", "-f", NAME]).output();
        let o = Command::new("docker")
            .args(["run", "-d", "--name", NAME, "--network", "none", "--tmpfs", "/data", "--entrypoint", "bitcoind", image])
            .args(["-regtest", "-datadir=/data", "-server", "-listen=0", "-dnsseed=0", "-fallbackfee=0.0002", "-printtoconsole=0", "-txindex=1"])
            .output()
            .expect("docker");
        assert!(o.status.success(), "docker run: {}", String::from_utf8_lossy(&o.stderr));
        for _ in 0..100 {
            if Command::new("docker").args(["exec", NAME, "bitcoin-cli", "-regtest", "-datadir=/data", "getblockchaininfo"]).output().map(|o| o.status.success()).unwrap_or(false) {
                return Node;
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        panic!("bitcoind did not start");
    }
    fn cli(&self, args: &[&str]) -> Result<String, String> {
        let o = Command::new("docker").args(["exec", NAME, "bitcoin-cli", "-regtest", "-datadir=/data"]).args(args).output().unwrap();
        if o.status.success() { Ok(String::from_utf8_lossy(&o.stdout).trim().to_string()) } else { Err(String::from_utf8_lossy(&o.stderr).trim().to_string()) }
    }
    fn json(&self, args: &[&str]) -> Value { serde_json::from_str(&self.cli(args).unwrap()).unwrap() }
}
impl Drop for Node {
    fn drop(&mut self) { let _ = Command::new("docker").args(["rm", "-f", NAME]).output(); }
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

fn sign(k: &Consts, sk: &SecretKey, z: [u8; 32]) -> Vec<u8> {
    let mut s = k.secp.sign_ecdsa(&Message::from_digest(z), sk).serialize_der().to_vec();
    s.push(0x01);
    s
}

/// The address of a P2WSH script on regtest.
fn addr(spk: &[u8]) -> String {
    bitcoin::Address::from_script(bitcoin::Script::from_bytes(spk), bitcoin::Network::Regtest).unwrap().to_string()
}

/// Accept-or-refuse under the default policy: (allowed, reason).
fn accept(node: &Node, raw: &[u8]) -> (bool, String) {
    let v = node.json(&["testmempoolaccept", &format!("[\"{}\"]", hex(raw))]);
    (v[0]["allowed"].as_bool().unwrap_or(false), v[0]["reject-reason"].as_str().unwrap_or("").to_string())
}

#[test]
#[ignore]
fn fund_spend_with_remainder_and_spend_again() {
    let image = std::env::var("PQSB_NODE_IMAGE").unwrap_or_else(|_| "registry.gitlab.com/hashbeam/docker/bitcoind:30.2".into());
    let level = std::env::var("PQSB_REGTEST_LEVEL").unwrap_or_else(|_| "test".into());
    let node = Node::start(&image);
    node.cli(&["createwallet", "w"]).unwrap();
    let miner = node.cli(&["getnewaddress"]).unwrap();
    node.cli(&["generatetoaddress", "101", &miner]).unwrap();

    let k = Consts::new();
    let layout = Layout::parse(&level).unwrap();
    let seed = [0x42u8; 32];
    let keys: Vec<SecretKey> = (1..=2u8).map(|i| SecretKey::from_slice(&[i; 32]).unwrap()).collect();
    let pk = |i: usize| keys[i].public_key(&k.secp).serialize();
    let lock0 = Lock::derive_in(&k, VAULT_DOMAIN, &seed, &pk(0), &layout, &0u32.to_be_bytes()).unwrap();
    let lock1 = Lock::derive_in(&k, VAULT_DOMAIN, &seed, &pk(1), &layout, &1u32.to_be_bytes()).unwrap();

    // deposit
    let txid = node.cli(&["sendtoaddress", &addr(&lock0.spk), "0.01"]).unwrap();
    node.cli(&["generatetoaddress", "1", &miner]).unwrap();
    let ftx: Transaction = deserialize(&unhex(&node.cli(&["getrawtransaction", &txid]).unwrap())).unwrap();
    let vout = ftx.output.iter().position(|o| o.script_pubkey.as_bytes() == lock0.spk.as_slice()).unwrap() as u32;
    let amount = ftx.output[vout as usize].value.to_sat();

    // withdraw 300,000 sats to a P2WPKH address of the wallet, the rest to lock 1, at 2 sat/vB
    let dest = node.json(&["getaddressinfo", &node.cli(&["getnewaddress", "", "bech32"]).unwrap()]);
    let dest_spk = unhex(dest["scriptPubKey"].as_str().unwrap());
    let mut outputs = vec![(300_000u64, dest_spk.clone()), (0u64, lock1.spk.clone())];
    let fee = 2 * pqsb::spend_vsize(&layout, &outputs);
    outputs[1].0 = amount - 300_000 - fee;
    let base = Spend { prev_txid_le: ftx.compute_txid().to_byte_array(), prev_vout: vout, amount, outputs, sequence: 0, locktime: 0 };
    let p = find(&lock0, &k, &base, std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1), None, None).unwrap();
    eprintln!("level {level}: search {} tries in {:.1} s", p.tries, p.seconds);
    let raw = p.finish(&lock0, &k, &sign(&k, &keys[0], p.ordinary_digest(&lock0))).unwrap();
    let real = deserialize::<Transaction>(&raw).unwrap();
    eprintln!("spend: {} vB, {} witness items, script {} bytes", real.vsize(), real.input[0].witness.len(), lock0.script.len());
    let (ok, why) = accept(&node, &raw);
    assert!(ok, "testmempoolaccept refused the spend: {why}");

    // the quantum case: other outputs, the same openings, a new valid ordinary signature
    let mut forged = p.spend.clone();
    forged.outputs[0].0 -= 1_000;
    let w_old: Vec<Vec<u8>> = real.input[0].witness.to_vec();
    let mut w = w_old.clone();
    w[0] = sign(&k, &keys[0], forged.digest(lock0.tail()));
    let (ok, why) = accept(&node, &forged.serialize(Some(&w)));
    assert!(!ok, "a changed copy with the old openings was accepted");
    eprintln!("changed copy refused: {why}");

    let sent = node.cli(&["sendrawtransaction", &hex(&raw)]).unwrap();
    node.cli(&["generatetoaddress", "1", &miner]).unwrap();
    let conf = node.json(&["getrawtransaction", &sent, "true"]);
    assert!(conf["confirmations"].as_u64().unwrap_or(0) >= 1);
    eprintln!("mined: {sent}");

    // spend the remainder lock (lock 1) in full to the wallet
    let amount1 = p.spend.outputs[1].0;
    let mut outputs = vec![(0u64, dest_spk)];
    let fee = 2 * pqsb::spend_vsize(&layout, &outputs);
    outputs[0].0 = amount1 - fee;
    let base = Spend { prev_txid_le: p.txid().to_byte_array(), prev_vout: 1, amount: amount1, outputs, sequence: 0, locktime: 0 };
    let p2 = find(&lock1, &k, &base, std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1), None, None).unwrap();
    eprintln!("level {level}: second search {} tries in {:.1} s", p2.tries, p2.seconds);
    let raw2 = p2.finish(&lock1, &k, &sign(&k, &keys[1], p2.ordinary_digest(&lock1))).unwrap();
    let (ok, why) = accept(&node, &raw2);
    assert!(ok, "remainder spend refused: {why}");
    let sent2 = node.cli(&["sendrawtransaction", &hex(&raw2)]).unwrap();
    node.cli(&["generatetoaddress", "1", &miner]).unwrap();
    eprintln!("remainder spend mined: {sent2}");
}
