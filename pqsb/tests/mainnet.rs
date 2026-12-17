//! The two mainnet spends of the construction that this crate builds: the script builder gives their scripts again
//! byte for byte, the verifier accepts them, and it refuses changed copies. With `--features consensus`,
//! libbitcoinconsensus 25.1 also accepts them.

use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Transaction;
use pqsb::lock::Spend;
use pqsb::verify::{check_spend, parse_script};

struct Case {
    name: &'static str,
    file: &'static str,
    amount: u64,
    spk: &'static str,
    n: usize,
    d: &'static [usize],
}

const CASES: &[Case] = &[
    // fa160ab0…57b4, block 978,542: the 79-commitment lock at 88.09 bits. The spent output is output 11 of 0f48e4ae…266a.
    Case { name: "88", file: "tests/data/pins-88-1-spend.hex", amount: 31_614,
           spk: "0020942af49d0c8f80746b640b893213252c7104a29b10c9ae4d9012f2c73d9b7e52", n: 79, d: &[55, 59, 59, 59, 59, 59, 59, 59, 59] },
    // d3bbe667…5840, block 978,653: the 110-commitment lock at 91.42 bits. The spent output is output 12 of 6c987f30…d962.
    Case { name: "91", file: "tests/data/mainnet-91-spend.hex", amount: 48_672,
           spk: "0020f0ff4869053a0aed1f1a2aa0f514ec71d239ed08476d3d584961070182b45641", n: 110, d: &[54, 59, 59, 59, 59, 59, 59, 59] },
];

fn load(c: &Case) -> (Transaction, Vec<u8>) {
    let hexs = std::fs::read_to_string(c.file).unwrap();
    let raw = hex_decode(hexs.trim());
    (deserialize(&raw).unwrap(), raw)
}

fn hex_decode(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

fn spend_of(tx: &Transaction, amount: u64) -> Spend {
    let i = &tx.input[0];
    Spend {
        prev_txid_le: i.previous_output.txid.to_byte_array(),
        prev_vout: i.previous_output.vout,
        amount,
        outputs: tx.output.iter().map(|o| (o.value.to_sat(), o.script_pubkey.to_bytes())).collect(),
        sequence: i.sequence.0,
        locktime: tx.lock_time.to_consensus_u32(),
    }
}

#[test]
fn builder_gives_the_mainnet_scripts_again() {
    for c in CASES {
        let (tx, _) = load(c);
        let w: Vec<Vec<u8>> = tx.input[0].witness.to_vec();
        let script = w.last().unwrap();
        let p = parse_script(script).unwrap_or_else(|e| panic!("{}: {e}", c.name));
        assert_eq!(p.n(), c.n, "{}", c.name);
        assert_eq!(p.d, c.d, "{}", c.name);
        assert_eq!(p.c, 4, "{}", c.name);
        // the P2WSH output of the script is the spent output
        let mut spk = vec![0x00, 0x20];
        spk.extend_from_slice(&bitcoin::hashes::sha256::Hash::hash(script).to_byte_array());
        assert_eq!(hex(&spk), c.spk, "{}", c.name);
        assert_eq!(pqsb::lock::count_ops(script), 201);
    }
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

#[test]
fn verifier_accepts_the_mainnet_spends_and_refuses_changes() {
    let secp = Secp256k1::verification_only();
    for c in CASES {
        let (tx, _) = load(c);
        let w: Vec<Vec<u8>> = tx.input[0].witness.to_vec();
        let sp = spend_of(&tx, c.amount);
        let entries = check_spend(&secp, &sp, &w).unwrap_or_else(|e| panic!("{}: {e}", c.name));
        assert_eq!(entries.len(), c.d.len());

        // one satoshi less in the first output: the digests change
        let mut sp2 = sp.clone();
        sp2.outputs[0].0 -= 1;
        assert!(check_spend(&secp, &sp2, &w).is_err(), "{}: changed output accepted", c.name);
        // the wrong amount of the spent output
        let mut sp3 = sp.clone();
        sp3.amount += 1;
        assert!(check_spend(&secp, &sp3, &w).is_err(), "{}: wrong amount accepted", c.name);
        // another nonce
        let mut sp4 = sp.clone();
        sp4.locktime ^= 1;
        assert!(check_spend(&secp, &sp4, &w).is_err(), "{}: other nonce accepted", c.name);
        // two witness groups exchanged (positions 5 and 6, both unpinned)
        let mut w2 = w.clone();
        let g = |l: usize| { let h = c.d.len(); 1 + 4 + 5 * (h - l) }; // start of group l (bottom first, after 4 tags)
        let (a, b) = (g(6), g(5));
        for k in 0..5 { w2.swap(a + k, b + k); }
        assert!(check_spend(&secp, &sp, &w2).is_err(), "{}: exchanged groups accepted", c.name);
        // our serializer gives the transaction again
        let (_, raw) = load(c);
        assert_eq!(sp.serialize(Some(&w)), raw, "{}: serializer", c.name);
    }
}

#[cfg(feature = "consensus")]
#[test]
fn consensus_accepts_the_mainnet_spends() {
    for c in CASES {
        let (tx, raw) = load(c);
        let spk = hex_decode(c.spk);
        pqsb::verify::consensus_check(&raw, 0, &spk, c.amount).unwrap_or_else(|e| panic!("{}: {e}", c.name));
        let sp = spend_of(&tx, c.amount);
        let mut sp2 = sp.clone();
        sp2.outputs[0].0 -= 1;
        let w: Vec<Vec<u8>> = tx.input[0].witness.to_vec();
        assert!(pqsb::verify::consensus_check(&sp2.serialize(Some(&w)), 0, &spk, c.amount).is_err());
    }
}
