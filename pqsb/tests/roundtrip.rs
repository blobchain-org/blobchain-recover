//! Derive, search, sign and check, at the test layout (59 bytes at each position: a short search, almost no
//! security), for both script shapes. The search is deterministic, and a second transaction is a different message.

use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use pqsb::{find, Consts, Layout, Lock, Spend, VAULT_DOMAIN};

fn key() -> (SecretKey, [u8; 33]) {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    (sk, sk.public_key(&secp).serialize())
}

fn sign(k: &Consts, sk: &SecretKey, z: [u8; 32]) -> Vec<u8> {
    let mut s = k.secp.sign_ecdsa(&Message::from_digest(z), sk).serialize_der().to_vec();
    s.push(0x01);
    s
}

fn base(lock: &Lock) -> Spend {
    Spend {
        prev_txid_le: [7; 32], prev_vout: 1, amount: 100_000,
        outputs: vec![(60_000, [&[0x00, 0x14][..], &[0x22; 20]].concat()), (38_000, lock.spk.clone())],
        sequence: 0, locktime: 0,
    }
}

#[test]
fn sign_and_check_both_shapes() {
    let k = Consts::new();
    let (sk, pk) = key();
    for name in ["test", "test-110"] {
        let layout = Layout::parse(name).unwrap();
        let lock = Lock::derive_in(&k, VAULT_DOMAIN, &[3; 32], &pk, &layout, &0u32.to_be_bytes()).unwrap();
        let b = base(&lock);
        let p = find(&lock, &k, &b, 2, None, None).unwrap();
        let sig = sign(&k, &sk, p.ordinary_digest(&lock));
        let tx = p.finish(&lock, &k, &sig).unwrap();
        #[cfg(feature = "consensus")]
        pqsb::verify::consensus_check(&tx, 0, &lock.spk, b.amount).unwrap();
        let vs = pqsb::spend_vsize(&layout, &b.outputs);
        let real = bitcoin::consensus::deserialize::<bitcoin::Transaction>(&tx).unwrap().vsize() as u64;
        assert!(vs >= real && vs <= real + 40, "{name}: estimate {vs}, real {real}");
        // the same search again: the same nonce
        let p2 = find(&lock, &k, &b, 1, None, None).unwrap();
        assert_eq!((p2.spend.sequence, p2.spend.locktime), (p.spend.sequence, p.spend.locktime));
        // a signature of the wrong digest is refused
        let bad = sign(&k, &sk, p.spend.digest(&lock.script));
        assert!(p.finish(&lock, &k, &bad).is_err());
    }
}

#[test]
fn domains_and_indexes_give_different_locks() {
    let k = Consts::new();
    let (_, pk) = key();
    let l = Layout::parse("test").unwrap();
    let a = Lock::derive_in(&k, VAULT_DOMAIN, &[3; 32], &pk, &l, &0u32.to_be_bytes()).unwrap();
    let b = Lock::derive_in(&k, VAULT_DOMAIN, &[3; 32], &pk, &l, &1u32.to_be_bytes()).unwrap();
    let c = Lock::derive_in(&k, pqsb::ROOTLOCK_DOMAIN, &[3; 32], &pk, &l, &0u32.to_be_bytes()).unwrap();
    assert_ne!(a.spk, b.spk);
    assert_ne!(a.spk, c.spk);
    // the original vault tool's derivation (no domain change, no extra) is unchanged
    let d = Lock::derive(&k, &[3; 32], &pk, &l).unwrap();
    let e = Lock::derive_in(&k, pqsb::lock::TAG, &[3; 32], &pk, &l, &[]).unwrap();
    assert_eq!(d.spk, e.spk);
}

#[test]
fn real_layouts_build_standard_scripts() {
    let k = Consts::new();
    let (_, pk) = key();
    for (name, n, len) in [("80", 79, 1985), ("88", 79, 1985), ("91", 110, 2629)] {
        let l = Layout::parse(name).unwrap();
        let lock = Lock::derive_in(&k, VAULT_DOMAIN, &[9; 32], &pk, &l, &[]).unwrap();
        assert_eq!(lock.layout.n, n);
        assert_eq!(lock.script.len(), len, "{name}");
        assert_eq!(pqsb::lock::count_ops(&lock.script), 201);
        assert_eq!(pqsb::verify::parse_script(&lock.script).unwrap().coms, lock.coms);
    }
}
