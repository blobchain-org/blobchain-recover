// Copyright 2026 Blobchain. Licensed under the Apache License, Version 2.0 (see LICENSE).
//! The quantum vault and Lightning phrase: 24 BIP39 words (English) that rebuild three secrets of the wallet.
//!
//! Derivation:
//! 1. `S` = the BIP39 seed of the phrase: PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic" and no passphrase (64 bytes).
//! 2. `PRK` = HMAC-SHA512(key = "blobchain/recovery/1", message = S) (HKDF-Extract, RFC 5869).
//! 3. Each secret is HKDF-Expand(PRK, info = its label, length):
//!
//! | Secret | Label (`info`) | Length |
//! |---|---|---|
//! | The holder's ML-DSA-87 seed ξ (FIPS 204 `KeyGen_internal`) | `blobchain/holder-pq/1` | 32 |
//! | The PQSB vault lock seed | `blobchain/vault-lock/1` | 32 |
//! | The Lightning node seed (ldk-node `set_entropy_seed_bytes`) | `blobchain/ldk-node/1` | 64 |
//!
//! The same phrase therefore gives back the same ML-DSA-87 public key (no issuer rebind), the same vault locks, and the
//! same Lightning node id.

use bitcoin::hashes::{hmac, sha384, sha512, Hash, HashEngine};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer};

pub const SALT: &[u8] = b"blobchain/recovery/1";
pub const LABEL_PQ: &[u8] = b"blobchain/holder-pq/1";
pub const LABEL_VAULT: &[u8] = b"blobchain/vault-lock/1";
pub const LABEL_NODE: &[u8] = b"blobchain/ldk-node/1";

/// A new random quantum vault and Lightning phrase of 24 words.
pub fn new_phrase() -> String {
    bip39::Mnemonic::generate(24).expect("the OS random source").to_string()
}

/// Parse a 24-word phrase (spacing and case do not matter; the checksum is checked).
pub fn parse(words: &str) -> Result<bip39::Mnemonic, String> {
    let norm = words.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let m = bip39::Mnemonic::parse_normalized(&norm).map_err(|e| format!("the quantum vault and Lightning phrase is not valid: {e}"))?;
    if m.word_count() != 24 {
        return Err(format!("the quantum vault and Lightning phrase has {} words; it has 24", m.word_count()));
    }
    Ok(m)
}

/// HKDF with SHA-512 (RFC 5869): Extract with `salt`, then Expand with `info` to `len` bytes (at most 255 × 64).
pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut e = hmac::HmacEngine::<sha512::Hash>::new(salt);
    e.input(ikm);
    let prk = hmac::Hmac::<sha512::Hash>::from_engine(e).to_byte_array();
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < len {
        let mut e = hmac::HmacEngine::<sha512::Hash>::new(&prk);
        e.input(&t);
        e.input(info);
        e.input(&[i]);
        t = hmac::Hmac::<sha512::Hash>::from_engine(e).to_byte_array().to_vec();
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(len);
    out
}

/// The three secrets of a quantum vault and Lightning phrase. Zeroed on drop.
pub struct RecoveryKeys {
    pub pq_seed: [u8; 32],
    pub vault_lock_seed: [u8; 32],
    pub node_seed: [u8; 64],
}

impl Drop for RecoveryKeys {
    fn drop(&mut self) {
        for b in self.pq_seed.iter_mut().chain(self.vault_lock_seed.iter_mut()).chain(self.node_seed.iter_mut()) {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// The secrets of a phrase.
pub fn keys_from_phrase(words: &str) -> Result<RecoveryKeys, String> {
    let m = parse(words)?;
    let s = m.to_seed("");
    let take = |label: &[u8], n: usize| hkdf_sha512(SALT, &s, label, n);
    let mut k = RecoveryKeys { pq_seed: [0; 32], vault_lock_seed: [0; 32], node_seed: [0; 64] };
    k.pq_seed.copy_from_slice(&take(LABEL_PQ, 32));
    k.vault_lock_seed.copy_from_slice(&take(LABEL_VAULT, 32));
    k.node_seed.copy_from_slice(&take(LABEL_NODE, 64));
    Ok(k)
}

/// The ML-DSA-87 public key (2,592 bytes) of a seed ξ: FIPS 204 `KeyGen_internal(ξ)`, as CryptoKit's
/// `MLDSA87.PrivateKey(seedRepresentation:)` makes it.
pub fn pq_public_key(pq_seed: &[u8; 32]) -> Vec<u8> {
    ml_dsa_87::KG::keygen_from_seed(pq_seed).0.into_bytes().to_vec()
}

/// Sign `message` with the ML-DSA-87 key of `pq_seed` (pure ML-DSA-87, `context`).
pub fn pq_sign(pq_seed: &[u8; 32], message: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
    let (_, sk) = ml_dsa_87::KG::keygen_from_seed(pq_seed);
    sk.try_sign(message, context).map(|s| s.to_vec()).map_err(|e| e.to_string())
}

/// `pq_account`: SHA-384 of the public key, 96 hex characters (what the issuer binds the account to).
pub fn pq_account(public_key: &[u8]) -> String {
    hex::encode(sha384::Hash::hash(public_key).to_byte_array())
}

/// The confirm step of the backup: the words the person typed back are the phrase (spacing and case aside).
pub fn confirm(phrase: &str, typed: &str) -> bool {
    let n = |w: &str| w.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>();
    !n(phrase).is_empty() && n(phrase) == n(typed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_sha512_matches_an_independent_implementation() {
        // Python: hmac/hashlib HKDF-SHA512, salt "salt", ikm 22×0x0b, info "info", 42 bytes.
        let out = hkdf_sha512(b"salt", &[0x0b; 22], b"info", 42);
        assert_eq!(hex::encode(out), EXPECTED_HKDF);
    }

    const EXPECTED_HKDF: &str = include_str!("../tests/hkdf_sha512_vector.txt");

    #[test]
    fn the_phrase_gives_three_separate_secrets_and_the_same_key_back() {
        let p = new_phrase();
        assert_eq!(p.split(' ').count(), 24);
        let a = keys_from_phrase(&p).unwrap();
        let b = keys_from_phrase(&format!("  {}  ", p.to_uppercase())).unwrap();
        assert_eq!((a.pq_seed, a.vault_lock_seed, a.node_seed), (b.pq_seed, b.vault_lock_seed, b.node_seed));
        assert_ne!(a.pq_seed, a.vault_lock_seed);
        assert_ne!(&a.node_seed[..32], &a.pq_seed[..]);
        let pk = pq_public_key(&a.pq_seed);
        assert_eq!(pk.len(), 2_592);
        assert_eq!(pk, pq_public_key(&b.pq_seed), "the same public key: no rebind");
        assert_eq!(pq_account(&pk).len(), 96);
        assert!(confirm(&p, &p.to_uppercase()) && !confirm(&p, "abandon"));
        assert!(parse(&"abandon ".repeat(11)).is_err());
        let other = keys_from_phrase(&new_phrase()).unwrap();
        assert_ne!(other.pq_seed, a.pq_seed);
    }
}
