// Copyright 2026 Blobchain. Licensed under the Apache License, Version 2.0 (see LICENSE).
//! Recover a Blobchain wallet without Blobchain's servers.
//!
//! - [`phrase`]: the 24-word quantum vault and Lightning phrase and the three seeds it gives (the holder's ML-DSA-87 key, the
//!   vault lock seed, the Lightning node seed).
//! - [`chain`]: the chain backends (an Esplora server, or a bitcoind RPC).
//! - [`lightning`]: the data-loss-protect close by the Blobchain node and the sweep of the `to_remote` output.
//! - [`vault`]: find and spend the PQSB vault locks.
//! - [`onchain`]: list the BIP84 coins.

pub mod chain;
pub mod lightning;
pub mod onchain;
pub mod phrase;
pub mod vault;
