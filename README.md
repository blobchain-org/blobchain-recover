# blobchain-recover

Get your bitcoin back from a Blobchain wallet on your own computer, without the Blobchain app and without Blobchain's servers.

## What you can recover

| Your money | What you need | How |
|---|---|---|
| Your everyday bitcoin | The **bitcoin wallet phrase** (12 or 24 words): the words your bitcoin wallet exported | Any standard bitcoin wallet (Sparrow, Electrum, BlueWallet) restores them. This program can also list them |
| Your savings vault | The **quantum vault and Lightning phrase** (24 words) and the **bitcoin wallet phrase** | This program (`vault`) |
| Your Lightning channel | The **quantum vault and Lightning phrase** | This program (`lightning`) |
| Your post-quantum key | The **quantum vault and Lightning phrase** | This program (`pq-key`) shows it |

The program talks only to a public bitcoin server of your choice (an Esplora server, such as mempool.space), or to your own bitcoin node. To close a Lightning channel, it also talks to the Blobchain Lightning node, which is the other end of your channel.

**WARNING:** These words give full control of your money. Type them only on a computer that you trust. Do not send them to anybody. Blobchain will never ask for them.

## 1. Build the program (written to STOIC strict mode)

You need a computer with macOS or Linux.

1. Install Rust from https://rustup.rs. Follow the steps on that page.
2. Open the Terminal app.
3. Go to the folder of this program and build it:

   ```bash
   cargo build --release
   ```

4. Make sure that the build ends with `Finished`. The program is now at `target/release/blobchain-recover`.

## 2. Put your words in files

1. Make a file `phrase.txt` with your quantum vault and Lightning phrase (24 words) on one line, with a space between the words.
2. If you recover the vault or the everyday bitcoin, make a file `wallet.txt` with your bitcoin wallet phrase (12 or 24 words).
3. When you finish, delete the two files.

You can also write `-` in place of a file name. Then the program asks you to type the words.

## 3. The commands

Each command takes `--phrase-file phrase.txt`. On the bitcoin network the program uses https://mempool.space/api. To use another server, add `--esplora URL`. To use your own node, add `--bitcoind http://HOST:PORT --rpc-user USER --rpc-password PASSWORD`.

Add `--dry-run` to see a transaction without sending it. Add `--fee-rate N` to set the network fee in sat/vB (the default is 5).

### Show your post-quantum key

```bash
target/release/blobchain-recover pq-key --phrase-file phrase.txt
```

The program shows your ML-DSA-87 public key and its account number (`pq_account`). The issuer of your tokens knows you by this number.

### List your on-chain coins

```bash
target/release/blobchain-recover onchain --phrase-file phrase.txt --wallet-file wallet.txt
```

The program lists the coins of the Lightning wallet on your phone and of your everyday wallet (paths `m/84'/0'/0'`).

### Get your savings vault back

```bash
target/release/blobchain-recover vault --phrase-file phrase.txt --wallet-file wallet.txt --to YOUR_ADDRESS
```

1. The program finds each vault lock that holds coins.
2. For each lock, it searches for a signature on your processor. This can take some minutes.
3. It sends the coins to `YOUR_ADDRESS`, less the network fee.

### Get your Lightning channel back

```bash
target/release/blobchain-recover lightning --phrase-file phrase.txt --node NODEID@HOST:PORT --to YOUR_ADDRESS
```

1. The program connects to the Blobchain node as your old phone. The Blobchain node sees that your phone lost its data, and it closes the channel on the chain.
2. Wait until the close has 1 confirmation. A block explorer shows it.
3. Do the same command again, with `--sweep-only` added. The program finds your channel balance and sends it to `YOUR_ADDRESS`.

The id and the address of the Blobchain node are in the app's settings, and Blobchain publishes them.

## 4. How it works

The quantum vault and Lightning phrase (24 words) makes three secrets. Each one is HKDF-SHA-512 of the BIP 39 seed of the words, with the salt `blobchain/recovery/1` and its own label:

| Secret | Label | Length |
|---|---|---|
| The post-quantum key (FIPS 204 ML-DSA-87 seed) | `blobchain/holder-pq/1` | 32 bytes |
| The vault lock seed | `blobchain/vault-lock/1` | 32 bytes |
| The Lightning node seed | `blobchain/ldk-node/1` | 64 bytes |

- **Vault.** Lock `i` comes from the vault lock seed and the key at `m/1128352834'/2'/i'` of the bitcoin wallet phrase (`recover/src/vault.rs`, `pqsb/`). The program checks locks in order and stops after 20 empty locks.
- **Lightning.** The wallet's node uses static remote keys. After the close, your balance is at one of 1,000 keys `m/8'/i'` under the node seed. The program finds it and spends it (`recover/src/lightning.rs`).

## 5. For developers

```bash
cargo test --release
```

| Folder | What it is | License |
|---|---|---|
| `recover/` | The library and the program `blobchain-recover` | Apache-2.0 (`recover/LICENSE`) |
| `pqsb/` | The PQSB savings vault lock: script, one-time signature and search. It derives from the PQSB work of Espresso Systems | MIT (`pqsb/LICENSE`, `pqsb/LICENSE-ESPRESSO-MIT`) |

The test `pqsb/tests/regtest.rs` needs Docker and runs only with `--ignored`.
