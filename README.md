# Skerv

Skerv (`SKRV`) is a proof-of-work, privacy-preserving cryptocurrency written in Rust with post-quantum cryptography and zero-knowledge STARK transaction proofs.

There is no pre-mine, no founder reward, no elliptic-curve cryptography, and no trusted setup.

## Overview

- **Consensus**: Pure Proof-of-Work using RandomX (`SKERV_MAINNET_RANDOMX_V1` domain seed, 2,048-block epoch with 64-block lag), heaviest `U256` cumulative work fork choice, integer-only `i128` Absolute ASERT difficulty adjustment (120s target, 12h half-life), MTP-11 timestamp rule (+900s future cap), and rolling finality guard (`--max-reorg-depth 100`).
- **Emission**: `10 SKRV` initial block subsidy halving every `1,050,000` blocks via `u64` right-shifts across 30 eras (`20,999,999.86350000 SKRV` exact cap). Uniform dynamic per-block fee with a `0.0005 SKRV` floor smoothed across a 100-slot FIFO ring buffer.
- **Privacy & Post-Quantum Crypto**:
  - Stealth outputs encapsulate shared secrets with hybrid `ML-KEM-1024` (FIPS 203) + `HQC-256` (FIPS 207), combined via `BLAKE3-256` and `SHA3-512`.
  - Notes are encrypted to a constant 144-byte payload using cascaded `AES-256-GCM-SIV` and `XChaCha20-Poly1305` with explicit AAD.
  - Transactions use a fixed 2-in / 2-out shape and prove membership, ownership, maturity, nullifier uniqueness, range bounds, value conservation, and ciphertext non-malleability inside Miden VM 1.0 (`BLAKE3-256` FRI STARK).
  - State uses a Depth-40 incremental Merkle frontier (~1.3 KB RAM) paired with a disk-indexed `redb` nullifier B-tree.
- **Networking & RPC**:
  - `libp2p` over QUIC (clearnet) and TCP + Noise + Yamux over SOCKS5 (`--tor` / `--proxy`), outbound-only Dandelion++ stem relay wrapped in ephemeral `ML-KEM-1024 + HQC-256` envelopes, Kademlia DHT + PEX, `/16` subnet limits, and automatic peer misbehavior banning.
  - Local RPC requires 256-bit `.rpc_cookie` bearer authentication (`0600`), enforces strict `Host`/`Origin` checks against DNS rebinding, and supports Unix domain sockets (`--rpc-unix`).
- **Wallet**: Offline 24-word BIP-39 generation, `Argon2id` (128 MiB, t=4) + cascaded dual-AEAD encrypted `wallet.dat` (`0600`), local Merkle path construction, and air-gapped watch-only view keys (`export-view-key` / `watch-balance`).

See [SPEC.md](SPEC.md) for protocol constants and consensus rules, and [SECURITY.md](SECURITY.md) for security notes.

## Crates

| Crate | Purpose |
|---|---|
| `skerv-core` | Constants, `U256`, emission schedule, fee ring buffer, `i128` ASERT, MTP-11, Merkle root, block/tx types |
| `skerv-crypto` | Hybrid `ML-KEM-1024 + HQC-256` stealth outputs, watch-only keys, Depth-40 frontier, Miden VM STARK circuit |
| `skerv-pow` | RandomX integration (`randomx-rs`) with 2-epoch LRU cache |
| `skerv-storage` | `redb` storage (`pruned`, `archival`, `miner`), disk nullifier index, atomic reorg snapshots |
| `skerv-net` | `libp2p` swarm, SOCKS5 Tor bridge, PQ stem relay, DHT/PEX, peer guard & scorer |
| `skerv-node` | `skrvd` full node daemon and authenticated JSON-RPC server |
| `skerv-miner` | `skrv-miner` multi-threaded CPU RandomX miner |
| `skerv-cli` | `skrv-cli` offline-capable wallet CLI |

## Build

Requires a recent Rust toolchain, `cmake`, and `g++`.

```bash
# Reproducible stripped build with local path remapping
./scripts/build-clean.sh
```

Run the test suite (includes NIST/IETF KATs and adversarial circuit tests):

```bash
cargo test --workspace --release
```

## Testnet Quick Start

```bash
# 1. Create an encrypted wallet offline
export SKERV_WALLET_PASSWORD="change-me"
./target/release/skrv-cli --wallet wallet.dat init

# Optional: export a watch-only view key (does not contain spend_secret)
./target/release/skrv-cli --wallet wallet.dat export-view-key

# 2. Run an archival testnet node over a private Unix socket
./target/release/skrvd \
  --network testnet \
  --mode archival \
  --data-dir ./testnet-data \
  --rpc-unix ./testnet-data/skrvd.sock

# 3. Mine blocks (pass --light to use 256 MiB cache instead of 2.1 GiB dataset)
./target/release/skrv-miner \
  --rpc-unix ./testnet-data/skrvd.sock \
  --rpc-cookie ./testnet-data/.rpc_cookie \
  --address <SKRV_ADDRESS> \
  --threads 2

# 4. Check balance and send a private transaction
./target/release/skrv-cli --wallet wallet.dat \
  --rpc-unix ./testnet-data/skrvd.sock \
  --rpc-cookie ./testnet-data/.rpc_cookie \
  balance

./target/release/skrv-cli --wallet wallet.dat \
  --rpc-unix ./testnet-data/skrvd.sock \
  --rpc-cookie ./testnet-data/.rpc_cookie \
  send --to <RECIPIENT_SKRV_ADDRESS> --amount 1.25
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
