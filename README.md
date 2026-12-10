# Skerv (SKRV)

Skerv (`SKRV`) is a NIST Level 5 post-quantum, privacy-preserving, pure Proof-of-Work cryptocurrency engineered in Rust for perpetual autonomous operation.

## Architecture Highlights

- **Multi-Family Beyond-Quantum Stealth Cryptography (Defense-in-Depth)**:
  - **Dual-Family NIST Level 5 Hybrid KEM**: FIPS 203 **`ML-KEM-1024`** (Module-LWE Lattices) **+** FIPS 207 **`HQC-256`** (Quasi-Cyclic Error-Correcting Codes) — `8,805`-byte hybrid EK / `15,989`-byte hybrid CT (~1 ms). Even if one entire mathematical family (lattices OR codes) were broken in the future, confidentiality and view tags remain 100% intact.
  - **Dual-Hash SP 800-227 Key Combiner**: Fuses **BOTH `BLAKE3-256`** (ARX Tree) **AND `SHA3-512`** (NIST FIPS 202 Keccak Sponge, 512-bit).
  - **Cascaded Dual-AEAD Notes**: Inner **`AES-256-GCM-SIV`** (RFC 8452, 14-round SPN, nonce-misuse resistant) + Outer **`XChaCha20-Poly1305`** (20-round ARX, 192-bit nonce) with independent keys and dual-hash AAD (`144` bytes constant on-chain).
- **Full-Soundness Non-Malleable ZK-STARK Transactions**: Powered by Miden VM 1.0 (`SKERV_TX_PROGRAM_V2`, Plonky3 + mandatory `BLAKE3-256` FRI, zero precompiles), proving Depth-40 Merkle membership, hash-based ownership, input & output maturity, unique deterministic nullifiers, 51-bit range bounds, strict 64-bit value conservation, and ciphertext payload non-malleability (~1.5s prove, ~1ms verify).
- **Cryptographic Coinbase Integrity & Hardened Merkle Root**: Every block cryptographically verifies its coinbase commitment against `(exact_reward, height + COINBASE_MATURITY)` without linking the miner's identity, and uses a domain-separated length-committed Merkle tree immune to Bitcoin CVE-2012-2459.
- **Eternal O(1)-RAM Ledger State**: Depth-40 Incremental Merkle Frontier (`1.1 trillion` notes capacity in `1,280 bytes` RAM forever) + disk-indexed `redb` Nullifier B-tree (0% false positives, atomic reorg rollback).
- **Upstream C++ RandomX PoW**: Custom domain-separated seed (`SKERV_MAINNET_RANDOMX_V1`), 2,048-block epoch + 64-block lag, anti-thrashing **2-epoch LRU cache**, live 30s/tip/mempool template watcher, `U256` cumulative work, and integer-only `i128` Absolute ASERT (120s target, 12h half-life, MTP-11 + 900s future cap).
- **Deterministic Monetary Policy**: Exact `20,999,999.86350000 SKRV` cap via `u64` integer halving (`10 SKRV` initial subsidy, halving every `1,050,000` blocks), `0.0005 SKRV` mandatory fee floor, and a 100-slot FIFO fee ring buffer.
- **Post-Quantum Private P2P & Anti-DoS**: `libp2p` QUIC + TCP/Noise/Yamux + RFC 1928 SOCKS5 Tor bridge (`--tor` / `--proxy`), **Hybrid `ML-KEM-1024 + HQC-256` + Cascaded Dual-AEAD encrypted outbound-only Dandelion++ Stem relays** (defeats "Harvest Now, Decrypt Later"), Headers-First PoW pre-validation, Bitcoin-Core-style 24-hour Peer Misbehavior Auto-Banning, strict inbound/outbound `/16` caps, and Kademlia DHT + PEX.
- **Hardened RPC & Cold-Storage Wallet CLI**: Mandatory 256-bit `.rpc_cookie` Bearer authentication (constant-time verify, mode `0600`), Anti-DNS-Rebinding `Host`/`Origin` guard, zero-TCP **Unix Domain Socket (`--rpc-unix`)**, Paranoid Argon2id (`128 MiB` RAM, 4 iterations, 32-byte salt) + Dual-Hash (`SHA3-512` + `BLAKE3`) + Cascaded Dual-AEAD (`AES-256-GCM-SIV` + `XChaCha20-Poly1305`) `wallet.dat`, and air-gapped **View-Only Watch Keys** (`export-view-key` / `watch-balance`).

## Workspace Layout

- `crates/skerv-core` — Protocol constants, `U256`, monetary engine, 100-slot FIFO fee buffer, `i128` Absolute ASERT, MTP-11, CVE-2012-2459-proof Merkle root, genesis block, and constant-shape 2-in/2-out transactions.
- `crates/skerv-crypto` — NIST Level 5 ML-KEM-1024 stealth addresses, `StealthViewKeys`, Depth-40 Incremental Frontier, local wallet Merkle tree, and Miden VM 1.0 `BLAKE3-256` FRI ZK-STARK v2 prover/verifier.
- `crates/skerv-pow` — Upstream C++ RandomX (`randomx-rs`) with custom domain seed and 2-epoch LRU cache.
- `crates/skerv-storage` — `redb`-backed pruned/archival storage with disk-indexed Nullifier B-tree and atomic Reorg snapshots.
- `crates/skerv-net` — Dual-transport `libp2p`, RFC 1928 SOCKS5 Tor bridge, ML-KEM-1024 PQ Stem encryption, Kademlia DHT + PEX, inbound/outbound caps, and Peer Misbehavior Scorer.
- `crates/skerv-node` (`skrvd`) — Full node daemon, Headers-First IBD, atomic Reorg engine, mempool eviction, and Cookie-Auth / Unix-Socket JSON-RPC.
- `crates/skerv-miner` (`skrv-miner`) — Multi-threaded authenticated CPU RandomX miner with live template watcher.
- `crates/skerv-cli` (`skrv-cli`) — Encrypted offline-capable NIST Level 5 wallet CLI with air-gapped watch-only mode.

## Building (Zero-Leak Reproducible Release)

```bash
# Requires Rust toolchain + cmake + g++
./scripts/build-clean.sh
```

## Running Tests

```bash
cargo test --workspace --release
```

## Quick Start (Testnet over Authenticated Unix Domain Socket — Zero Localhost Port Exposure)

```bash
# 1. Create a Paranoid Argon2id encrypted wallet offline
export SKERV_WALLET_PASSWORD="change-this-passphrase"
./target/release/skrv-cli --wallet wallet.dat init

# Optional: export an air-gapped View-Only Watch Key (never exposes spend_secret)
./target/release/skrv-cli --wallet wallet.dat export-view-key

# 2. Start an archival testnet node using a private mode-0600 Unix Domain Socket + .rpc_cookie
./target/release/skrvd --network testnet --mode archival --data-dir ./data-node1 --rpc-unix ./data-node1/skrvd.sock

# 3. Mine blocks to your ML-KEM-1024 stealth address (add --light for 256 MiB RAM testing)
./target/release/skrv-miner --rpc-unix ./data-node1/skrvd.sock --rpc-cookie ./data-node1/.rpc_cookie --address <YOUR_SKRV_ADDRESS> --threads 2

# 4. Check balance & send private non-malleable 2-in/2-out transactions
./target/release/skrv-cli --wallet wallet.dat --rpc-unix ./data-node1/skrvd.sock --rpc-cookie ./data-node1/.rpc_cookie balance
./target/release/skrv-cli --wallet wallet.dat --rpc-unix ./data-node1/skrvd.sock --rpc-cookie ./data-node1/.rpc_cookie send --to <RECIPIENT_SKRV_ADDRESS> --amount 1.25
```
