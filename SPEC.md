# Skerv (SKRV) Genesis Specification v1.1 (HARDENED)

## 1. Identity & Network Constants

| Parameter | Value |
|---|---|
| Name / Ticker | Skerv / SKRV |
| Atomic Units | `1 SKRV = 100,000,000` atomic units (`10^8`, 8 decimal places) |
| Binaries | `skrvd` (node), `skrv-miner` (miner), `skrv-cli` (wallet) |
| Network Magic | Mainnet: `0x53 0x4B 0x52 0x56` (`SKRV`), Testnet: `0x53 0x4B 0x56 0x54` (`SKVT`) |
| Default Ports | P2P: `19471`, Cookie-Auth RPC: `127.0.0.1:19472` or `--rpc-unix` (mode `0600`) |
| Genesis Block (Height 0) | `0 SKRV` reward, 0% pre-mine, timestamped news headline commitment |

## 2. Monetary Policy & Uniform Dynamic Fee Engine

- **Exact Final Supply**: `20,999,999.86350000 SKRV` (`2,099,999,986,350,000` atomic units), computed strictly via `u64` integer right-shifts (`>> 1`).
- **Emission Schedule**:
  - Initial block subsidy (height 1): `10.00000000 SKRV` (`1,000,000,000` atomic units).
  - Halving interval: every `1,050,000` blocks (~3.99 years at 120s block target).
  - Active emission eras: `30` (~119.78 years), after which block subsidy is `0` and security is funded exclusively by transaction fees forever.
- **Cryptographic Coinbase Verification**:
  - Every coinbase carries its unlinkable one-time `owner_pk` and blinding `randomness`; nodes strictly verify `output.commitment == zk_note_commitment(expected_reward, height + COINBASE_MATURITY, owner_pk, randomness)` and forbid outputs on zero-reward blocks, preventing hidden coinbase inflation while preserving 100% miner stealth unlinkability.
- **Uniform Dynamic Fee + Fee Floor**:
  - Mandatory fee floor: `0.0005 SKRV` (`50,000` atomic units).
  - Target block size: `2 MiB`; strict max block size: `4 MiB`.
  - Fee adjusts by at most `+/- 12.5%` per block based on previous block size relative to the 2 MiB target, clamped between `FEE_FLOOR` and `EXACT_MAX_SUPPLY / 1000`.
  - Every transaction included in block `H` must pay the exact computed uniform fee for block `H`.
- **100-Slot FIFO Fee Ring Buffer**:
  - Fees collected in block `H` are NOT paid to the miner of block `H`.
  - Total fees `F` are divided into `100` equal shares distributed to blocks `H+1 ..= H+100`, with remainder `F % 100` added to `H+1`.

## 3. Beyond-Quantum Cryptography (NIST Level 5), Eternal Privacy & Full-Soundness ZK-STARK

- **Zero Elliptic Curves, Zero Trusted Setup**.
- **Multi-Family Hybrid Stealth Addresses (FIPS 203 `ML-KEM-1024` + FIPS 207 `HQC-256` + Cascaded Dual-AEAD)**:
  - Public address encodes BOTH an **ML-KEM-1024** encapsulation key (`1,568` bytes, Module-LWE Lattices) AND an **HQC-256** encapsulation key (`7,237` bytes, Quasi-Cyclic Error-Correcting Codes) plus canonical `spend_root` and an 8-byte dual-hash checksum.
  - Sender runs BOTH `ML-KEM-1024.Encaps` (`1,568` B) AND `HQC-256.Encaps` (`14,421` B) -> `15,989`-byte hybrid ciphertext + 768 bits of dual-family shared secret material.
  - **Dual-Hash SP 800-227 Combiner (`BLAKE3-256` + `SHA3-512`)** derives 1-byte View Tag, independent 256-bit keys for **Cascaded Dual-AEAD (`AES-256-GCM-SIV` inner + `XChaCha20-Poly1305` outer, `144` bytes constant with dual-hash AAD)**, and unlinkable one-time receiving key.
  - **Air-Gapped Watch-Only Keys (`StealthViewKeys`)**: Export `(mlkem_seed, hqc_seed, spend_root_hash)` without `spend_secret` to monitor incoming cold-storage funds online with zero spending risk.
- **Eternal O(1)-RAM Privacy State (Depth-40 Incremental Frontier + Disk-Indexed Nullifier B-Tree)**:
  - **Depth-40 AOCL Merkle Frontier**: Capacity `2^40` (`1.1 trillion` notes = ~40,000 years of continuous full 4 MiB blocks) tracked in **1,280 bytes of RAM forever**.
  - **Disk-Indexed Nullifier B-Tree (`redb`)**: `O(log N)` lookup with **0% false positives** and zero Bloom-filter saturation across billions of transactions, plus atomic reorg rollback via `BLOCK_NULLIFIERS_TABLE`.
  - **64-Block Anchor Window**: Mempool transactions remain valid against any Depth-40 AOCL root from the last 64 blocks (~2 hours).
- **Fixed Constant-Shape 2-in / 2-out Non-Malleable Transactions**:
  - Real and zero-value dummy inputs/outputs are 100% indistinguishable on-chain (identical sizes, identical uniform fees, zero plaintext `is_dummy` flag).
- **Full-Soundness Miden VM 1.0 ZK-STARK (`SKERV_TX_PROGRAM_V2` over mandatory BLAKE3-256 FRI)**:
  - Verifier strictly requires `HashFunction::Blake3_256` and zero precompiles, proving ALL 9 invariants inside the STARK VM:
    1. Depth-40 Merkle membership (`mtree_verify`) inside `anchor_root` without revealing leaf index or path.
    2. Hash-based ownership (`spend_secret` -> `spend_root` -> `owner_pk`).
    3. Note commitment opening.
    4. Input maturity (`in.unlock_height <= anchor_height`: 10 blocks for transfers, 60 for coinbase).
    5. Output maturity (`out.unlock_height >= anchor_height + TRANSFER_MATURITY` on both outputs).
    6. Deterministic unlinkable nullifier derivation + in-circuit `nullifier_0 != nullifier_1`.
    7. Strict 51-bit unsigned range checks (`<= EXACT_MAX_SUPPLY`) + overflow-free 64-bit value conservation (`in0 + in1 == out0 + out1 + fee`).
    8. Exact output commitments + in-circuit `out_commit_0 != out_commit_1`.
    9. **Ciphertext Non-Malleability Binding**: `outputs_payload_hash` (BLAKE3 over all ML-KEM-1024 ciphertexts, view tags, nonces, and encrypted notes) folded directly into `StackOutputs`.

## 4. Consensus & Mining (Pure PoW — Never Halts)

- **Pure Proof-of-Work**, Heaviest `U256` Cumulative Work chain selection, rolling Anti-51% `--max-reorg-depth` finality guard (default 100 blocks).
- **CVE-2012-2459-Proof Merkle Tree**: Domain-separated leaves (`SKERV_MERKLE_LEAF_V2`), internal nodes (`SKERV_MERKLE_NODE_V2`), odd-node promotion (`SKERV_MERKLE_ODD_V2`, never duplicating odd leaves), and final leaf-count root commitment.
- **Upstream C++ RandomX (`randomx-rs`)**:
  - Domain-separated seed: `BLAKE3("SKERV_MAINNET_RANDOMX_V1" || seed_block_hash)` (blocks Monero/NiceHash cross-mining).
  - Epoch length: `2,048` blocks with a `64`-block lag, fork-accurate parent-chain seed resolution, and **2-epoch LRU cache** in `skrvd` preventing cache-thrashing DoS.
  - `skrv-miner` uses cryptographically randomized starting nonces, random 8-byte coinbase extra-nonces, and automatic 30s / new-tip / new-mempool template refreshes.
- **Integer-Only Absolute ASERT (`i128` Fixed-Point, Zero `f64`)**:
  - Target spacing: `120` seconds; half-life: `43,200` seconds (12 hours = 360 blocks).
  - Timestamp rule: `timestamp > MTP(11)` and `timestamp <= network_time + 900` (`i64` timestamps, Year-2038 immune).

## 5. Post-Quantum Networking, Hardened RPC, Storage & Launch OpSec

- **Dual Transport (`libp2p`)**: QUIC for clearnet; TCP + Noise + Yamux + RFC 1928 SOCKS5 bridge (15s accept timeout) for Tor/I2P (`--proxy` / `--tor` binds strictly to `127.0.0.1` and refuses clearnet).
- **Post-Quantum Hybrid Encrypted Dandelion++ Stem (`ML-KEM-1024 + HQC-256` + Cascaded `AES-256-GCM-SIV` + `XChaCha20-Poly1305`)**: Every node exchanges ephemeral hybrid PQ keys on connect and wraps unicast outbound-only Stem relays in an independent 4-primitive NIST Level 5 envelope — defeating "Harvest Now, Decrypt Later" even if classical Noise/X25519 AND one PQ family fell! Validated before forwarding, deduplicated against stem cycles, with 90% stem continuation and 10-30s embargo timers.
- **Anti-DoS & Anti-Eclipse**: Headers-First PoW/target pre-validation, Bitcoin-Core-style 24-hour Peer Misbehavior Auto-Banning (`PEER_BAN_THRESHOLD = 100`), max `16` outbound peers (1 per `/16`), max `64` inbound peers (2 per public `/16`), strict Tor/clearnet isolation, Kademlia DHT + PEX + bounded `peers.dat` (2,048 max entries), and automatic stale-mempool eviction on every block/reorg.
- **Hardened RPC Interface**: Mandatory 256-bit `.rpc_cookie` Bearer authentication (`0600` permissions, constant-time `subtle` verification), strict Anti-DNS-Rebinding `Host`/`Origin` enforcement, optional zero-TCP **Unix Domain Socket (`--rpc-unix`, mode `0600`)**, and strict query limits (`1,000` blocks / `4,096` nullifiers).
- **Encrypted Wallet (`skrv-cli`)**: Offline 24-word BIP-39 generation, Paranoid Argon2id (`128 MiB` RAM, 4 iterations, 32-byte salt) + Dual-Hash (`SHA3-512` + `BLAKE3`) + Cascaded Dual-AEAD (`AES-256-GCM-SIV` + `XChaCha20-Poly1305`) encrypted `wallet.dat` (`0600`), exact decimal parsing, paginated archival recovery, 100% local Depth-40 Merkle path construction.
- **Zero-Leak Reproducible Builds**: `./scripts/build-clean.sh` and `.github/workflows/release.yml` remap all local paths, strip symbols, abort on panic, and verify zero path/username leaks with `strings`.
