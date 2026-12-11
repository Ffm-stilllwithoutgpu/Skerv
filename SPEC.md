# Skerv (SKRV) Protocol Specification v1.0 (FROZEN)

## 1. Identity & Network Constants

| Parameter | Value |
|---|---|
| Name / Ticker | Skerv / SKRV |
| Protocol / RPC / DB Schema Version | `1` / `1` / `1` (exposed in `/status` and enforced in `redb`) |
| Atomic Units | `1 SKRV = 100,000,000` atomic units (`10^8`, 8 decimal places) |
| Binaries | `skrvd` (node), `skrv-miner` (miner), `skrv-cli` (wallet) |
| Network Magic | Mainnet: `0x53 0x4B 0x52 0x56` (`SKRV`), Testnet: `0x53 0x4B 0x56 0x54` (`SKVT`) |
| Default Ports | Mainnet P2P: `19471`, RPC: `127.0.0.1:19472` (Testnet: `29471` / `29472`) or `--rpc-unix` (mode `0600`) |
| Genesis Block (Height 0) | `0 SKRV` reward, 0% pre-mine, timestamp `1796980800` (`2026-12-11 09:20:00 UTC`) |

## 2. Monetary Policy & Uniform Dynamic Fee Engine

- **Exact Final Supply**: `20,999,999.86350000 SKRV` (`2,099,999,986,350,000` atomic units), computed strictly via `u64` integer right-shifts (`>> 1`).
- **Emission Schedule**:
  - Initial block subsidy (height 1): `10.00000000 SKRV` (`1,000,000,000` atomic units).
  - Halving interval: every `1,050,000` blocks (~3.99 years at 120s block target).
  - Active emission eras: `30` (~119.78 years), after which block subsidy is `0` and security is funded exclusively by transaction fees forever.
- **Cryptographic Coinbase Verification**:
  - Every coinbase carries its unlinkable one-time `owner_pk` and blinding `randomness`; nodes strictly verify `output.commitment == zk_note_commitment(expected_reward, height + COINBASE_MATURITY, owner_pk, randomness)` and forbid outputs on zero-reward blocks, preventing hidden coinbase inflation while preserving 100% miner stealth unlinkability.
- **Dynamic Fee Floor & Tight Congestion-Safe Band**:
  - Mandatory fee floor: `0.00001 SKRV` (`1,000` atomic units).
  - Target block size: `2 MiB`; strict max block size: `4 MiB`.
  - Block uniform fee adjusts by at most `+/- 12.5%` per block based on previous block size relative to the 2 MiB target, clamped between `FEE_FLOOR` and `EXACT_MAX_SUPPLY / 1000`.
  - Transactions in block `H` must pay a fee within `[uniform_fee, 2 * uniform_fee]`. Wallets pay `uniform_fee` (`0.00001 SKRV` under normal load), keeping fees uniform while preventing mempool transactions from being orphaned by downward fee ticks after congestion spikes.
- **100-Slot FIFO Fee Ring Buffer**:
  - Fees collected in block `H` are NOT paid to the miner of block `H`.
  - Total fees `F` are divided into `100` equal shares distributed to blocks `H+1 ..= H+100`, with remainder `F % 100` added to `H+1`.

## 3. Post-Quantum Cryptography (NIST Level 5), Eternal Privacy & Zero-Knowledge STARK

- **Zero Elliptic Curves, Zero Trusted Setup**.
- **NIST Level 5 Stealth Addresses (FIPS 203 `ML-KEM-1024` + Dual-Hash Combiner + Cascaded Dual-AEAD)**:
  - Public address encodes an **ML-KEM-1024** encapsulation key (`1,568` bytes, Module-LWE Lattices) plus canonical `spend_root` (`32` bytes) and an 8-byte dual-hash checksum.
  - Sender runs `ML-KEM-1024.Encaps` (`1,568` B ciphertext) and derives independent keys via **Dual-Hash Combiner (`BLAKE3-256` + `SHA3-512`)**: 1-byte View Tag, independent 256-bit keys for **Cascaded Dual-AEAD (`AES-256-GCM-SIV` inner + `XChaCha20-Poly1305` outer, `144` bytes constant with dual-hash AAD)**, and unlinkable one-time receiving key (`one_time_salt` strictly verified on scan).
  - **Air-Gapped Watch-Only Keys (`StealthViewKeys`)**: Export `(mlkem_seed, spend_root_hash)` without `spend_secret` to monitor incoming cold-storage funds online with zero spending risk.
- **Eternal O(1)-RAM Privacy State (Depth-40 Incremental Frontier + Disk-Indexed Nullifier B-Tree)**:
  - **Depth-40 AOCL Merkle Frontier**: Capacity `2^40` (`1.1 trillion` notes) tracked in **1,280 bytes of RAM forever**.
  - **Disk-Indexed Nullifier B-Tree (`redb`)**: `O(log N)` lookup with **0% false positives** and zero Bloom-filter saturation, plus atomic reorg rollback via `BLOCK_NULLIFIERS_TABLE` and collision-resistant sequential rolling BLAKE3 accumulator.
  - **16-Block Anchor Window & Guaranteed 10-Block Maturity**: `MUTATOR_SET_ANCHOR_WINDOW = 16` (~32 min mempool survival) paired with `MIN_OUTPUT_UNLOCK_OFFSET = 26` (`16 + 10`), guaranteeing every transfer output receives at least 10 confirmations even against the oldest valid anchor.
- **Fixed Constant-Shape 2-in / 2-out Non-Malleable Transactions**:
  - Real and zero-value dummy inputs/outputs are indistinguishable on-chain (identical sizes, randomized 50/50 input and output slot order, zero plaintext `is_dummy` flag).
- **Full-Soundness Miden VM 1.0 ZK-STARK (`SKERV_TX_PROGRAM_V3` over mandatory BLAKE3-256 FRI)**:
  - 48-round full-width CSPRNG trace blinding (stack, memory, hasher, bitwise, and 2 random depth-40 Merkle verifications) + branchless `cdropw` input verification.
  - Verifier strictly requires `HashFunction::Blake3_256`, zero precompiles, and rejects trailing proof bytes, proving ALL 9 invariants inside the STARK VM:
    1. Depth-40 Merkle membership (`mtree_verify`) inside `anchor_root` without revealing leaf index or path.
    2. Hash-based ownership (`spend_secret` -> `spend_root` -> `owner_pk`).
    3. Note commitment opening (with `mem[47] == 0` constrained via `assertz`).
    4. Input maturity (`in.unlock_height <= anchor_height`: 10 blocks for transfers, 60 for coinbase).
    5. Output maturity (`out.unlock_height >= anchor_height + 26` on both outputs).
    6. Faerie-Gold-proof deterministic unlinkable nullifier derivation (`commitment || aocl_leaf_index || spend_secret`) + in-circuit `nullifier_0 != nullifier_1`.
    7. Strict unsigned range checks (`<= EXACT_MAX_SUPPLY`) + overflow-free 64-bit value conservation (`in0 + in1 == out0 + out1 + fee`).
    8. Exact output commitments + in-circuit `out_commit_0 != out_commit_1`.
    9. **Ciphertext Non-Malleability Binding**: `outputs_payload_hash` (BLAKE3 over all ML-KEM-1024 ciphertexts, view tags, nonces, and encrypted notes) folded directly into `StackOutputs`.

## 4. Consensus & Mining (Pure PoW — Never Halts)

- **Pure Proof-of-Work**, Heaviest `U256` Cumulative Work chain selection, rolling Anti-51% `--max-reorg-depth` finality guard (default 100 blocks, clamped to `PRUNED_RETAIN_BLOCKS`).
- **CVE-2012-2459-Proof Merkle Tree**: Domain-separated leaves (`SKERV_MERKLE_LEAF_V2`), internal nodes (`SKERV_MERKLE_NODE_V2`), odd-node promotion (`SKERV_MERKLE_ODD_V2`, never duplicating odd leaves), and final leaf-count root commitment.
- **Upstream C++ RandomX (`randomx-rs`)**:
  - Domain-separated seed: `BLAKE3("SKERV_MAINNET_RANDOMX_V1" || seed_block_hash)` (blocks Monero/NiceHash cross-mining).
  - Epoch length: `2,048` blocks with a `64`-block lag, fork-accurate parent-chain seed resolution, and **2-epoch atomic-LRU cache** with thread-local verification VMs in `skrvd`.
  - `skrv-miner` defaults to Light Mode (~256 MiB RAM, optional `--fast` 2.1 GiB dataset), uses randomized nonces/extra-nonces, reloads `.rpc_cookie` automatically on 401, and avoids thrashing on full 4 MiB blocks.
- **Integer-Only Absolute ASERT (`i128` Fixed-Point, Zero `f64`)**:
  - Target spacing: `120` seconds; half-life: `3,600` seconds (1 hour = 30 blocks).
  - `MAINNET_INITIAL_TARGET` calibrated for single-CPU Block 1 launch; `MAINNET_MAX_TARGET` is 256x easier so difficulty can smoothly drop below genesis if hashrate falls.
  - Timestamp rule: `timestamp > MTP(11)` and `timestamp <= network_time + 900` (`i64` timestamps, Year-2038 immune).

## 5. Post-Quantum Networking, Hardened RPC, Storage & Launch OpSec

- **Dual Transport (`libp2p`)**: QUIC + TCP for clearnet; strict TCP-only + Noise + Yamux + RFC 1928 SOCKS5 bridge (`/onion3/` + IPv4/IPv6 + 15s timeout, zero clearnet UDP/DNS/Kademlia leaks) for Tor/I2P (`--proxy` / `--tor`).
- **Post-Quantum Encrypted Dandelion++ Stem (`ML-KEM-1024` + Cascaded `AES-256-GCM-SIV` + `XChaCha20-Poly1305`)**: Every node exchanges ephemeral ML-KEM-1024 keys on connect and wraps unicast outbound-only Stem relays in an independent PQ envelope, paired with `Anonymous` Gossipsub (BLAKE3 message IDs), validation before forwarding, cycle deduplication, 90% stem continuation, and 10-30s embargo timers.
- **Anti-DoS & Anti-Eclipse**: Headers-First PoW/target pre-validation, 24-hour IP-level + PeerId Misbehavior Auto-Banning (`PEER_BAN_THRESHOLD = 100`), max `16` outbound peers (1 per IPv4 `/16` or IPv6 `/48`), max `64` inbound peers (2 per subnet), strict Tor/clearnet isolation, Kademlia DHT + PEX + randomized-eviction `peers.dat` (2,048 max entries), bounded side-block storage (`256` max), and automatic stale-mempool eviction.
- **Storage (`redb`, Schema Version 1)**: Archival mode (default) retains full unpruned blocks for eternal IBD from Genesis plus historical stealth records; Pruned/Miner modes prune blocks beyond 2,048 blocks atomically inside `put_block`.
- **Hardened RPC Interface**: Mandatory atomic `0600` 256-bit `.rpc_cookie` Bearer auth (constant-time `subtle` verification), strict Anti-DNS-Rebinding `Host`/`Origin` enforcement, optional zero-TCP **Unix Domain Socket (`--rpc-unix`, mode `0600`)**, strict query limits (`1,000` blocks / `4,096` nullifiers, `X-Archival-Last-Height` pagination), and versioned `/status` metadata for third-party GUIs/explorers/pools.
- **Encrypted Wallet (`skrv-cli`)**: Offline 24-word BIP-39 generation, Argon2id (`128 MiB` RAM, 4 iterations, 32-byte salt) + Dual-AEAD encrypted `wallet.dat` (`0600`), encrypted reorg-safe incremental scan cache (`<wallet>.cache`, `0600`, auto-fallback to Block 0 on reorg), decoy-padded shuffled nullifier queries, `consolidate` command, `--max-fee` guard, and local Depth-40 Merkle path construction.
- **Zero-Leak Reproducible Builds**: `./scripts/build-clean.sh` and `.github/workflows/release.yml` remap all local paths, strip symbols, abort on panic, and build native Linux and Windows `.exe` binaries.
