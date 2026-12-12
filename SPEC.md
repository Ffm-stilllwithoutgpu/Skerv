# Skerv (SKRV) Protocol Specification

## 1. Constants & Network Parameters

| Parameter | Value |
|---|---|
| Name / Ticker | Skerv / SKRV |
| Protocol / RPC / DB Schema Version | `1` / `1` / `3` (reported by `/status`, checked in `redb`) |
| Atomic Units | `1 SKRV = 100,000,000` atomic units (`10^8`) |
| Network Magic | Mainnet: `0x53 0x4B 0x52 0x56` (`SKRV`), Testnet: `0x53 0x4B 0x56 0x54` (`SKVT`) |
| Default Ports | Mainnet: P2P `19471`, RPC `127.0.0.1:19472`; Testnet: `29471`, `29472` |
| Default Data Dir | Mainnet: `~/.skerv` (`%APPDATA%\skerv`); Testnet: `~/.skerv/testnet` (`%APPDATA%\skerv\testnet`) |
| Genesis (Height 0) | `0 SKRV` reward, timestamp `1796980800` (`2026-12-11 09:20:00 UTC`) |

## 2. Supply & Dynamic Fee Band

- **Supply cap**: `20,999,999.86350000 SKRV` (`2,099,999,986,350,000` atomic units), computed with `u64` right-shifts (`INITIAL_BLOCK_SUBSIDY >> era`).
- **Emission**: `10 SKRV` starting at height 1, halving every `1,050,000` blocks across `30` active eras (~120 years at 120s blocks), then `0` subsidy.
- **Coinbase verification**: Each coinbase discloses its one-time stealth `owner_pk` and `randomness` so nodes verify `output.commitment == zk_note_commitment(expected_reward, height + 60, owner_pk, randomness)`. Zero-reward blocks must not contain a coinbase output.
- **Dynamic fee band**:
  - Floor: `0.00001 SKRV` (`1,000` atomic units).
  - Target block weight: `2 MiB`; hard serialized block max: `4 MiB`.
  - Block reference fee (`uniform_fee`) adjusts up to `+/- 12.5%` per block based on deterministic block weight (`CONSENSUS_TX_WEIGHT_BYTES = 65,536` per non-coinbase transaction) vs `2 MiB`, clamped to `[FEE_FLOOR, EXACT_MAX_SUPPLY / 1000]`. Using fixed per-transaction consensus weight prevents fee-controller manipulation through proof size variance.
  - Transactions included in block `H` must pay a fee within `[uniform_fee, 2 * uniform_fee]`. Mempool admission accepts `[7/8 * uniform_fee, 2 * uniform_fee]` so transactions survive single-block fee adjustments; wallets target `uniform_fee`.
- **Fee smoothing**: Collected fees from block `H` enter a 100-slot FIFO ring buffer and pay `F / 100` to blocks `H+1 ..= H+100` (with `F % 100` added to `H+1`). Miners do not collect fees from their own block.

## 3. Stealth Addressing, Commitment Tree & STARK Circuit

- **Stealth addresses**:
  - Network-separated Base58 strings: `skrv1...` (mainnet) and `skrvt1...` (testnet), containing a validated FIPS 203 `ML-KEM-1024` encapsulation key (`1,568 B`), Tip5 `spend_root` (`40 B`), and an 8-byte checksum (`BLAKE3[..4] || SHA3-512[..4]`). Addresses are ~2,213 characters due to the ML-KEM-1024 public key size.
  - Senders run `ML-KEM-1024.Encaps` (`1,568 B` ciphertext), combine `(shared_secret || ciphertext)` with `BLAKE3-256` and `SHA3-512`, derive a 1-byte view tag and one-time `owner_pk`, and encrypt the 128-byte padded note with `AES-256-GCM-SIV` inside `XChaCha20-Poly1305` (`160 B` fixed ciphertext, AAD over `commitment || view_tag || kem_ciphertext`). Both creation and scanning reject notes with `amount > EXACT_MAX_SUPPLY` or `unlock_height >= Goldilocks prime P`.
  - Watch-only keys (`skrvview1...` / `skrvtview1...`) contain `(mlkem_seed || spend_root)` without `spend_secret`, allowing incoming output scanning without spend capability.
- **Append-Only Commitment List (AOCL) & nullifiers**:
  - Depth-31 Tip5 Merkle tree (`2^31` leaf capacity, ~2.15 billion notes) tracked on nodes via a 1,240-byte incremental frontier (`AoclFrontier`). Wallets update owned note authentication paths incrementally (`WALLET_CACHE_VERSION = 4`) without storing historical AOCL leaves.
  - Spent nullifiers are 40-byte canonical Tip5 digests indexed in `redb` (`NULLIFIERS_TABLE`, zero false positives) with a rolling BLAKE3 commitment in block state and per-height undo logs (`BLOCK_NULLIFIERS_TABLE`) for reorganizations.
  - Anchor window: last `10` blocks (~20 minutes). Transfer outputs enforce `unlock_height >= anchor_height + 20` (~40 minutes from anchor, ensuring at least `10` confirmations even on the oldest valid anchor). Coinbase outputs lock for `60` blocks.
- **Transaction format & trade-offs**:
  - Fixed 2-in / 2-out shape; real and dummy inputs/outputs have identical wire layouts, randomized slot ordering, and no plaintext dummy marker. Trade-off: spending more than two notes requires running `skrv-cli consolidate` first.
- **STARK verification (`SKERV_TX_PROGRAM`)**:
  - Implemented on stable `triton-vm 9.1.0` (`Stark::default()`: **160-bit conjectured security**, FRI expansion factor 4, Tip5 algebraic hash, formal cryptographic zero-knowledge via randomized trace columns, randomized quotient segments, and extension-field FRI batch randomizers).
  - Proofs use canonical fixed-width framing (`version: u16 LE || len: u32 LE || triton_proof`, strictly bounded by `MAX_STARK_PROOF_SIZE`).
  - Constant-path execution enforces Depth-31 Merkle membership (`merkle_step` x 31), hash-based ownership (`spend_secret -> spend_root -> owner_pk`), input commitment opening, input and output maturity bounds, leaf-bound nullifier derivation and uniqueness, unsigned range bounds (`<= EXACT_MAX_SUPPLY`), overflow-free value conservation (`in0 + in1 == out0 + out1 + fee`), output commitment uniqueness, and full 256-bit `outputs_payload_hash` binding via `Claim::input`.

## 4. Proof-of-Work & Consensus

- **Fork choice**: Heaviest `U256` cumulative work. Automatic reorganizations operate across the retained snapshot window (`2,048` blocks). Like any Proof-of-Work chain, a majority hashrate attacker can reorganize blocks beyond coinbase/transfer maturity.
- **Block commitments**:
  - `tx_merkle_root`: domain-separated Merkle tree (`SKERV_MERKLE_LEAF_V2`, `SKERV_MERKLE_NODE_V2`, `SKERV_MERKLE_ODD_V2` without odd-leaf duplication, plus final leaf-count binding) over `coinbase.canonical_bytes()` and non-coinbase `txid()` values.
  - `witness_merkle_root`: domain-separated Merkle tree over non-coinbase `Transaction::witness_hash()` values (STARK proofs and encrypted stealth output payloads), committed inside the 212-byte header `pow_preimage()`.
- **RandomX (`randomx-rs`)**:
  - Seed key: `BLAKE3("SKERV_MAINNET_RANDOMX_V1" || seed_block_hash)` (or `TESTNET`).
  - Epoch length: `2,048` blocks with a `64`-block lag; 2-epoch LRU cache in Light mode (evicting old Fast-mode datasets before allocating the next epoch to cap RAM usage).
- **ASERT difficulty**:
  - Pure `i128` fixed-point cubic polynomial (no floating-point math).
  - Target spacing: `120` seconds; half-life: `3,600` seconds (30 blocks).
  - Timestamps must satisfy `timestamp > MTP(11)` and `timestamp <= local_time + 7200` (2 hours).

## 5. Networking, Storage & RPC

- **P2P (`libp2p`)**:
  - Clearnet: QUIC and TCP + Noise + Yamux with network-scoped Kademlia DHT (`/skerv/{magic}/kad/1.0.0`) and Peer Exchange (PEX).
  - Sync protocol: length-prefixed canonical `bincode` (`/sync/3.0.0`, 4 MiB request / 10 MiB response).
  - Tor/proxy mode (`--tor` / `--proxy`): TCP + Noise + Yamux wrapped in a loopback-only OS transport (`LoopbackOnlyTransport`), bound strictly to `127.0.0.1`, routing outbound dials through RFC 1928 SOCKS5 (numeric proxy address only), with Kademlia disabled, Identify listen addresses hidden, and separate `node_tor.key` / `peers_tor.dat` state.
  - Pre-handshake connection limits, single connection per peer, per-subnet outbound/inbound caps (IPv4 `/16`, IPv6 `/48`), validate-before-forward gossipsub (`Anonymous` mode with BLAKE3 message IDs), per-peer sync/PEX rate limits, 24-hour IP/PeerId misbehavior bans, persistent identity keys, and tried-only `peers.dat` with per-subnet caps and 30-day expiry.
  - Dandelion++ stem relays use an isolated node stempool (excluded from fluff rebroadcasts), bounded 32 MiB embargo queue, and hourly ephemeral `ML-KEM-1024` + dual-AEAD P2P keys (no unencrypted stem fallback).
- **Storage (`redb`)**:
  - Schema version `3` persists `node_mode` (`archival`, `pruned`, `miner`) and rejects reopening a pruned database in `archival` mode.
  - `archival` (default) retains full blocks and stealth output records for wallet scanning and IBD. `pruned` and `miner` modes prune old block bodies beyond `2,048` blocks.
  - Side-chain storage is capped at `2,048` blocks, validating block transactions before storage and protecting the full ancestor chain of the highest-work competing fork during eviction.
- **Local RPC**:
  - Bound to `127.0.0.1` (or Unix socket via `--rpc-unix`, mode `0600`) with constant-time BLAKE3-hashed 256-bit `.rpc_cookie` Bearer authentication, `Host`/`Origin` validation, and `/status` exposing protocol/RPC versions, network, mode, and fee parameters.
