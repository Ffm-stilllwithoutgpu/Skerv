# Skerv (SKRV) Protocol Specification

## 1. Constants & Network Parameters

| Parameter | Value |
|---|---|
| Name / Ticker | Skerv / SKRV |
| Protocol / RPC / DB Schema Version | `1` / `1` / `1` (reported by `/status`, checked in `redb`) |
| Atomic Units | `1 SKRV = 100,000,000` atomic units (`10^8`) |
| Network Magic | Mainnet: `0x53 0x4B 0x52 0x56` (`SKRV`), Testnet: `0x53 0x4B 0x56 0x54` (`SKVT`) |
| Default Ports | Mainnet: P2P `19471`, RPC `127.0.0.1:19472`; Testnet: `29471`, `29472` |
| Genesis (Height 0) | `0 SKRV` reward, timestamp `1796980800` (`2026-12-11 09:20:00 UTC`) |

## 2. Supply & Dynamic Fee Band

- **Supply cap**: `20,999,999.86350000 SKRV` (`2,099,999,986,350,000` atomic units), computed with `u64` right-shifts (`INITIAL_BLOCK_SUBSIDY >> era`).
- **Emission**: `10 SKRV` starting at height 1, halving every `1,050,000` blocks across `30` active eras (~120 years at 120s blocks), then `0` subsidy.
- **Coinbase verification**: Each coinbase discloses its one-time stealth `owner_pk` and `randomness` so nodes verify `output.commitment == zk_note_commitment(expected_reward, height + 60, owner_pk, randomness)`. Zero-reward blocks must not contain a coinbase output.
- **Dynamic fee band**:
  - Floor: `0.00001 SKRV` (`1,000` atomic units).
  - Target block size: `2 MiB`; hard max: `4 MiB`.
  - Block reference fee (`uniform_fee`) adjusts up to `+/- 12.5%` per block based on previous block size vs `2 MiB`, clamped to `[FEE_FLOOR, EXACT_MAX_SUPPLY / 1000]`.
  - Transactions included in block `H` must pay a fee within `[uniform_fee, 2 * uniform_fee]`. Wallets target `uniform_fee`, keeping normal fees identical while allowing pending transactions to survive downward fee ticks after congestion.
- **Fee smoothing**: Collected fees from block `H` enter a 100-slot FIFO ring buffer and pay `F / 100` to blocks `H+1 ..= H+100` (with `F % 100` added to `H+1`). Miners do not collect fees from their own block.

## 3. Stealth Addressing, Commitment Tree & STARK Circuit

- **Stealth addresses**:
  - Base58-encoded `skrv1...` string containing an `ML-KEM-1024` encapsulation key (`1,568 B`), `spend_root` (`32 B`), and an 8-byte checksum (`BLAKE3[..4] || SHA3-512[..4]`). Addresses are ~2,200 characters due to the ML-KEM-1024 public key size.
  - Senders run `ML-KEM-1024.Encaps` (`1,568 B` ciphertext), combine `(shared_secret || ciphertext)` with `BLAKE3-256` and `SHA3-512`, derive a 1-byte view tag and one-time `owner_pk`, and encrypt the 112-byte padded note with `AES-256-GCM-SIV` inside `XChaCha20-Poly1305` (`144 B` fixed ciphertext, AAD over `commitment || view_tag || kem_ciphertext`).
  - Watch-only keys (`skrvview1...`) contain `(mlkem_seed || spend_root)` without `spend_secret`, allowing incoming output scanning without spend capability.
- **Append-Only Commitment List (AOCL) & nullifiers**:
  - Depth-40 Eidos Merkle tree (`2^40` leaf capacity) tracked on nodes via a 1,280-byte incremental frontier (`AoclFrontier`).
  - Spent nullifiers are indexed in `redb` (`NULLIFIERS_TABLE`, zero false positives) with a rolling BLAKE3 commitment in block state and per-height undo logs (`BLOCK_NULLIFIERS_TABLE`) for reorganizations.
  - Anchor window: last `16` blocks (~32 minutes). Transfer outputs enforce `unlock_height >= anchor_height + 26` (~52 minutes from anchor, ensuring at least `10` confirmations even on the oldest valid anchor). Coinbase outputs lock for `60` blocks.
- **Transaction format & trade-offs**:
  - Fixed 2-in / 2-out shape; real and dummy inputs/outputs have identical wire layouts, randomized slot ordering, and no plaintext dummy marker. Trade-off: spending more than two notes requires running `skrv-cli consolidate` first.
- **STARK verification (`SKERV_TX_PROGRAM`)**:
  - Implemented on `miden-vm 1.0.0-rc.2` requiring `HashFunction::Blake3_256` and zero precompiles.
  - Enforces Depth-40 Merkle membership (`mtree_verify`), hash-based ownership (`spend_secret -> spend_root -> owner_pk`), input commitment opening, input and output maturity bounds, leaf-bound nullifier derivation and uniqueness, unsigned range bounds (`<= EXACT_MAX_SUPPLY`), 64-bit value conservation (`in0 + in1 == out0 + out1 + fee`), output commitment uniqueness, and `outputs_payload_hash` binding.
  - **Security & privacy bounds**: `miden-vm 1.0.0-rc.2` verifies at **96-bit conjectured FRI soundness** (lower than ML-KEM-1024's 256-bit confidentiality margin) and does not yet include formal FRI zero-knowledge; `blind_trace` adds 48 rounds of CSPRNG trace blinding plus 2 random depth-40 Merkle verifications as a practical trace-obfuscation layer.

## 4. Proof-of-Work & Consensus

- **Fork choice**: Heaviest `U256` cumulative work. Automatic reorganizations operate across the retained snapshot window (`2,048` blocks). Like any Proof-of-Work chain, a majority hashrate attacker can reorganize blocks beyond coinbase/transfer maturity.
- **Merkle tree**: Domain-separated transaction Merkle tree (`SKERV_MERKLE_LEAF_V2`, `SKERV_MERKLE_NODE_V2`, `SKERV_MERKLE_ODD_V2` without duplicating odd leaves, plus final leaf-count binding).
- **RandomX (`randomx-rs`)**:
  - Seed key: `BLAKE3("SKERV_MAINNET_RANDOMX_V1" || seed_block_hash)` (or `TESTNET`).
  - Epoch length: `2,048` blocks with a `64`-block lag; 2-epoch LRU cache in Light mode.
- **ASERT difficulty**:
  - Pure `i128` fixed-point cubic polynomial (no floating-point math).
  - Target spacing: `120` seconds; half-life: `3,600` seconds (30 blocks).
  - Timestamps must satisfy `timestamp > MTP(11)` and `timestamp <= local_time + 7200` (2 hours).

## 5. Networking, Storage & RPC

- **P2P (`libp2p`)**:
  - Clearnet: QUIC and TCP + Noise + Yamux with Kademlia DHT and Peer Exchange (PEX).
  - Tor/proxy mode (`--tor` / `--proxy`): TCP + Noise + Yamux only, bound to `127.0.0.1`, routing outbound dials through RFC 1928 SOCKS5 with Kademlia disabled.
  - Pre-handshake connection limits, per-subnet outbound/inbound caps (IPv4 `/16`, IPv6 `/48`), validate-before-forward gossipsub (`Anonymous` mode with BLAKE3 message IDs), per-peer sync/PEX rate limits, 24-hour IP/PeerId misbehavior bans, persistent `node.key`, and tried-only `peers.dat` with 30-day expiry.
  - Dandelion++ stem relays require completed ephemeral `ML-KEM-1024` + dual-AEAD key exchange with outbound peers (no unencrypted stem fallback).
- **Storage (`redb`)**:
  - `archival` (default) retains full blocks and stealth output records for wallet scanning and IBD. `pruned` and `miner` modes prune old block bodies beyond `2,048` blocks.
  - Side-chain storage is capped at `256` blocks, evicting leaf side blocks with lowest cumulative work first while preserving branch ancestors.
- **Local RPC**:
  - Bound to `127.0.0.1` (or Unix socket via `--rpc-unix`, mode `0600`) with constant-time 256-bit `.rpc_cookie` Bearer authentication, `Host`/`Origin` validation, and `/status` exposing protocol/RPC versions and fee parameters.
