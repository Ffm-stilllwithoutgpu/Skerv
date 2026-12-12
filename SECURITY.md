# Security Model

This software is provided as-is, without warranty of any kind (see `MIT` / `Apache-2.0` license terms).

## Cryptographic Bounds & Trade-Offs

- **Stealth outputs**: FIPS 203 `ML-KEM-1024` + `BLAKE3-256` / `SHA3-512` key derivation + `AES-256-GCM-SIV` inside `XChaCha20-Poly1305` (160-byte constant note payload). Both AEAD layers derive keys from the same KEM shared secret (algorithm diversity, not independent secret material).
- **Transaction proofs**: stable `triton-vm 9.1.0` (`Stark::default()`) over Tip5 (320-bit / 5-element Goldilocks digests).
  - Soundness: verified at **160-bit conjectured security** (`security_level = 160`, FRI expansion factor 4).
  - Privacy: formal cryptographic zero-knowledge built into Triton VM's STARK prover (trace polynomial randomizers, randomized quotient segments, and extension-field FRI batch randomizer), combined with constant-path branchless input verification so dummy and real inputs produce identical execution trace shapes.
  - Witness material is redacted from `Debug` output and wiped via RAII volatile zeroization across all exit paths.
- **No forward secrecy for wallet keys**: As in Bitcoin and Monero, compromising a wallet's 24-word seed phrase reveals its transaction history, and exporting a view-only key permanently grants read access to incoming outputs for that wallet.

## Network & Node Protections

- **Tor / SOCKS5 isolation**: Running `skrvd --tor --proxy 127.0.0.1:9050` disables QUIC, system DNS, and Kademlia, enforces loopback-only OS dialing (`LoopbackOnlyTransport`), hides listen addresses in Identify, isolates `node_tor.key` and `peers_tor.dat` from clearnet identity state, binds strictly to `127.0.0.1`, and routes all outbound dials over SOCKS5 with a numeric proxy address. Note: on multi-user hosts, the local loopback SOCKS5 bridge socket is briefly exposed on `127.0.0.1` during connection setup.
- **P2P DoS defenses**: Pre-handshake connection limits, single connection per peer, per-subnet caps (IPv4 `/16`, IPv6 `/48`), validate-before-forward gossipsub, cheap structural/PoW pre-checks before off-lock STARK/RandomX verification, mandatory ASERT and PoW checks during header sync, per-peer request rate limits, 24-hour IP/PeerId banning, and tried-only `peers.dat` persistence with per-subnet caps.
- **Dandelion++**: Outbound-only stem forwarding encrypted with hourly-rotated ephemeral `ML-KEM-1024` + dual-AEAD keys (no unencrypted stem downgrade), stored in a private node stempool excluded from periodic fluff rebroadcasts, with a bounded embargo queue that fluffs over Anonymous Gossipsub if stem relay times out.
- **RPC isolation**: Bound to `127.0.0.1` or a mode-`0600` Unix socket (`--rpc-unix`), protected by a random 256-bit `.rpc_cookie` Bearer token (constant-time BLAKE3 digest comparison) and strict `Host`/`Origin` header checks. Anyone holding `.rpc_cookie` has full local RPC access (including `/dial`).

## Wallet Storage & Scanning

- `wallet.dat` encrypts the 24-word seed phrase with Argon2id (128 MiB RAM, 4 iterations, 32-byte salt) + `AES-256-GCM-SIV` + `XChaCha20-Poly1305` (randomized atomic write + fsync, mode `0600` on Unix). The public receiving address is stored unencrypted in `wallet.dat` so `skrv-cli address` works without unlocking.
- `<wallet>.cache` (v4) stores synced note metadata and incremental Depth-31 Merkle authentication paths encrypted with a key derived from both the wallet's Argon2id master key and view key (atomic write, mode `0600`). It never stores `spend_secret`.
- `<wallet>.contacts` stores local address book aliases encrypted with the wallet's master key.
- Secret prompts (`password`, `mnemonic`, `view_key`) read interactively without terminal echo by default.
- Depth-31 Merkle paths are updated locally during scanning. Nullifier queries to remote RPCs are padded with canonical Tip5 dummy nullifiers to coarse multiples of 64 and shuffled, though querying an untrusted remote node still reveals a bounded anonymity set of queried nullifiers.

## Clean CI Builds

Release binaries are built in GitHub Actions (`.github/workflows/release.yml`) or locally via `./scripts/build-clean.sh` with symbol stripping, `CARGO_ENCODED_RUSTFLAGS` path prefix remapping (`--remap-path-prefix`), C/C++ `-ffile-prefix-map`, post-build host-path string checks, and SHA-256 checksums. CI toolchain versions can vary over time; these builds strip local host paths rather than providing bit-for-bit Guix reproducibility.
