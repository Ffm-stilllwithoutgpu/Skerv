# Security & Privacy Model

Skerv (`SKRV`) is designed as an immutable, post-quantum, privacy-preserving Proof-of-Work protocol.

## Cryptographic Guarantees

- **Post-Quantum Stealth Addressing**: FIPS 203 ML-KEM-768 + BLAKE3 domain separation + constant-size XChaCha20-Poly1305 encrypted notes. Public addresses never appear on-chain.
- **Full-Soundness Zero-Knowledge Proofs**: Every 2-in / 2-out transaction is verified inside Miden VM 1.0 (`SKERV_TX_PROGRAM_V1`) over Plonky3 with BLAKE3-256 FRI commitments (no elliptic curves, no trusted setup):
  - Depth-40 Merkle membership (`mtree_verify`, 1.1 trillion note capacity)
  - Hash-based ownership (`spend_secret -> spend_root -> owner_pk`)
  - Maturity enforcement (`unlock_height <= anchor_height`)
  - Deterministic unlinkable nullifier derivation
  - 51-bit unsigned range checks (`<= 20,999,999.86350000 SKRV`) and exact 64-bit value conservation
- **Network Anonymity**:
  - Use `--tor` (or `--proxy 127.0.0.1:9050`) to isolate all P2P traffic over RFC 1928 SOCKS5 with remote `.onion` resolution and `127.0.0.1`-only listening.
  - Private unicast Dandelion++ forwards transactions exclusively to outbound peers before Fluff broadcast.
  - Local RPC is strictly bound to `127.0.0.1`.
- **Wallet Security**:
  - `wallet.dat` is encrypted with Argon2id + XChaCha20-Poly1305 AEAD (`0600` permissions on Unix) and keys are zeroized in memory on drop.
  - Archival scanning reconstructs the Depth-40 Merkle tree 100% locally so leaf indices are never queried from remote nodes.

## Reproducible Zero-Leak Builds

Always build release binaries using `./scripts/build-clean.sh` or the included GitHub Actions workflow (`.github/workflows/release.yml`), which strips symbols, enables `panic = "abort"`, remaps all local filesystem paths, and verifies zero path/username leaks with `strings`.
