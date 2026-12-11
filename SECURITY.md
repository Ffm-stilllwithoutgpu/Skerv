# Security & Privacy Model

Skerv (`SKRV`) is designed as an immutable, post-quantum, privacy-preserving Proof-of-Work protocol.

## Cryptographic Guarantees

- **Post-Quantum Stealth Addressing**: FIPS 203 ML-KEM-1024 + dual-hash combiner (`BLAKE3-256` + `SHA3-512`) + constant-size Cascaded Dual-AEAD (`AES-256-GCM-SIV` + `XChaCha20-Poly1305`) encrypted notes. Public addresses never appear on-chain.
- **Full-Soundness Zero-Knowledge Proofs**: Every fixed 2-in / 2-out transaction is verified inside Miden VM 1.0 (`SKERV_TX_PROGRAM_V3`) with 48-round CSPRNG trace blinding, branchless input verification, and mandatory BLAKE3-256 FRI commitments (no elliptic curves, no trusted setup):
  - Depth-40 Merkle membership (`mtree_verify`, 1.1 trillion note capacity)
  - Hash-based ownership (`spend_secret -> spend_root -> owner_pk`)
  - Input and output maturity enforcement (`unlock_height <= anchor_height`, output unlock `>= anchor_height + 26`)
  - Faerie-Gold-proof deterministic unlinkable nullifier derivation
  - Unsigned range checks (`<= 20,999,999.86350000 SKRV`), exact 64-bit value conservation, and ciphertext non-malleability binding
- **Network Anonymity**:
  - Use `--tor` (or `--proxy 127.0.0.1:9050`) to isolate all P2P traffic over TCP + Noise + Yamux via RFC 1928 SOCKS5 with `/onion3/` support, zero QUIC/clearnet DNS leaks, and `127.0.0.1`-only listening.
  - PQ-encrypted unicast Dandelion++ (`ML-KEM-1024` + Dual-AEAD) forwards transactions exclusively to outbound peers before Anonymous Gossipsub Fluff broadcast.
  - Local RPC is strictly bound to `127.0.0.1` (or `--rpc-unix` mode `0600`) with mandatory constant-time 256-bit `.rpc_cookie` Bearer authentication and Anti-DNS-Rebinding checks.
- **Wallet Security**:
  - `wallet.dat` is encrypted with Argon2id (`128 MiB`, 4 iterations) + Cascaded Dual-AEAD (`0600` permissions on Unix) and keys are zeroized in memory on drop.
  - Encrypted incremental scan cache (`<wallet>.cache`, `0600`, zero `spend_secret`) auto-recovers on reorgs, while Depth-40 Merkle paths are built 100% locally and nullifier RPC checks are decoy-padded and shuffled.

## Reproducible Zero-Leak Builds

Always build release binaries using `./scripts/build-clean.sh` or the included GitHub Actions workflow (`.github/workflows/release.yml`), which strips symbols, enables `panic = "abort"`, remaps all local filesystem paths, and verifies zero path/username leaks with `strings`.
