# Skerv

Skerv (`SKRV`) is a PoW privacy coin written in Rust. No pre-mine, no elliptic curves, no trusted setup.

It uses RandomX for mining, hybrid ML-KEM-1024 + HQC-256 stealth addresses with AES-256-GCM-SIV and XChaCha20-Poly1305 note encryption, and Miden VM STARKs (BLAKE3-256 FRI) for fixed 2-in/2-out transactions. Supply caps at 20,999,999.8635 SKRV (10 SKRV initial subsidy, halving every 1,050,000 blocks, 120s target via integer ASERT).

Protocol details are in [SPEC.md](SPEC.md).

## Binaries

Everything is CLI-only right now:

- `skrvd` — full node (`pruned`, `archival`, or `miner` mode) + local RPC
- `skrv-miner` — CPU RandomX miner
- `skrv-cli` — offline wallet, watch-only scanner, and tx sender

## Build

Needs Rust, `cmake`, and `g++`:

```bash
./scripts/build-clean.sh
```

Tests:

```bash
cargo test --workspace --release
```

## Quick start (testnet)

```bash
export SKERV_WALLET_PASSWORD="change-me"

# create wallet offline
./target/release/skrv-cli --wallet wallet.dat init

# run archival node on a local unix socket (or omit --rpc-unix to bind 127.0.0.1:29472)
./target/release/skrvd --network testnet --mode archival --data-dir ./data --rpc-unix ./data/skrvd.sock

# mine (--light uses 256 MB RAM instead of 2.1 GB)
./target/release/skrv-miner --rpc-unix ./data/skrvd.sock --rpc-cookie ./data/.rpc_cookie --address <ADDR> --threads 2 --light

# check balance / send
./target/release/skrv-cli --wallet wallet.dat --rpc-unix ./data/skrvd.sock --rpc-cookie ./data/.rpc_cookie balance
./target/release/skrv-cli --wallet wallet.dat --rpc-unix ./data/skrvd.sock --rpc-cookie ./data/.rpc_cookie send --to <ADDR> --amount 1.25
```

For Tor-only P2P, run `skrvd` with `--tor --proxy 127.0.0.1:9050`.

## License

MIT or Apache-2.0.
