# Skerv

Skerv (`SKRV`) is a PoW privacy coin written in Rust. No pre-mine, no elliptic curves, no trusted setup.

It uses RandomX for mining, FIPS 203 ML-KEM-1024 stealth addresses with AES-256-GCM-SIV and XChaCha20-Poly1305 note encryption, and Miden VM STARKs (BLAKE3-256 FRI) for fixed 2-in/2-out transactions. Supply caps at 20,999,999.8635 SKRV (10 SKRV initial subsidy, halving every 1,050,000 blocks, 120s target via integer ASERT, 0.00001 SKRV fee floor).

Protocol details are in [SPEC.md](SPEC.md).

## Binaries

Everything is CLI-only (prebuilt Linux and Windows `.exe` binaries are attached to releases):

- `skrvd` — full node (`archival` by default; also `pruned` or `miner`) + local cookie-auth RPC
- `skrv-miner` — CPU RandomX miner (~256 MB RAM by default, `--fast` for 2.1 GB dataset)
- `skrv-cli` — offline wallet, watch-only scanner, encrypted incremental sync cache, and tx sender

## Build

Needs Rust, `cmake`, and `g++`:

```bash
./scripts/build-clean.sh
```

Tests:

```bash
cargo test --workspace --release
```

## Quick start

`skrvd` runs on mainnet (`19471` P2P / `127.0.0.1:19472` RPC) in `archival` mode by default. Pass `--network testnet` for testing (`29471` / `29472`).

```bash
export SKERV_WALLET_PASSWORD="change-me"

# create wallet offline
skrv-cli --wallet wallet.dat init

# run full node (or add --rpc-unix ./skerv-data/skrvd.sock on Linux/macOS)
skrvd

# mine (~256 MB RAM; add --fast for 2.1 GB RandomX dataset)
skrv-miner --address <ADDR> --threads 2

# check balance / send / consolidate (caches scan state in wallet.dat.cache; pass --no-cache to rescan)
skrv-cli --wallet wallet.dat balance
skrv-cli --wallet wallet.dat send --to <ADDR> --amount 1.25
skrv-cli --wallet wallet.dat consolidate
```

For Tor-only P2P, run `skrvd` with `--tor --proxy 127.0.0.1:9050`.

## License

MIT or Apache-2.0.
