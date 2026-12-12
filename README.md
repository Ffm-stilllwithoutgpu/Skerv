# Skerv

Open-source Rust implementation of the Skerv (`SKRV`) Proof-of-Work privacy protocol.

- Consensus: RandomX PoW, integer ASERT difficulty (120s target, 1h half-life), 20,999,999.8635 SKRV supply cap (10 SKRV initial subsidy, halving every 1,050,000 blocks, 0 SKRV genesis).
- Privacy & cryptography: FIPS 203 ML-KEM-1024 stealth addresses (Base58, `skrv1...` mainnet / `skrvt1...` testnet), AES-256-GCM-SIV + XChaCha20-Poly1305 note encryption, and fixed 2-in/2-out transactions verified with `triton-vm 9.1.0` (160-bit conjectured security, formal zero-knowledge STARKs over Tip5).
- Networking: `libp2p` (QUIC + TCP/Noise/Yamux), optional Tor/SOCKS5 isolation (`--tor --proxy`), and encrypted Dandelion++ relay with an isolated stempool.

Protocol parameters and trade-offs are documented in [SPEC.md](SPEC.md). Security model details are in [SECURITY.md](SECURITY.md).

## Binaries

CLI binaries (prebuilt Linux x86_64 and Windows `.exe` builds are attached to releases):

- `skrvd` — full node (`archival` by default; also `pruned` or `miner`) + authenticated local RPC
- `skrv-miner` — CPU RandomX miner (Light mode ~256 MB RAM by default, `--fast` for 2.1 GB dataset)
- `skrv-cli` — offline wallet, watch-only scanner, history viewer, and transaction sender

## Build

Requires Rust, `cmake`, and `g++`:

```bash
./scripts/build-clean.sh
```

Run tests:

```bash
cargo test --workspace --release --locked
```

## Quick start

`skrvd`, `skrv-cli`, and `skrv-miner` default to mainnet (`19471` P2P, `127.0.0.1:19472` RPC) and store data in `~/.skerv` (`%APPDATA%\skerv` on Windows). Pass `--network testnet` to all three binaries for testnet (`29471` / `29472`, `~/.skerv/testnet`, `skrvt1...` addresses).

```bash
# create a wallet offline (prompts for password without echo)
skrv-cli --wallet wallet.dat init

# run a node (pass --bootstrap <multiaddr> to connect to peers)
skrvd

# mine (~256 MB RAM; add --fast for 2.1 GB dataset, or save address in ~/.skerv/miner.address)
skrv-miner --address-file miner.address --threads 2

# check balance, manage local encrypted contacts, send, or merge notes
skrv-cli --wallet wallet.dat address --fingerprint
skrv-cli --wallet wallet.dat contacts add alice <skrv1_ADDR>
skrv-cli --wallet wallet.dat balance
skrv-cli --wallet wallet.dat history
skrv-cli --wallet wallet.dat send --to alice --amount 1.25
skrv-cli --wallet wallet.dat consolidate
```

For Tor-only P2P, run `skrvd --tor --proxy 127.0.0.1:9050`.

## License

MIT or Apache-2.0.
