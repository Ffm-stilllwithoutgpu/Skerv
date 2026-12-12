#!/usr/bin/env bash
# Clean release builder for Skerv (SKRV).
# Remaps $HOME, $CARGO_HOME, and workspace paths so local paths and usernames
# are not embedded in the compiled binaries, then checks with `strings -a`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

USER_NAME="$(whoami)"
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
SEP=$'\x1f'

# rustc applies the last matching --remap-path-prefix rule, so broader prefixes
# ($HOME) must come before more specific subpaths ($CARGO_DIR, $REPO_ROOT).
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${HOME}=/build${SEP}--remap-path-prefix=${CARGO_DIR}=/cargo${SEP}--remap-path-prefix=${REPO_ROOT}=/skerv${SEP}-C${SEP}force-frame-pointers=no"
export CFLAGS="-ffile-prefix-map=${REPO_ROOT}=/skerv -ffile-prefix-map=${CARGO_DIR}=/cargo -ffile-prefix-map=${HOME}=/build"
export CXXFLAGS="${CFLAGS}"

echo "[skerv] Building stripped release binaries..."
cargo build --release --locked --bins

echo "[skerv] Checking compiled binaries for local path strings..."
for bin in target/release/skrvd target/release/skrv-miner target/release/skrv-cli; do
    ls -lh "$bin"
    if strings -a "$bin" | grep -F -e "/${USER_NAME}/" -e "$HOME" -e "$REPO_ROOT" >/dev/null; then
        echo "[FAIL] Local path string found in $bin"
        strings -a "$bin" | grep -F -e "/${USER_NAME}/" -e "$HOME" -e "$REPO_ROOT" | head -n 5
        exit 1
    fi
done

echo "[PASS] No local path strings found in skrvd, skrv-miner, or skrv-cli."
sha256sum target/release/skrvd target/release/skrv-miner target/release/skrv-cli
