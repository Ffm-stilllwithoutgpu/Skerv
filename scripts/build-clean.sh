#!/usr/bin/env bash
# Clean release builder for Skerv (SKRV).
# Remaps $HOME, $CARGO_HOME, and workspace paths so local paths and usernames
# are not embedded in the compiled binaries, then checks with `strings`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

USER_NAME="$(whoami)"
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"

export RUSTFLAGS="--remap-path-prefix=${CARGO_DIR}=/cargo --remap-path-prefix=${REPO_ROOT}=/skerv --remap-path-prefix=${HOME}=/build -C force-frame-pointers=no"

echo "[skerv] Building stripped release binaries..."
cargo build --release --locked --bins

echo "[skerv] Checking compiled binaries for local path strings..."
for bin in target/release/skrvd target/release/skrv-miner target/release/skrv-cli; do
    ls -lh "$bin"
    if strings "$bin" | grep -F -e "$USER_NAME" -e "$HOME" -e "$REPO_ROOT" >/dev/null; then
        echo "[FAIL] Local path or username string found in $bin"
        strings "$bin" | grep -F -e "$USER_NAME" -e "$HOME" -e "$REPO_ROOT" | head -n 5
        exit 1
    fi
done

echo "[PASS] No local path or username strings found in skrvd, skrv-miner, or skrv-cli."
sha256sum target/release/skrvd target/release/skrv-miner target/release/skrv-cli
