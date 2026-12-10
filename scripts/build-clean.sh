#!/usr/bin/env bash
# Zero-Leak Reproducible Release Builder for Skerv (SKRV).
# Remaps $HOME, $CARGO_HOME, and workspace paths so neither username nor local paths
# appear anywhere inside the compiled binaries, then verifies with `strings`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

USER_NAME="$(whoami)"
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"

export RUSTFLAGS="--remap-path-prefix=${CARGO_DIR}=/cargo --remap-path-prefix=${REPO_ROOT}=/skerv --remap-path-prefix=${HOME}=/build -C force-frame-pointers=no"

echo "[skerv] Building stripped zero-leak release binaries..."
cargo build --release --bins

echo "[skerv] Verifying zero path/username leaks in compiled binaries..."
for bin in target/release/skrvd target/release/skrv-miner target/release/skrv-cli; do
    ls -lh "$bin"
    if strings "$bin" | grep -F -e "$USER_NAME" -e "$HOME" -e "$REPO_ROOT" >/dev/null; then
        echo "[FAIL] Sensitive path or username detected in $bin!"
        strings "$bin" | grep -F -e "$USER_NAME" -e "$HOME" -e "$REPO_ROOT" | head -n 5
        exit 1
    fi
done

echo "[PASS] Zero local paths or usernames found in skrvd, skrv-miner, and skrv-cli!"
sha256sum target/release/skrvd target/release/skrv-miner target/release/skrv-cli
