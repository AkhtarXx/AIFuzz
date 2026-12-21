#!/usr/bin/env bash
# Install rustup nightly + cargo-fuzz for the AIFuzz Rust adapter (Colab/CI/Linux).
# Idempotent: re-running skips anything already installed.
set -euo pipefail

if [ -f "$HOME/.cargo/env" ]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
export PATH="$HOME/.cargo/bin:$PATH"

if ! command -v rustup >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
  echo "[setup_rust] installing rustup (nightly, minimal profile)..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
    sh -s -- -y --default-toolchain nightly --profile minimal --no-modify-path
  if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
  fi
  export PATH="$HOME/.cargo/bin:$PATH"
else
  echo "[setup_rust] rustup/cargo already present"
fi

if command -v rustup >/dev/null 2>&1; then
  if rustup toolchain list 2>/dev/null | grep -q '^nightly'; then
    echo "[setup_rust] nightly toolchain already installed"
  else
    echo "[setup_rust] installing nightly toolchain..."
    rustup toolchain install nightly --profile minimal
  fi
else
  echo "[setup_rust] warning: rustup not found; relying on existing cargo nightly" >&2
fi

if command -v cargo >/dev/null 2>&1 && cargo fuzz --version >/dev/null 2>&1; then
  echo "[setup_rust] cargo-fuzz already installed"
else
  echo "[setup_rust] installing cargo-fuzz..."
  cargo install cargo-fuzz --locked
fi

if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1 && \
   ! command -v clang >/dev/null 2>&1; then
  echo "[setup_rust] warning: no C compiler/linker found; install build-essential or clang" >&2
fi

echo "[setup_rust] toolchain:"
rustup --version 2>/dev/null | head -1 || true
cargo --version 2>/dev/null | head -1 || true
cargo +nightly --version 2>/dev/null | head -1 || cargo --version 2>/dev/null | head -1 || true
cargo fuzz --version 2>/dev/null | head -1 || echo "cargo fuzz: missing"
echo "[setup_rust] ready"
