#!/bin/bash
# AIMer static checks of crates/aimer-sig (docs/aimer/5-verification-certificate.md, T8).
# Linux, rustup toolchains stable and 1.87, targets thumbv7em-none-eabihf (and wasm32 if present).
# Writes nothing into the crate: CARGO_TARGET_DIR is outside the checkout.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/kpqc-target}/verify-aimer-static
J="-j ${JOBS:-2}"
cd "$ROOT/crates/aimer-sig"
step() { echo "== $*"; "$@" 2>&1 | grep -E "^(error|warning)|-->|test result|Finished" | head -40; echo "rc ${PIPESTATUS[0]}"; }
for tc in stable 1.87; do
    rustc +$tc -V
    for f in "" "--features hazmat" "--features getrandom" "--all-features"; do
        step cargo +$tc clippy $J --all-targets $f -- -D warnings
    done
done
step cargo +stable fmt --check
RUSTDOCFLAGS="-D warnings" step cargo +stable doc $J --no-deps --all-features
for tc in stable 1.87; do
    for f in "" "--features hazmat"; do
        step cargo +$tc build $J --release --target thumbv7em-none-eabihf $f
    done
done
if rustup +stable target list --installed | grep -q wasm32-unknown-unknown; then
    step cargo +stable build $J --release --target wasm32-unknown-unknown --features hazmat
else
    echo "== wasm32-unknown-unknown not installed: skipped"
fi
step cargo +stable test $J --release --all-features
step cargo +1.87 test $J --release --all-features
cargo +stable tree -e normal --all-features --prefix none 2>/dev/null | sort -u
