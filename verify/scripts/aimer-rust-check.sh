#!/usr/bin/env bash
# AIMer stage 5, step 1: the Rust crate against the baseline in several builds (T6, T7).
# Runs sequentially with 2 threads; logs to reference/build/verify-aimer/s5/.
# Usage: aimer-rust-check.sh [noc|overflow|diff|i686|miri|test]...
set -u
cd "$(dirname "$0")/../.."
LOG=${AIMER_LOG:-../../../reference/build/verify-aimer/s5}
mkdir -p "$LOG"
BASE=baseline/aimer
export AIMER_THREADS=${AIMER_THREADS:-2}
T=$HOME/kpqc-target
run() { # name, target dir, cargo args..., then -- runner args
  local name=$1 tdir=$2; shift 2
  local cargs=() ; while [ "$1" != "--" ]; do cargs+=("$1"); shift; done; shift
  echo "== $name"
  ( cd verify && CARGO_TARGET_DIR="$tdir" nice cargo build -j 2 -q -p aimer-tests "${cargs[@]}" ) || { echo "$name: build FAIL"; return 1; }
  local bin=$(find "$tdir" -maxdepth 3 -type f -name aimer-verify -path "*$PROFILE*" | head -1)
  nice "$bin" "$@" > "$LOG/$name.log" 2>&1; local rc=$?
  tail -n 1 "$LOG/$name.log"; echo "$name rc=$rc"
}
for step in "$@"; do case $step in
  noc) PROFILE=release run rust-noc "$T/verify-aimer-noc" --release --no-default-features --features rust-impl -- \
         check --baseline $BASE --target rust --acc-max 100 ;;
  overflow) PROFILE=release RUSTFLAGS="-C overflow-checks=on -C debug-assertions=on" \
         run rust-overflow "$T/verify-aimer-overflow" --release --no-default-features --features rust-impl -- \
         check --baseline $BASE --target rust --acc-max 100 ;;
  diff) PROFILE=release run diff-rust-c "$T/verify-aimer-rust" --release --features rust-impl -- \
         diff --a c --b rust --seconds ${DIFF_SECONDS:-1800} ;;
  i686) PROFILE=i686-unknown-linux-musl/release run rust-i686 "$T/verify-aimer-i686" --release --target i686-unknown-linux-musl \
         --no-default-features --features rust-impl -- check --baseline $BASE --target rust --acc-max 100 ;;
  miri) echo "== miri"; ( cd verify && CARGO_TARGET_DIR="$T/verify-aimer-miri" nice cargo +nightly miri test -j 2 -q -p aimer-tests \
         --no-default-features --features rust-impl --test miri ) > "$LOG/miri.log" 2>&1; echo "miri rc=$?"; tail -n 3 "$LOG/miri.log" ;;
  test) echo "== cargo test"; ( cd verify && CARGO_TARGET_DIR="$T/verify-aimer-rust" nice cargo test -j 2 --release -q -p aimer-tests \
         --features rust-impl -- --test-threads=1 ) > "$LOG/cargo-test.log" 2>&1; echo "test rc=$?"; tail -n 3 "$LOG/cargo-test.log" ;;
esac; done
