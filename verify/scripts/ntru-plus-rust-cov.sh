#!/bin/bash
# NTRU+ Rust coverage (stage 5): the whole baseline (T1-T5, ACC 1000) through the Rust adapter, the
# verify tests (static_api) and the crate's own tests. nightly, WSL.
#   bash verify/scripts/ntru-plus-rust-cov.sh [OUT_DIR]     (default OUT_DIR: $HOME/kpqc-fuzz/ntru)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$HOME/kpqc-fuzz/ntru}
T=$HOME/kpqc-target/cov-ntru
P=$T/prof
BIN=$(rustc +nightly --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
export RUSTFLAGS="-C instrument-coverage -Z coverage-options=branch"
export CARGO_TARGET_DIR=$T
rm -rf "$P"; mkdir -p "$P" "$OUT"
cd "$ROOT/verify"
# test executables first: building them relinks ntrup-verify (dev-dependency features), so the
# binary that runs the baseline must be the one built by the same command
VEXES=$(cargo +nightly test --release -p ntru-plus-tests --features rust-impl --test static_api --no-run --message-format=json </dev/null 2>/dev/null | grep -o '"executable":"[^"]*"' | cut -d'"' -f4)
VBIN=$(cargo +nightly test --release -p ntru-plus-tests --features rust-impl --test static_api --no-run --message-format=json </dev/null 2>/dev/null | grep -o '"executable":"[^"]*ntrup-verify"' | cut -d'"' -f4 | head -1)
VBIN=${VBIN:-$T/release/ntrup-verify}
LLVM_PROFILE_FILE=$P/verify-%p-%m.profraw "$VBIN" check --baseline ../baseline/ntru-plus --target rust --acc-max 1000 </dev/null 2>&1 | tail -1
cd "$ROOT"
EXES=$(cargo +nightly test --release -p ntru-plus --features hazmat --no-run --message-format=json </dev/null 2>/dev/null | grep -o '"executable":"[^"]*"' | cut -d'"' -f4)
for e in $VEXES $EXES; do LLVM_PROFILE_FILE=$P/tests-%p-%m.profraw $e </dev/null 2>&1 | grep "test result" || true; done
"$BIN/llvm-profdata" merge -sparse "$P"/*.profraw -o "$P/all.profdata"
OBJS="-object $VBIN"
for e in $VEXES $EXES; do OBJS="$OBJS -object $e"; done
IGN='(registry|rustc|verify/|/tests/)'
"$BIN/llvm-cov" report --instr-profile="$P/all.profdata" $OBJS --show-branch-summary --ignore-filename-regex="$IGN" > "$OUT/rust-cov.txt" 2>&1
"$BIN/llvm-cov" show --instr-profile="$P/all.profdata" $OBJS --show-line-counts-or-regions --show-branches=count --ignore-filename-regex="$IGN" 2>/dev/null > "$OUT/rust-cov-show.txt" || true
cat "$OUT/rust-cov.txt"
