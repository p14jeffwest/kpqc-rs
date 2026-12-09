#!/bin/bash
# Rust 커버리지 (2차): baseline 전체(ACC 1000) + 크레이트 자체 시험
set -eu
T=$HOME/kpqc-target/cov-r2
P=$T/prof
BIN=$(rustc +nightly --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
export RUSTFLAGS="-C instrument-coverage -Z coverage-options=branch"
export CARGO_TARGET_DIR=$T
rm -rf $P; mkdir -p $P
cd /mnt/c/work/kpqc-rs/verify
cargo +nightly build --release -p smaug-t-tests --features rust-impl </dev/null 2>&1 | tail -1
LLVM_PROFILE_FILE=$P/verify-%p-%m.profraw $T/release/smaugt-verify check --baseline ../baseline/smaug-t --target rust --acc-max 1000 </dev/null 2>&1 | tail -1
cd /mnt/c/work/kpqc-rs
EXES=$(cargo +nightly test --release -p smaug-t --features hazmat --no-run --message-format=json </dev/null 2>/dev/null | grep -o '"executable":"[^"]*"' | cut -d'"' -f4)
for e in $EXES; do LLVM_PROFILE_FILE=$P/crate-%p-%m.profraw $e </dev/null 2>&1 | grep "test result" || true; done
$BIN/llvm-profdata merge -sparse $P/*.profraw -o $P/all.profdata
OBJS="-object $T/release/smaugt-verify"
for e in $EXES; do OBJS="$OBJS -object $e"; done
$BIN/llvm-cov report --instr-profile=$P/all.profdata $OBJS --show-branch-summary --ignore-filename-regex='(registry|rustc|verify/|/tests/)' 2>&1 | head -c 200000 > $HOME/kpqc-fuzz/rust-cov-r2.txt
$BIN/llvm-cov show --instr-profile=$P/all.profdata $OBJS --show-line-counts-or-regions --ignore-filename-regex='(registry|rustc|verify/|/tests/)' 2>/dev/null | grep -E "^ +[0-9]+\| +0\|" | head -c 200000 > $HOME/kpqc-fuzz/rust-uncovered-r2.txt || true
cat $HOME/kpqc-fuzz/rust-cov-r2.txt
