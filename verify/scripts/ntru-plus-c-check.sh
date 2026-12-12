#!/bin/bash
# Rebuilds the NTRU+ C reference code under several configurations and compares with the baseline (WSL/Linux).
# Design: docs/ntru-plus/3-test-design.md (C self-check), ADR-0016 D-1 (UB-free input domains).
#
#   verify/scripts/ntru-plus-c-check.sh matrix     full baseline check with gcc -O0, gcc -O2, clang -O3
#                                                  (results that differ by compiler are UB candidates)
#   verify/scripts/ntru-plus-c-check.sh sanitize   T1-T5 and ACC(1000) under clang + ASan + UBSan (T6);
#                                                  shows that the D-1 input domains are UB-free in C
#   verify/scripts/ntru-plus-c-check.sh coverage   full run with gcc --coverage, then gcov line/branch coverage
#
# If a sanitizer stops, the last "progress:" line names the group. Rerun with NTRUP_TRACE=<file> to keep the last input.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MAIN="${ROOT%/.claude/worktrees/*}"
export NTRUP_REF_DIR="${NTRUP_REF_DIR:-$MAIN/reference/ntru-plus/git-main/Reference_Implementation}"
OUT="$MAIN/reference/build/verify-ntru-plus"
mkdir -p "$OUT"
cd "$ROOT/verify"
BASE="$ROOT/baseline/ntru-plus"
ACC="${ACC_MAX:-1000}"

run() { # name, CC, CFLAGS, linker, extra RUSTFLAGS
  local name="$1" cc="$2" cflags="$3" linker="$4" extra="$5"
  local tdir="$HOME/kpqc-target/verify-ntru-$name"
  echo "== $name: $cc $cflags"
  NTRUP_REF_CC="$cc" NTRUP_REF_CFLAGS="$cflags" CARGO_TARGET_DIR="$tdir" \
    RUSTFLAGS="-C linker=$linker $extra" \
    cargo build --release -q -p ntru-plus-tests
  NTRUP_PROGRESS=1 "$tdir/release/ntrup-verify" check --baseline "$BASE" --target c --acc-max "$ACC" \
    2>&1 | tee "$OUT/check-$name.log" | grep -E "FAIL|total:|error|runtime error|ERROR|SUMMARY" || true
}

case "${1:-matrix}" in
  matrix)
    run gcc-O0 gcc "-O0" gcc ""
    run gcc-O2 gcc "-O2" gcc ""
    run clang-O3 clang "-O3" clang ""
    ;;
  sanitize)
    export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1"
    export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
    run asan-ubsan clang "-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined" \
      clang "-C link-arg=-fsanitize=address,undefined"
    # integer conversions (defined, but the value changes): record only, do not stop
    export UBSAN_OPTIONS="print_stacktrace=0:halt_on_error=0"
    run ubsan-conv clang "-O1 -g -fsanitize=implicit-integer-truncation,implicit-integer-sign-change,shift,signed-integer-overflow,unsigned-integer-overflow" \
      clang "-C link-arg=-fsanitize=undefined,integer"
    grep -h "runtime error" "$OUT/check-ubsan-conv.log" | sed 's/:[0-9]*: runtime/: runtime/' | sort | uniq -c | sort -rn > "$OUT/ubsan-conv-summary.txt" || true
    echo "integer conversion report summary: $OUT/ubsan-conv-summary.txt"
    ;;
  coverage)
    tdir="$HOME/kpqc-target/verify-ntru-cov"
    rm -rf "$OUT/gcov" && mkdir -p "$OUT/gcov"
    NTRUP_REF_CC=gcc NTRUP_REF_CFLAGS="-O0 --coverage" CARGO_TARGET_DIR="$tdir" \
      RUSTFLAGS="-C linker=gcc -C link-arg=--coverage" cargo build --release -q -p ntru-plus-tests
    find "$tdir" -name '*.gcda' -delete
    "$tdir/release/ntrup-verify" check --baseline "$BASE" --target c --acc-max "$ACC" | grep -E "FAIL|total:"
    # the per-parameter shim #includes the original .c files, so gather by original file
    cd "$OUT/gcov"
    n=0
    for gcda in $(find "$tdir" -name '*shim_param*.gcda' -o -name '*fips202*.gcda'); do
      gcov -b -c -p -o "$(dirname "$gcda")" "$gcda" > /dev/null 2>&1 || true
      n=$((n + 1)); mkdir -p "g$n"
      mv ./*.gcov "g$n/" 2>/dev/null || true
    done
    python3 "$ROOT/verify/scripts/gcov-summary.py" "$OUT/gcov" "Reference_Implementation/" | tee "$OUT/coverage.txt"
    ;;
esac
