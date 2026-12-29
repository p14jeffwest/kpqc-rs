#!/bin/bash
# Rebuilds the AIMer C reference code (v3.0, commit 1453a7c) under several configurations and
# compares it with the baseline (WSL/Linux). Design: docs/aimer/3-test-design.md (C self-check).
# The configurations run one after another, each with AIMER_THREADS threads (default 2).
#
#   aimer-c-check.sh matrix     gcc -O0, gcc -O2, clang -O3 (a result that differs is a UB candidate)
#   aimer-c-check.sh sanitize   clang + ASan + UBSan (stops at the first report), and a second build
#                               that only records integer conversions (f sets)
#   aimer-c-check.sh coverage   gcc --coverage, then line and branch coverage of the C files (f sets)
#   aimer-c-check.sh <name>     one configuration: gcc-O0 gcc-O2 clang-O3 asan-ubsan ubsan-conv
#
# If a sanitizer stops, the last "progress:" line of the log names the group. Rerun that group with
# AIMER_THREADS=1 AIMER_TRACE=<file> to keep the last input.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MAIN="${ROOT%/.claude/worktrees/*}"
export AIMER_REF_DIR="${AIMER_REF_DIR:-$MAIN/reference/build/aimer-v3/zip/Reference_Implementation}"
export AIMER_THREADS="${AIMER_THREADS:-2}"
OUT="$MAIN/reference/build/verify-aimer"
BASE="$ROOT/baseline/aimer"
ARGS="${AIMER_CHECK_ARGS:-}" # more options of `check`, for example "--suite T4 --param 128f"
ACC=100 # iterations of the accumulated vector
LOG_MAX=$((20 * 1024 * 1024)) # bytes per log
mkdir -p "$OUT"
cd "$ROOT/verify"

run() { # name, CC, CFLAGS, extra RUSTFLAGS. Both forms of the C code get the same compiler
  local name="$1" cc="$2" cflags="$3" extra="$4" t rc=0
  local tdir="$HOME/kpqc-target/verify-aimer-$name"
  AIMER_REF_CC="$cc" AIMER_REF_CFLAGS="$cflags" AIMER_REF_ALT_CC="$cc" AIMER_REF_ALT_CFLAGS="$cflags" \
    CARGO_TARGET_DIR="$tdir" RUSTFLAGS="-C linker=$cc $extra" nice cargo build -j 2 --release -q -p aimer-tests
  nice "$tdir/release/aimer-verify" selfcheck > "$OUT/$name-selfcheck.log" 2>&1 || rc=1
  t=c
  # `head -c` caps the log; the runner then stops with SIGPIPE, which the missing "PASS" line shows
  AIMER_PROGRESS=1 nice "$tdir/release/aimer-verify" check --baseline "$BASE" --target $t --acc-max "$ACC" $ARGS 2>&1 \
    | head -c "$LOG_MAX" > "$OUT/$name-$t.log" || rc=1
  grep -q "PASS" "$OUT/$name-$t.log" || rc=1
  echo "$name $t: $(grep -E '^total:' "$OUT/$name-$t.log" || echo 'stopped, see the log')"
  grep -hE "FAIL|runtime error|ERROR: |SUMMARY" "$OUT/$name-$t.log" | sort | uniq -c | sort -rn | head -5 || true
  echo "$name $(tail -1 "$OUT/$name-selfcheck.log")"
  echo "$name: $([ $rc = 0 ] && echo DONE-OK || echo DONE-FAILED)"
  return $rc
}

config() {
  case "$1" in
    gcc-O0) run "$1" gcc "-O0" "" ;;
    gcc-O2) run "$1" gcc "-O2" "" ;;
    clang-O3) run "$1" clang "-O3" "" ;;
    asan-ubsan)
      export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:detect_stack_use_after_return=1"
      export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
      run "$1" clang "-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined" \
        "-C link-arg=-fsanitize=address,undefined" ;;
    ubsan-conv)
      # defined behaviour, but the value changes: record only. Each place is reported once.
      # The f sets only: this build is many times slower, and the s sets run the same lines
      ARGS="${AIMER_CHECK_ARGS:---param 128f,192f,256f}"
      export UBSAN_OPTIONS="print_stacktrace=0:halt_on_error=0"
      run "$1" clang "-O1 -g -fsanitize=implicit-integer-truncation,implicit-integer-sign-change,unsigned-integer-overflow,unsigned-shift-base" \
        "-C link-arg=-fsanitize=undefined,integer" || true
      cat "$OUT/$1"-*.log | grep "runtime error" | grep -oE '(Reference_Implementation|csrc)/.*' \
        | sed -E 's/runtime error: //; s/ of value .*//; s/: [0-9-]+ .*/: unsigned overflow or shift/' | sort | uniq -c > "$OUT/ubsan-conv-summary.txt" || true
      echo "integer conversions: $(wc -l < "$OUT/ubsan-conv-summary.txt") places, $OUT/ubsan-conv-summary.txt" ;;
    *) echo "unknown configuration $1"; return 2 ;;
  esac
}

all() {
  local rc=0 c
  for c in "$@"; do config "$c" || rc=1; done
  echo "all configurations: $([ $rc = 0 ] && echo OK || echo FAILED)"
  return $rc
}

case "${1:-matrix}" in
  matrix) all gcc-O0 gcc-O2 clang-O3 ;;
  sanitize) all asan-ubsan ubsan-conv ;;
  coverage)
    tdir="$HOME/kpqc-target/verify-aimer-cov"
    AIMER_REF_CC=gcc AIMER_REF_CFLAGS="-O0 --coverage -fprofile-update=atomic" AIMER_REF_ALT_CC=gcc AIMER_REF_ALT_CFLAGS="-O0" \
      CARGO_TARGET_DIR="$tdir" RUSTFLAGS="-C linker=gcc -C link-arg=--coverage" nice cargo build -j 2 --release -q -p aimer-tests
    find "$tdir" -name '*.gcda' -delete
    nice "$tdir/release/aimer-verify" selfcheck --param 128f > "$OUT/coverage-selfcheck.log"
    # one single-threaded process per set, two at a time: the counters are atomic. The f sets only:
    # the s sets differ in N and tau, not in the lines they run
    for pair in "128f 192f" "256f"; do
      pids=()
      for m in $pair; do
        AIMER_THREADS=1 nice "$tdir/release/aimer-verify" check --baseline "$BASE" --target c --param $m --acc-max 10 \
          > "$OUT/coverage-$m.log" 2>&1 & pids+=($!)
      done
      for p in "${pids[@]}"; do wait "$p"; done # a failed check stops the script here (set -e)
    done
    grep -hE "FAIL|total:" "$OUT"/coverage-[12]*.log
    rm -rf "$OUT/gcov" && mkdir -p "$OUT/gcov" && cd "$OUT/gcov"
    n=0
    # the shim #includes the original .c files, so gather by original file
    for gcda in $(find "$tdir" -name '*shim_param*.gcda'); do
      n=$((n + 1)); mkdir -p "g$n"
      (cd "g$n" && gcov -b -c -p -o "$(dirname "$gcda")" "$gcda" > /dev/null 2>&1) || true
    done
    python3 "$ROOT/verify/scripts/gcov-summary.py" "$OUT/gcov" "Reference_Implementation/" | tee "$OUT/coverage.txt" ;;
  *) config "$1" ;;
esac
