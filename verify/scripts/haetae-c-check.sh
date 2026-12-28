#!/bin/bash
# Rebuilds the HAETAE C reference code (1.2.1) under several configurations and compares it with the
# baseline (WSL/Linux). Every configuration checks both forms of the C code: "c" as built for this
# machine and "c32" with the code paths of 32-bit targets.
# Design: docs/haetae/3-test-design.md (C self-check), ADR-0023 D-1 (input domains without UB).
#
#   haetae-c-check.sh matrix     gcc -O0, gcc -O2, clang -O3 (a result that differs is a UB candidate)
#   haetae-c-check.sh sanitize   clang + ASan + UBSan (stops at the first report), and a second build
#                                that only records integer conversions
#   haetae-c-check.sh coverage   gcc --coverage, then line and branch coverage of the C files
#   haetae-c-check.sh probe      inputs just outside the domains of D-1: which UB does C have there?
#   haetae-c-check.sh <name>     one configuration: gcc-O0 gcc-O2 clang-O3 asan-ubsan ubsan-conv
#
# If a sanitizer stops, the last "progress:" line of the log names the group. Rerun that group with
# HAETAE_THREADS=1 HAETAE_TRACE=<file> to keep the last input.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MAIN="${ROOT%/.claude/worktrees/*}"
export HAETAE_REF_DIR="${HAETAE_REF_DIR:-$MAIN/reference/haetae/v1.2.1/HAETAE-1.2.1/reference_implementation}"
OUT="$MAIN/reference/build/verify-haetae"
BASE="$ROOT/baseline/haetae"
ARGS="${HAETAE_CHECK_ARGS:-}" # more options of `check`, for example "--suite T4 --param 5"
ACC=1000 # iterations of the accumulated vector
LOG_MAX=$((20 * 1024 * 1024)) # bytes per log
mkdir -p "$OUT"
cd "$ROOT/verify"

run() { # name, CC, CFLAGS, extra RUSTFLAGS
  local name="$1" cc="$2" cflags="$3" extra="$4" t rc=0
  local tdir="$HOME/kpqc-target/verify-haetae-$name"
  HAETAE_REF_CC="$cc" HAETAE_REF_CFLAGS="$cflags" CARGO_TARGET_DIR="$tdir" \
    RUSTFLAGS="-C linker=$cc $extra" cargo build --release -q -p haetae-tests
  "$tdir/release/haetae-verify" selfcheck > "$OUT/$name-selfcheck.log" 2>&1 || rc=1
  for t in c c32; do
    # `head -c` caps the log; the runner then stops with SIGPIPE, which the missing "PASS" line shows
    HAETAE_PROGRESS=1 "$tdir/release/haetae-verify" check --baseline "$BASE" --target $t --acc-max "$ACC" $ARGS 2>&1 \
      | head -c "$LOG_MAX" > "$OUT/$name-$t.log" || rc=1
    grep -q "PASS" "$OUT/$name-$t.log" || rc=1
    echo "$name $t: $(grep -E '^total:' "$OUT/$name-$t.log" || echo 'stopped, see the log')"
    grep -hE "FAIL|runtime error|ERROR: |SUMMARY" "$OUT/$name-$t.log" | sort | uniq -c | sort -rn | head -5 || true
  done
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
      export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:detect_stack_use_after_return=1"
      export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
      run "$1" clang "-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined" \
        "-C link-arg=-fsanitize=address,undefined" ;;
    ubsan-conv)
      # defined behaviour, but the value changes: record only. Each place is reported once
      ACC=100
      export UBSAN_OPTIONS="print_stacktrace=0:halt_on_error=0"
      run "$1" clang "-O1 -g -fsanitize=implicit-integer-truncation,implicit-integer-sign-change,unsigned-integer-overflow,unsigned-shift-base" \
        "-C link-arg=-fsanitize=undefined,integer"
      cat "$OUT/$1"-*.log | grep "runtime error" | grep -o 'reference_implementation/.*' \
        | sed -E 's/runtime error: //; s/ of value .*//; s/: [0-9-]+ .*/: unsigned overflow or shift/' | sort | uniq -c > "$OUT/ubsan-conv-summary.txt" || true
      echo "integer conversions: $(wc -l < "$OUT/ubsan-conv-summary.txt") places, $OUT/ubsan-conv-summary.txt" ;;
    *) echo "unknown configuration $1"; return 2 ;;
  esac
}

all() { # configurations at the same time, the CPUs shared between them
  export HAETAE_THREADS=$((($(nproc) + $# - 1) / $#))
  local pids=() rc=0 p
  for c in "$@"; do config "$c" & pids+=($!); done
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  echo "all configurations: $([ $rc = 0 ] && echo OK || echo FAILED)"
  return $rc
}

case "${1:-matrix}" in
  matrix) all gcc-O0 gcc-O2 clang-O3 ;;
  sanitize) all asan-ubsan ubsan-conv ;;
  coverage)
    tdir="$HOME/kpqc-target/verify-haetae-cov"
    HAETAE_REF_CC=gcc HAETAE_REF_CFLAGS="-O0 --coverage -fprofile-update=atomic" CARGO_TARGET_DIR="$tdir" \
      RUSTFLAGS="-C linker=gcc -C link-arg=--coverage" cargo build --release -q -p haetae-tests
    find "$tdir" -name '*.gcda' -delete
    "$tdir/release/haetae-verify" selfcheck
    # one single-threaded process per mode and form: the counters are atomic, and threads that share
    # them are many times slower. 100 iterations of ACC are enough here, it reaches no new line
    pids=()
    for t in c c32; do for m in 2 3 5; do
      HAETAE_THREADS=1 "$tdir/release/haetae-verify" check --baseline "$BASE" --target $t --param $m --acc-max 100 \
        > "$OUT/coverage-$t-$m.log" 2>&1 & pids+=($!)
    done; done
    for p in "${pids[@]}"; do wait "$p"; done # a failed check stops the script here (set -e)
    grep -hE "FAIL|total:" "$OUT"/coverage-c*-?.log
    rm -rf "$OUT/gcov" && mkdir -p "$OUT/gcov" && cd "$OUT/gcov"
    n=0
    # the shim #includes the original .c files, so gather by original file. polyfix.c is included a
    # second time with other names; both copies count as the same file
    for gcda in $(find "$tdir" -name '*shim_mode*.gcda'); do
      n=$((n + 1)); mkdir -p "g$n"
      (cd "g$n" && gcov -b -c -p -o "$(dirname "$gcda")" "$gcda" > /dev/null 2>&1) || true
    done
    python3 "$ROOT/verify/scripts/gcov-summary.py" "$OUT/gcov" "reference_implementation/" | tee "$OUT/coverage.txt" ;;
  probe)
    : > "$OUT/ub-probe.log"
    for m in 2 3 5; do
      for w in "" "-U__SIZEOF_INT128__ -DHAETAE_CDT_WORD32 -DHAETAE_CONFIG_NAMESPACE_PREFIX=haetae32_"; do
        clang -std=c11 -D_DEFAULT_SOURCE -O1 -g -fsanitize=undefined $w -DHAETAE_CONFIG_MODE=HAETAE_MODE$m \
          -I"$HAETAE_REF_DIR/include" -I"$HAETAE_REF_DIR/src" haetae-ref/csrc/ub_probe.c -lm -o "$OUT/ub-probe"
        { echo "#### mode $m ${w:+32-bit forms}"; "$OUT/ub-probe" 2>&1 | head -c 1000000; } >> "$OUT/ub-probe.log"
      done
    done
    sed -E 's#^.*/(reference_implementation|csrc)/##' "$OUT/ub-probe.log" ;;
  *) config "$1" ;;
esac
