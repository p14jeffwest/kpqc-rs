#!/bin/bash
# C 참조 코드를 여러 조건으로 다시 빌드해 baseline과 비교한다 (WSL/Linux).
#
#   verify/scripts/c-check.sh matrix     gcc -O0, gcc -O2, clang -O3 각각 baseline 전체 확인
#                                        (결과가 컴파일러마다 다르면 UB 후보: 3-테스트요구사항 7절)
#   verify/scripts/c-check.sh sanitize   clang + ASan + UBSan 으로 T1~T5, ACC(1000) 실행 (T6)
#   verify/scripts/c-check.sh coverage   gcc --coverage 로 전체 실행 후 gcov 줄/분기 커버리지 (11절)
#
# 새니타이저가 멈추면 로그 끝의 "진행:" 줄이 그 묶음이다. 그 묶음만 SMAUGT_TRACE=파일 로 다시 돌리면 마지막 입력이 남는다.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/reference/build/verify"
mkdir -p "$OUT"
cd "$ROOT/verify"
BASE="$ROOT/baseline/smaug-t"
ACC="${ACC_MAX:-1000}"

run() { # 이름, CC, CFLAGS, 링커, RUSTFLAGS 덧붙임
  local name="$1" cc="$2" cflags="$3" linker="$4" extra="$5"
  local tdir="$HOME/kpqc-target/verify-$name"
  echo "== $name: $cc $cflags"
  SMAUGT_REF_CC="$cc" SMAUGT_REF_CFLAGS="$cflags" CARGO_TARGET_DIR="$tdir" \
    RUSTFLAGS="-C linker=$linker $extra" \
    cargo build --release -q -p smaug-t-tests
  SMAUGT_PROGRESS=1 "$tdir/release/smaugt-verify" check --baseline "$BASE" --target c --acc-max "$ACC" \
    2>&1 | tee "$OUT/check-$name.log" | grep -E "FAIL|합계|오류|runtime error|ERROR|SUMMARY" || true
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
    # 정수 변환(정의된 동작이지만 값이 바뀜)은 기록만: 보고가 나와도 멈추지 않는다
    export UBSAN_OPTIONS="print_stacktrace=0:halt_on_error=0"
    run ubsan-conv clang "-O1 -g -fsanitize=implicit-integer-truncation,implicit-integer-sign-change,shift,signed-integer-overflow,unsigned-integer-overflow" \
      clang "-C link-arg=-fsanitize=undefined,integer"
    grep -h "runtime error" "$OUT/check-ubsan-conv.log" | sed 's/:[0-9]*: runtime/: runtime/' | sort | uniq -c | sort -rn > "$OUT/ubsan-conv-summary.txt" || true
    echo "정수 변환 보고 요약: $OUT/ubsan-conv-summary.txt"
    ;;
  coverage)
    tdir="$HOME/kpqc-target/verify-cov"
    rm -rf "$OUT/gcov" && mkdir -p "$OUT/gcov"
    SMAUGT_REF_CC=gcc SMAUGT_REF_CFLAGS="-O0 --coverage" CARGO_TARGET_DIR="$tdir" \
      RUSTFLAGS="-C linker=gcc -C link-arg=--coverage" cargo build --release -q -p smaug-t-tests
    find "$tdir" -name '*.gcda' -delete
    "$tdir/release/smaugt-verify" check --baseline "$BASE" --target c --acc-max "$ACC" | grep -E "FAIL|합계"
    # cc 크레이트의 오브젝트 옆에 .gcda가 생긴다. 모드별 shim이 원본 .c를 #include 하므로 원본 파일 단위로 모은다
    cd "$OUT/gcov"
    n=0
    for gcda in $(find "$tdir" -name '*shim_mode*.gcda' -o -name '*shim_inject*.gcda' -o -name '*fips202*.gcda'); do
      gcov -b -c -p -o "$(dirname "$gcda")" "$gcda" > /dev/null 2>&1 || true
      n=$((n + 1)); mkdir -p "g$n"
      mv ./*.gcov "g$n/" 2>/dev/null || true
    done
    python3 "$ROOT/verify/scripts/gcov-summary.py" "$OUT/gcov" | tee "$OUT/coverage.txt"
    ;;
esac
