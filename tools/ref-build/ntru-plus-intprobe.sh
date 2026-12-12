#!/bin/bash
# NTRU+ 라이브러리 코드에서 정수 감김(unsigned wrap)과 암묵적 축소 변환이 일어나는 곳을 모은다.
# 정의되지 않은 동작이 아니라 "C가 감김/잘림에 기대는 곳" 목록이다. Rust에서는 디버그 빌드가
# 넘침에 panic하므로 wrapping_* 또는 명시적 캐스트가 필요한 위치가 된다 (2단계 설계 입력).
# KAT 도구(kat/)와 fips202는 제외한다.
#
# 사용: tools/ref-build/ntru-plus-intprobe.sh [SRC]   (SRC: zip | main, 기본 main)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF_ROOT="${REF_ROOT:-$ROOT/reference}"
[ -d "$REF_ROOT/ntru-plus" ] || REF_ROOT=/mnt/c/work/kpqc-rs/reference
SRC="${1:-main}"
case "$SRC" in
  zip)  BASE="$REF_ROOT/ntru-plus/final" ;;
  main) BASE="$REF_ROOT/ntru-plus/git-main/Reference_Implementation" ;;
  *) echo "unknown SRC: $SRC"; exit 2 ;;
esac
OUT="$REF_ROOT/build/ntru-plus-$SRC/intprobe"
mkdir -p "$OUT"
IGN="$OUT/ignore.txt"
printf 'src:*/kat/*\nsrc:*/fips202/*\n' > "$IGN"
for n in 768 864 1152; do
  IMPL="$BASE/NTRU+$n"
  SRCS=("$IMPL/kem.c" "$IMPL/poly.c" "$IMPL/symmetric.c" "$IMPL/fips202/fips202.c")
  [ -f "$IMPL/ntt.c" ] && SRCS+=("$IMPL/ntt.c")
  d="$OUT/$n"; mkdir -p "$d"
  clang -O1 -g -std=c11 -w -I"$IMPL" \
    -fsanitize=undefined,unsigned-integer-overflow,implicit-conversion -fsanitize-recover=all \
    -fsanitize-ignorelist="$IGN" \
    "$IMPL/kat/PQCgenKAT_kem.c" "$IMPL/kat/aes.c" "$IMPL/kat/rng.c" "${SRCS[@]}" -o "$d/kat"
  ( cd "$d" && UBSAN_OPTIONS=print_stacktrace=0:report_error_type=1 ./kat > /dev/null 2> ubsan.log ) || true
  echo "== NTRU+$n ($SRC): distinct sites"
  grep -o '[a-z_0-9]*\.c:[0-9]*:[0-9]*: runtime error: [a-z -]*' "$d/ubsan.log" \
    | sed 's|.*/||' | sort | uniq -c | sort -rn | head -40
done
