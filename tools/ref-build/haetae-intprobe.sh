#!/bin/bash
# HAETAE 라이브러리 코드에서 정수 감김(unsigned wrap)과 암묵적 축소 변환이 일어나는 곳을 모은다.
# 정의되지 않은 동작이 아니라 "C가 감김/잘림에 기대는 곳" 목록이다. Rust에서는 디버그 빌드가
# 넘침에 panic하므로 wrapping_* 또는 명시적 캐스트가 필요한 위치가 된다 (2단계 설계 입력).
# KAT 도구(kat/), KpqClean DRBG, fips202는 제외한다. ntru-plus-intprobe.sh와 같은 방식이다.
#
# 사용: tools/ref-build/haetae-intprobe.sh [VERSION]   (기본 1.2.1)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF_ROOT="${REF_ROOT:-$ROOT/reference}"
[ -d "$REF_ROOT/haetae" ] || REF_ROOT=/mnt/c/work/kpqc-rs/reference
VER="${1:-1.2.1}"
IMPL="$REF_ROOT/haetae/v$VER/HAETAE-$VER/reference_implementation"
KPQC="$REF_ROOT/KpqClean_ver2/common"
OUT="$REF_ROOT/build/haetae-$VER/intprobe"
mkdir -p "$OUT"
IGN="$OUT/ignore.txt"
printf 'src:*/kat/*\nsrc:*/fips202.c\nsrc:*/KpqClean_ver2/*\n' > "$IGN"
SRCS=()
for s in decompose encoding fft fixpoint ntt packing poly polyfix polymat polyvec reduce sampler sign symmetric-shake fips202; do
  SRCS+=("$IMPL/src/$s.c")
done
grep -q "define randombytes haetae_randombytes" "$IMPL/include/randombytes.h" && SRCS+=("$IMPL/src/randombytes.c")
declare -A MODEDEF=([mode2]=HAETAE_MODE2 [mode3]=HAETAE_MODE3 [mode5]=HAETAE_MODE5)
for mode in mode2 mode3 mode5; do
  d="$OUT/$mode"; mkdir -p "$d"
  clang -O1 -g -std=c11 -w -DHAETAE_CONFIG_MODE=${MODEDEF[$mode]} -I"$IMPL/include" -I"$IMPL/kat" \
    -fsanitize=undefined,unsigned-integer-overflow,implicit-conversion -fsanitize-recover=all \
    -fsanitize-ignorelist="$IGN" \
    "${SRCS[@]}" "$IMPL/kat/kat_sign.c" "$IMPL/kat/PQCgenKAT_sign.c" "$KPQC/rng.c" "$KPQC/aes.c" \
    -lm -o "$d/kat"
  ( cd "$d" && UBSAN_OPTIONS=print_stacktrace=0:report_error_type=1 ./kat > /dev/null 2> ubsan.log ) || true
  echo "== HAETAE $VER $mode: distinct sites"
  grep -o '[a-z_0-9-]*\.[ch]:[0-9]*:[0-9]*: runtime error: [a-z -]*' "$d/ubsan.log" \
    | sed 's|.*/||' | sort | uniq -c | sort -rn | head -60
done
