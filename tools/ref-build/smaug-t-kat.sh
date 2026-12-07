#!/bin/bash
# SMAUG-T C 참조 코드를 빌드하고 공식 KAT를 재현한다. (WSL/Linux에서 실행)
#
# 공식 빌드(CMake)와 다른 점: KAT용 AES-CTR-DRBG를 OpenSSL 대신
# KpqClean_ver2/common/{rng.c,aes.c}로 바꾼다 (OpenSSL 헤더 없이 빌드하기 위해).
# src/randombytes.c(OS 난수)는 KAT 빌드에서 빼고 DRBG의 randombytes를 쓴다.
#
# 사용: tools/ref-build/smaug-t-kat.sh [CC] [OPT] [VERSION]
#   예) smaug-t-kat.sh clang -O3          (VERSION 기본값 1.2.1)
#       smaug-t-kat.sh gcc -O2 1.2.0
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VER="${3:-1.2.1}"
REF="$ROOT/reference/smaug-t/v$VER/SMAUG-T-$VER"
IMPL="$REF/reference_implementation"
KPQC="$ROOT/reference/KpqClean_ver2/common"
CC="${1:-gcc}"
OPT="${2:--O2}"
OUT="$ROOT/reference/build/smaug-t-v$VER/$CC${OPT// /}"
mkdir -p "$OUT"

SRCS=()
for s in cbd ciphertext dg hash hwt indcpa kem key pack packring poly toomcook verify fips202; do
  SRCS+=("$IMPL/src/$s.c")
done
# v1.2.1부터 라이브러리 난수 함수가 smaugt_randombytes로 이름이 바뀌어 DRBG의
# randombytes와 겹치지 않는다. 링크만 되고 KAT 생성(시드를 직접 넣는 내부 함수)에서는 불리지 않는다.
if grep -q "define randombytes smaugt_randombytes" "$IMPL/include/randombytes.h"; then
  SRCS+=("$IMPL/src/randombytes.c")
fi
declare -A MODEDEF=([mode1]=SMAUGT_MODE1 [mode3]=SMAUGT_MODE3 [mode5]=SMAUGT_MODE5 [modet]=SMAUGT_MODET)

echo "SMAUG-T v$VER  compiler: $($CC --version | head -1)  flags: $OPT"
fail=0
for mode in mode1 mode3 mode5 modet; do
  exe="$OUT/smaugt-$mode-kat"
  "$CC" $OPT -std=c11 -Wall -Wextra -DSMAUGT_CONFIG_MODE=${MODEDEF[$mode]} \
    -I"$IMPL/include" -I"$IMPL/kat" -I"$KPQC" \
    "${SRCS[@]}" \
    "$IMPL/kat/PQCgenKAT_kem.c" "$IMPL/kat/kat_kem.c" "$KPQC/rng.c" "$KPQC/aes.c" \
    -o "$exe" 2> "$OUT/build-$mode.log" || { echo "[BUILD FAIL] $mode"; cat "$OUT/build-$mode.log"; fail=1; continue; }
  ( cd "$OUT" && "$exe" > /dev/null )
  if cmp -s "$OUT/PQCkemKAT_smaugt_$mode.rsp" "$REF/kat/PQCkemKAT_smaugt_$mode.rsp"; then
    echo "[PASS] $mode  $(sha256sum "$REF/kat/PQCkemKAT_smaugt_$mode.rsp" | cut -c1-16)"
  else
    echo "[FAIL] $mode"; fail=1
  fi
done
exit $fail
