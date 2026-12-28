#!/bin/bash
# HAETAE C 참조 코드를 빌드하고 공식 KAT를 재현한다. (WSL/Linux에서 실행)
#
# 공식 빌드(CMake, kat.sh)와 다른 점: KAT용 AES-256-CTR-DRBG를 OpenSSL 대신
# KpqClean_ver2/common/{rng.c,aes.c}로 바꾼다 (OpenSSL 헤더 없이 빌드하기 위해).
# NIST의 같은 DRBG라 출력은 같아야 한다. SMAUG-T와 같은 방식이다.
#
# 사용: tools/ref-build/haetae-kat.sh [CC] [OPT] [SRC]
#   SRC: 1.2.1 (기본, 기준) | 1.2.0 | 1.1.2 = reference/haetae/v<SRC>/HAETAE-<SRC>
#        kpqclean = reference/KpqClean_ver2/crypto_sign/HAETAE{2,3,5}/clean
#                   (KAT 생성기는 1.1.2의 것을 빌려 쓰고, 1.1.2 KAT와 비교)
#   예) haetae-kat.sh gcc -O2
#       haetae-kat.sh clang "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all" 1.2.1
#
# reference/ 폴더는 저장소 최상위에 있다. worktree에서 실행하면 REF_ROOT로 찾는다.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF_ROOT="${REF_ROOT:-$ROOT/reference}"
[ -d "$REF_ROOT/haetae" ] || REF_ROOT=/mnt/c/work/kpqc-rs/reference
CC="${1:-gcc}"
OPT="${2:--O2}"
SRC="${3:-1.2.1}"
KPQC="$REF_ROOT/KpqClean_ver2/common"
case "$SRC" in
  kpqclean) KATVER=1.1.2 ;;
  *) KATVER="$SRC" ;;
esac
PKG="$REF_ROOT/haetae/v$KATVER/HAETAE-$KATVER"
KATDIR="$PKG/kat"
[ -d "$PKG" ] || { echo "unknown SRC: $SRC"; exit 2; }
TAG="$(echo "$CC$OPT" | tr -c 'A-Za-z0-9=._-' '_' | cut -c1-60)"
OUT="$REF_ROOT/build/haetae-$SRC/$TAG"
mkdir -p "$OUT"
declare -A MODEDEF=([mode2]=HAETAE_MODE2 [mode3]=HAETAE_MODE3 [mode5]=HAETAE_MODE5)
declare -A KPQCDIR=([mode2]=HAETAE2 [mode3]=HAETAE3 [mode5]=HAETAE5)
CORE=(decompose encoding fft fixpoint ntt packing poly polyfix polymat polyvec reduce sampler sign symmetric-shake)

echo "HAETAE ($SRC)  compiler: $($CC --version | head -1)  flags: $OPT"
fail=0
for mode in mode2 mode3 mode5; do
  KATSRC="$PKG/reference_implementation/kat"
  if [ "$SRC" = kpqclean ]; then
    IMPL="$REF_ROOT/KpqClean_ver2/crypto_sign/${KPQCDIR[$mode]}/clean"
    SRCS=(); for s in "${CORE[@]}"; do SRCS+=("$IMPL/$s.c"); done
    SRCS+=("$KPQC/fips202.c")
    INC=(-I"$IMPL" -I"$KPQC")
    WRAP="$IMPL/kat_sign.c"
  else
    IMPL="$PKG/reference_implementation"
    SRCS=(); for s in "${CORE[@]}" fips202; do SRCS+=("$IMPL/src/$s.c"); done
    # 1.2.1부터 라이브러리 난수 함수가 haetae_randombytes로 이름이 바뀌어 DRBG의
    # randombytes와 겹치지 않는다. 링크만 되고 KAT 생성(시드를 직접 넣는 내부 함수)에서는 불리지 않는다.
    if grep -q "define randombytes haetae_randombytes" "$IMPL/include/randombytes.h"; then
      SRCS+=("$IMPL/src/randombytes.c")
    fi
    INC=(-I"$IMPL/include" -I"$KATSRC")
    WRAP="$KATSRC/kat_sign.c"
  fi
  d="$OUT/$mode"; mkdir -p "$d"
  "$CC" $OPT -std=c11 -Wall -Wextra -Wno-unused-result -DHAETAE_CONFIG_MODE=${MODEDEF[$mode]} \
    "${INC[@]}" "${SRCS[@]}" "$WRAP" "$KATSRC/PQCgenKAT_sign.c" "$KPQC/rng.c" "$KPQC/aes.c" \
    -lm -o "$d/haetae-$mode-kat" 2> "$d/build.log" || { echo "[BUILD FAIL] $mode"; head -c 3000 "$d/build.log"; fail=1; continue; }
  ( cd "$d" && ./haetae-$mode-kat > run.log 2>&1 ) || { echo "[RUN FAIL] $mode"; head -c 3000 "$d/run.log"; fail=1; continue; }
  f="PQCsignKAT_haetae_$mode"
  if cmp -s "$d/$f.rsp" "$KATDIR/$f.rsp" && cmp -s "$d/$f.req" "$KATDIR/$f.req"; then
    echo "[PASS] $mode  $(sha256sum "$KATDIR/$f.rsp" | cut -c1-16)"
  else
    echo "[FAIL] $mode"; fail=1
  fi
  [ -s "$d/build.log" ] && echo "  warnings: $(grep -c 'warning:' "$d/build.log" || true) (see $d/build.log)"
done
exit $fail
