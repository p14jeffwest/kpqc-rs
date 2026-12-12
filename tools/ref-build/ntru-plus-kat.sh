#!/bin/bash
# NTRU+ C 참조 코드를 빌드하고 공식 KAT를 재현한다. (WSL/Linux에서 실행)
#
# 공식 Makefile과 같은 소스 목록을 쓰고, KAT 생성기는 배포본에 들어 있는
# kat/{aes.c,rng.c}(OpenSSL 없음)를 그대로 쓴다. 대체한 것은 없다.
#
# 사용: tools/ref-build/ntru-plus-kat.sh [CC] [OPT] [SRC]
#   SRC: zip  = reference/ntru-plus/final        (명세 표지 해시로 묶인 NTRU+.zip, 2026-01-30)
#        main = reference/ntru-plus/git-main      (GitHub main 0c64867, 2026-11-05)
#        kpqclean = reference/KpqClean_ver2/crypto_kem/NTRU+*/clean (KAT 생성기는 final/의 것)
#   예) ntru-plus-kat.sh gcc -O2 zip
#       ntru-plus-kat.sh gcc "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all" main
#
# reference/ 폴더는 저장소 최상위에 있다. worktree에서 실행하면 REF_ROOT로 찾는다.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF_ROOT="${REF_ROOT:-$ROOT/reference}"
[ -d "$REF_ROOT/ntru-plus" ] || REF_ROOT=/mnt/c/work/kpqc-rs/reference
CC="${1:-gcc}"
OPT="${2:--O2}"
SRC="${3:-zip}"
case "$SRC" in
  zip)  BASE="$REF_ROOT/ntru-plus/final" ;;
  main) BASE="$REF_ROOT/ntru-plus/git-main/Reference_Implementation" ;;
  kpqclean) BASE="$REF_ROOT/KpqClean_ver2/crypto_kem" ;;   # 교차 확인. KAT 생성기는 final/의 것을 빌려 씀
  *) echo "unknown SRC: $SRC"; exit 2 ;;
esac
KATDIR="$REF_ROOT/ntru-plus/final/KAT"   # 공식 KAT (zip, KpqC-Final, main 모두 같음)
TAG="$(echo "$CC$OPT" | tr -c 'A-Za-z0-9=._-' '_' | cut -c1-60)"
OUT="$REF_ROOT/build/ntru-plus-$SRC/$TAG"
mkdir -p "$OUT"

echo "NTRU+ ($SRC)  compiler: $($CC --version | head -1)  flags: $OPT"
fail=0
for p in 768:2336 864:2624 1152:3488; do
  n=${p%%:*}; sk=${p##*:}
  IMPL="$BASE/NTRU+$n"; KATSRC="$IMPL/kat"; INC=(-I"$IMPL")
  FIPS="$IMPL/fips202/fips202.c"
  if [ "$SRC" = kpqclean ]; then
    IMPL="$IMPL/clean"; KATSRC="$REF_ROOT/ntru-plus/final/NTRU+$n/kat"
    FIPS="$REF_ROOT/KpqClean_ver2/common/fips202.c"
    INC=(-I"$IMPL" -I"$REF_ROOT/KpqClean_ver2/common" -I"$KATSRC")
  fi
  SRCS=("$IMPL/kem.c" "$IMPL/poly.c" "$IMPL/symmetric.c" "$FIPS")
  [ -f "$IMPL/ntt.c" ] && SRCS+=("$IMPL/ntt.c")
  d="$OUT/$n"; mkdir -p "$d"
  "$CC" $OPT -std=c11 -Wall -Wextra -Wno-unused-result "${INC[@]}" \
    "$KATSRC/PQCgenKAT_kem.c" "$KATSRC/aes.c" "$KATSRC/rng.c" "${SRCS[@]}" \
    -o "$d/PQCgenKAT_kem" 2> "$d/build.log" || { echo "[BUILD FAIL] $n"; head -c 3000 "$d/build.log"; fail=1; continue; }
  ( cd "$d" && ./PQCgenKAT_kem > run.log 2>&1 ) || { echo "[RUN FAIL] $n"; head -c 3000 "$d/run.log"; fail=1; continue; }
  if cmp -s "$d/PQCkemKAT_$sk.rsp" "$KATDIR/NTRU+$n/PQCkemKAT_$sk.rsp" \
     && cmp -s "$d/PQCkemKAT_$sk.req" "$KATDIR/NTRU+$n/PQCkemKAT_$sk.req"; then
    echo "[PASS] NTRU+$n  $(sha256sum "$KATDIR/NTRU+$n/PQCkemKAT_$sk.rsp" | cut -c1-16)"
  else
    echo "[FAIL] NTRU+$n"; fail=1
  fi
  [ -s "$d/build.log" ] && echo "  warnings: $(grep -c 'warning:' "$d/build.log" || true) (see $d/build.log)"
done
exit $fail
