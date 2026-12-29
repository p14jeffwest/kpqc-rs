#!/bin/bash
# AIMer C 참조 코드를 빌드하고 공식 KAT를 재현한다. (WSL/Linux에서 실행)
#
# 공식 Makefile과 다른 점: 컴파일러와 옵션을 바꿔 가며 돌리기 위해 소스를 직접 컴파일한다.
# 소스 목록과 DRBG(common/{rng.c,aes.c})는 Makefile과 같다. 파라미터 6개를 동시에 돌린다.
#
# 사용: tools/ref-build/aimer-kat.sh [CC] [OPT] [SRC]
#   SRC: 3.0-1205 (기본, 기준) = 커밋 1453a7c의 AIMer.zip
#        3.0-0825               = 커밋 734cc76의 AIMer.zip (명세 표지 해시)
#   예) aimer-kat.sh gcc -O2
#       aimer-kat.sh clang "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"
#
# reference/ 폴더는 저장소 최상위에 있다. worktree에서 실행하면 REF_ROOT로 찾는다.
# 원본 zip은 고치지 않고 reference/build/aimer-v3/ 아래에 푼 사본을 쓴다.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF_ROOT="${REF_ROOT:-$ROOT/reference}"
[ -d "$REF_ROOT/AIMer" ] || REF_ROOT=/mnt/c/work/kpqc-rs/reference
CC="${1:-gcc}"
OPT="${2:--O3}"
SRC="${3:-3.0-1205}"
BASE="$REF_ROOT/build/aimer-v3"
case "$SRC" in
  3.0-1205) PKG="$BASE/zip" ;;
  3.0-0825) PKG="$BASE/up/734cc76" ;;
  *) echo "unknown SRC: $SRC"; exit 2 ;;
esac
IMPL="$PKG/Reference_Implementation"
[ -d "$IMPL" ] || { echo "not extracted: $PKG"; exit 2; }
TAG="$(echo "$CC$OPT" | tr -c 'A-Za-z0-9=._-' '_' | cut -c1-70)"
# 실행 파일과 .rsp는 WSL 안의 임시 폴더에 두고, 로그만 남긴다.
OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
LOG="$BASE/logs/kat-$SRC/$TAG"; mkdir -p "$LOG"

echo "AIMer ($SRC)  compiler: $($CC --version | head -1)  flags: $OPT"

run_one() {
  local p="$1" d="$OUT/$1" lvl="${1%[fs]}" kat rsp
  mkdir -p "$d"
  kat="$PKG/KAT/aimer-$p"
  rsp="$(basename "$kat"/PQCsignKAT_*.rsp .rsp)"
  # shellcheck disable=SC2086
  ( cd "$IMPL" && "$CC" $OPT -std=c11 -I. -Wall -Wextra -DPARAMS="$p" \
      aim3.c field_common.c "field$lvl.c" hash.c sign.c tree.c \
      common/aes.c common/fips202.c common/rng.c test/PQCgenKAT_sign.c \
      -o "$d/kat" ) 2>&1 | head -c 20000 > "$LOG/$p.build.log" || true
  [ -x "$d/kat" ] || { echo "[BUILD FAIL] $p"; head -c 2000 "$LOG/$p.build.log"; return 1; }
  if ! ( cd "$d" && ./kat 2>&1 | head -c 20000 > "$LOG/$p.run.log"; exit "${PIPESTATUS[0]}" ); then
    echo "[RUN FAIL] $p"; head -c 2000 "$LOG/$p.run.log"; return 1
  fi
  local w; w="$(grep -c 'warning:' "$LOG/$p.build.log" || true)"
  if cmp -s "$d/$rsp.rsp" "$kat/$rsp.rsp" && cmp -s "$d/$rsp.req" "$kat/$rsp.req"; then
    echo "[PASS] $p  rsp=$(sha256sum "$d/$rsp.rsp" | cut -c1-16)  warnings=$w"
  else
    echo "[FAIL] $p"; return 1
  fi
}

pids=(); fail=0
for p in 128f 128s 192f 192s 256f 256s; do run_one "$p" & pids+=($!); done
for i in "${pids[@]}"; do wait "$i" || fail=1; done
exit $fail
