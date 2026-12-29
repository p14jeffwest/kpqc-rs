#!/bin/bash
# aimer-kat.sh를 여러 컴파일러, 옵션 조건으로 돌린다. (WSL/Linux에서 실행)
# 조건은 서로 독립이라 동시에 돌린다 (JOBS개씩, 조건마다 파라미터 6개가 또 동시에 돈다).
# 사용: [JOBS=n] tools/ref-build/aimer-matrix.sh [SRC]   (SRC: 3.0-1205 | 3.0-0825)
set -uo pipefail
S="$(cd "$(dirname "$0")" && pwd)/aimer-kat.sh"
SRC="${1:-3.0-1205}"
N="$(nproc)"; JOBS="${JOBS:-$(( N > 11 ? N / 6 : 1 ))}"
SAN="-g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
{
  for cc in gcc clang; do
    for o in -O0 -O2 -O3 -Os; do printf '%s\t%s\n' "$cc" "$o"; done
    for o in -O0 -O1 -O2 -O3; do printf '%s\t%s\n' "$cc" "$o $SAN"; done
  done
} | xargs -d '\n' -P "$JOBS" -I{} bash -c '
  IFS=$'"'\t'"' read -r cc opt <<< "$1"
  out="$(bash "$2" "$cc" "$opt" "$3" 2>&1)"; rc=$?
  printf "%s\n" "$out"; exit $rc' _ {} "$S" "$SRC"
exit $?
