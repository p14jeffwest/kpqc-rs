#!/bin/bash
# SMAUG-T 참조 코드의 KAT 재현을 여러 빌드 조건에서 한 번에 돌린다. (WSL/Linux)
# 사용: tools/ref-build/smaug-t-matrix.sh [VERSION]   (기본값 1.2.1)
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
VER="${1:-1.2.1}"
rc=0
for cfg in "gcc|-O0" "gcc|-O2" "clang|-O3" "gcc|-O1 -g -fsanitize=address,undefined"; do
  cc="${cfg%%|*}"; opt="${cfg#*|}"
  bash "$DIR/smaug-t-kat.sh" "$cc" "$opt" "$VER" 2>&1 \
    | grep -E 'SMAUG-T v|PASS|FAIL|runtime error|ERROR: AddressSanitizer' \
    | sed -E 's/value -?[0-9]+/value N/' | awk '!seen[$0]++' || true
  [ "${PIPESTATUS[0]}" -eq 0 ] || rc=1
done
exit $rc
