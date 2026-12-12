#!/bin/bash
# ntru-plus-kat.sh를 여러 컴파일러, 옵션 조건으로 돌린다. (WSL/Linux에서 실행)
# 사용: tools/ref-build/ntru-plus-matrix.sh [SRC]   (SRC: zip | main, 기본 zip)
set -uo pipefail
S="$(dirname "$0")/ntru-plus-kat.sh"
SRC="${1:-zip}"
rc=0
bash "$S" gcc -O0 "$SRC" || rc=1
bash "$S" gcc -O2 "$SRC" || rc=1
bash "$S" clang -O3 "$SRC" || rc=1
bash "$S" gcc "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all" "$SRC" || rc=1
bash "$S" clang "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all" "$SRC" || rc=1
exit $rc
