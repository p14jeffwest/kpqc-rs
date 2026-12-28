#!/bin/bash
# haetae-kat.sh를 여러 컴파일러, 옵션 조건으로 돌린다. (WSL/Linux에서 실행)
# 사용: tools/ref-build/haetae-matrix.sh [SRC]   (SRC: 1.2.1 | 1.2.0 | 1.1.2 | kpqclean, 기본 1.2.1)
set -uo pipefail
S="$(dirname "$0")/haetae-kat.sh"
SRC="${1:-1.2.1}"
rc=0
bash "$S" gcc -O0 "$SRC" || rc=1
bash "$S" gcc -O2 "$SRC" || rc=1
bash "$S" clang -O3 "$SRC" || rc=1
bash "$S" gcc "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all" "$SRC" || rc=1
bash "$S" clang "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all" "$SRC" || rc=1
exit $rc
