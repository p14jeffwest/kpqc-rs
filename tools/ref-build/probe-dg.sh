#!/bin/bash
# BUG-SMAUG-002 재현: v1.1.1과 v1.2.0의 d_gaussian_poly 출력에서 0 계수 비율을 비교한다.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
for v in 1.1.1 1.2.0 1.2.1; do
  IMPL="$ROOT/reference/smaug-t/v$v/SMAUG-T-$v/reference_implementation"
  OUT="$ROOT/reference/build/probe-dg-v$v"
  gcc -O2 -std=c11 -DSMAUGT_CONFIG_MODE=SMAUGT_MODE1 -I"$IMPL/include" \
    "$ROOT/tools/ref-build/probe-dg.c" "$IMPL/src/dg.c" "$IMPL/src/fips202.c" -o "$OUT"
  printf "v%s  " "$v"; "$OUT"
done
