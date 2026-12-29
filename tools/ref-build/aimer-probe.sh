#!/bin/bash
# AIMer C 참조 코드의 스택·힙·시간·비밀 의존 분기를 잰다. (WSL/Linux, valgrind 필요)
# 사용: tools/ref-build/aimer-probe.sh MODE [CC] [OPT] [SRC] [PARAMS...]
#   MODE: mem | time | ct | ct0 | tree    SRC: 3.0-1205 | 3.0-0825 (aimer-kat.sh와 같다)
#   time은 한 번에 하나씩, 나머지는 파라미터를 동시에 돌린다.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REF_ROOT="${REF_ROOT:-$HERE/../../reference}"
[ -d "$REF_ROOT/AIMer" ] || REF_ROOT=/mnt/c/work/kpqc-rs/reference
MODE="${1:?mode}"; CC="${2:-gcc}"; OPT="${3:--O3}"; SRC="${4:-3.0-1205}"
shift $(( $# < 4 ? $# : 4 ))
[ $# -gt 0 ] || set -- 128f 128s 192f 192s 256f 256s
BASE="$REF_ROOT/build/aimer-v3"
case "$SRC" in
  3.0-1205) IMPL="$BASE/zip/Reference_Implementation" ;;
  3.0-0825) IMPL="$BASE/up/734cc76/Reference_Implementation" ;;
  *) echo "unknown SRC: $SRC"; exit 2 ;;
esac
OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
EXTRA=(); [[ "$MODE" = ct* ]] && EXTRA=(-include "$HERE/aimer-declassify.h")
run_one() {
  local p="$1" lvl="${1%[fs]}" x="$OUT/$1" w
  w="samsungsds_aimer_${p}_ref_hash_update"
  # shellcheck disable=SC2086
  ( cd "$IMPL" && "$CC" $OPT -g -std=gnu11 -I. -DPARAMS="$p" "${EXTRA[@]}" \
      -D__real_hash_absorb="__real_$w" -D__wrap_hash_absorb="__wrap_$w" \
      aim3.c field_common.c "field$lvl.c" hash.c sign.c tree.c \
      common/aes.c common/fips202.c common/rng.c "$HERE/aimer-probe.c" -o "$x" -lpthread \
      -Wl,--wrap=malloc,--wrap=calloc,--wrap=free,--wrap=randombytes,--wrap="$w" ) 2>"$x.log" \
      || { echo "[BUILD FAIL] $p"; head -c 2000 "$x.log"; return 1; }
  case "$MODE" in
    ct|ct0|tree)
      valgrind -q --error-limit=no --num-callers=4 --main-stacksize=16777216 "$x" "$MODE" 2>"$x.vg" || true
      if [ "$MODE" != tree ]; then
        # 오류가 난 위치만 모아 센다
        awk '/(Conditional jump|Use of uninit|Syscall)/{k=$0; sub(/^==[0-9]+== */,"",k); getline; f=$0; sub(/^==[0-9]+== *at 0x[0-9A-F]+: /,"",f); getline; g=$0; sub(/^==[0-9]+== *by 0x[0-9A-F]+: /,"",g); print "    " k " @ " f " <- " g}' "$x.vg" | sort | uniq -c | head -20
      fi ;;
    *) "$x" "$MODE" ;;
  esac
}
echo "== $MODE $SRC $CC $OPT"
if [ "$MODE" = time ]; then for p in "$@"; do run_one "$p"; done
else for p in "$@"; do { run_one "$p" > "$OUT/$p.out" 2>&1; } & done; wait
  for p in "$@"; do head -c 6000 "$OUT/$p.out"; done; fi
