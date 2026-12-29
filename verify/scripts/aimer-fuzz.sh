#!/bin/bash
# AIMer fuzzing (verify/fuzz-aimer, docs/aimer/5-verification-certificate.md 6).
#   bash verify/scripts/aimer-fuzz.sh build
#   bash verify/scripts/aimer-fuzz.sh run TARGET SECONDS     one process; writes $OUT/TARGET.end at the end
# Environment: OUT (default $HOME/kpqc-fuzz/aimer/fuzz). Corpus $OUT/corpus/TARGET,
# crashes $OUT/artifacts/TARGET/. The build directory is private ($HOME/kpqc-target/fuzz-aimer).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:-$HOME/kpqc-fuzz/aimer/fuzz}
export CARGO_TARGET_DIR=$HOME/kpqc-target/fuzz-aimer
export CARGO_BUILD_JOBS=2
cd "$ROOT/verify/fuzz-aimer"
case $1 in
build)
    CARGO_BUILD_JOBS=2 cargo +nightly fuzz build --fuzz-dir .
    ;;
run)
    t=$2
    mkdir -p "$OUT/corpus/$t" "$OUT/artifacts/$t"
    rm -f "$OUT/$t.end"
    { date -Is; rustc +nightly -V; git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo "commit: see repository"; sha256sum "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/$t"; } > "$OUT/$t.start"
    rc=0
    cargo +nightly fuzz run --fuzz-dir . "$t" "$OUT/corpus/$t" -- -max_total_time="$3" -max_len=4096 \
        -print_funcs=0 -print_final_stats=1 -artifact_prefix="$OUT/artifacts/$t/" > "$OUT/$t.log" 2>&1 || rc=$?
    { date -Is; echo "rc $rc"; } > "$OUT/$t.end"
    ;;
esac
