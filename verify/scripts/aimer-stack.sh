#!/bin/bash
# AIMer stack depth (docs/aimer/5-verification-certificate.md 7): rustc 1.87, stable, nightly x
# opt-level 3, s, z; every public operation, direct call and through a function pointer (-np).
#   bash verify/scripts/aimer-stack.sh [TOOLCHAINS] [OPTS]
# Environment: OUT (default $HOME/kpqc-fuzz/aimer/stack), AIMER_THREADS (default 2).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:-$HOME/kpqc-fuzz/aimer/stack}
T=${CARGO_TARGET_DIR:-$HOME/kpqc-target}/aimer-stack
export AIMER_THREADS=${AIMER_THREADS:-2}
mkdir -p "$OUT"
cd "$ROOT/verify"
OPS=none
for o in keygen load sign sign-ctx sign-rng try-sign-rng sign-parts verify verify-ctx verify-parts; do OPS=$OPS,$o,$o-np; done
for tc in ${1:-1.87 stable nightly}; do
    for o in ${2:-3 s z}; do
        c=$tc-$o
        CARGO_PROFILE_RELEASE_OPT_LEVEL=$o CARGO_TARGET_DIR=$T/$c cargo "+$tc" build -j 2 --release -q -p aimer-tests --features rust-impl
        B=$T/$c/release/aimer-verify
        { rustc "+$tc" -V; "$B" stack --targets rust --ops "$OPS" --reps 3; } > "$OUT/rust-$c.txt"
        echo "done $c"
    done
done
# C through the shim (gcc, flags of aimer-ref/build.rs), for reference: C keeps its large buffers on the heap
"$T/stable-3/release/aimer-verify" stack --targets c --ops none,keygen,load,sign,verify --reps 3 > "$OUT/c.txt"
echo "done c"
