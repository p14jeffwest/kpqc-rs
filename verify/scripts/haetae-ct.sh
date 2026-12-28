#!/bin/bash
# HAETAE constant-time check (docs/haetae/5-conversion-certificate.md). Linux x86_64, Valgrind,
# binutils for ARM; rust-std for i686-unknown-linux-musl and thumbv7em-none-eabihf.
#   bash verify/scripts/haetae-ct.sh [OUT_DIR]      (default $HOME/kpqc-fuzz/haetae/ct)
# 1. Valgrind memcheck with secret bytes marked as undefined: x86_64 and i686, opt-level 3 and s,
#    and i686 without CMOV. Every branch and address that depends on a secret is listed by place.
# 2. thumbv7em machine code: source lines of conditional branches, conditional loads and calls of
#    compiler helpers, opt-level 3, s, z.
# The reader compares the places with the public ones in 2-conversion-design.md 3.2.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$HOME/kpqc-fuzz/haetae/ct}
T=${CARGO_TARGET_DIR:-$HOME/kpqc-target}
mkdir -p "$OUT"
cd "$ROOT/verify"
memcheck() { # name target opt-level [RUSTFLAGS]
    CARGO_TARGET_DIR=$T/ct-$1 CARGO_PROFILE_RELEASE_OPT_LEVEL=$3 RUSTFLAGS=${4:-} \
        cargo build --release -q -p haetae-tests --no-default-features --features rust-impl --target "$2"
    for m in 2 3 5; do
        valgrind --error-limit=no --read-inline-info=yes --num-callers=12 --main-stacksize=33554432 \
            --log-file="$OUT/$1-$m.log" "$T/ct-$1/$2/release/haetae-verify" ct --target rust --param $m > "$OUT/$1-$m.txt" 2>&1
        echo "== $1 mode $m"
        grep -v "reports 0" "$OUT/$1-$m.txt"
        python3 scripts/haetae-ct-sites.py "$OUT/$1-$m.log"
    done
}
memcheck x64 x86_64-unknown-linux-gnu 3
memcheck x64s x86_64-unknown-linux-gnu s
memcheck i686 i686-unknown-linux-musl 3
memcheck i686s i686-unknown-linux-musl s
memcheck i686nocmov i686-unknown-linux-musl 3 "-C target-feature=-cmov"
cd haetae-asm
for o in 3 s z; do
    CARGO_TARGET_DIR=$T/haetae-asm-$o CARGO_PROFILE_RELEASE_OPT_LEVEL=$o cargo build --release -q --target thumbv7em-none-eabihf
    python3 ../scripts/haetae-asm-branches.py "$T/haetae-asm-$o/thumbv7em-none-eabihf/release/libhaetae_asm.a" \
        arm-none-eabi-objdump arm-none-eabi-addr2line > "$OUT/thumb-$o.txt"
done
echo "thumbv7em: $OUT/thumb-{3,s,z}.txt"
