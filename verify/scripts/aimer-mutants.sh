#!/bin/bash
# AIMer mutation testing of crates/aimer-sig (docs/aimer/5-verification-certificate.md 8).
# Linux, cargo-mutants 27.
#   bash verify/scripts/aimer-mutants.sh setup            copy the sources into $W (outside the checkout)
#   bash verify/scripts/aimer-mutants.sh quick [ARGS]     every mutant against the quick tests
#   bash verify/scripts/aimer-mutants.sh full FILE [ARGS] the mutants listed in FILE (names as in
#                                                          missed.txt) against all suites, Rust only
# Quick tests: crate tests, verify/aimer-tests static_api.rs, mutation_quick.rs (first cases of
# every T2 file) and mutation_gaps.rs (inputs for the gaps of the first run, I-3). Full: also
# baseline.rs (KAT, T2-T5, T5S, ACC).
# cargo-mutants 27 runs only the tests of the mutated package (--test-package aimer-tests is not
# taken), so the copy moves these files to crates/aimer-sig/tests/ and gives aimer-sig a
# dev-dependency on aimer-tests (default feature rust-impl in the copy, no C). Environment: W (default
# $HOME/kpqc-mutants/aimer), OUT (default $HOME/kpqc-mutants/aimer-out), JOBS (default 2).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=${W:-$HOME/kpqc-mutants/aimer}
OUT=${OUT:-$HOME/kpqc-mutants/aimer-out}
CMD=$1
mkdir -p "$OUT"
shift
# cargo-mutants builds with --package of the mutated crate, so a feature of aimer-tests cannot be
# named: the copy makes rust-impl (no C) the default of aimer-tests instead
FEATURES="--features=aimer-sig/hazmat"
case $CMD in
setup)
    rm -rf "$W"
    mkdir -p "$W/crates" "$W/verify" "$W/baseline"
    cp -r "$ROOT/crates/aimer-sig" "$W/crates/"
    cp -r "$ROOT/verify/aimer-tests" "$ROOT/verify/aimer-ref" "$W/verify/"
    cp -r "$ROOT/baseline/aimer" "$W/baseline/"
    cp "$ROOT/verify/Cargo.lock" "$W/"
    # the full suites only in the second pass
    mkdir -p "$W/slow"
    mv "$W/verify/aimer-tests/tests/baseline.rs" "$W/verify/aimer-tests/tests/miri.rs" "$W/slow/"
    mv "$W/verify/aimer-tests/tests/static_api.rs" "$W/verify/aimer-tests/tests/mutation_quick.rs" \
        "$W/verify/aimer-tests/tests/mutation_gaps.rs" "$W/crates/aimer-sig/tests/"
    printf '\n[dev-dependencies]\naimer-tests = { path = "../../verify/aimer-tests" }\n' >> "$W/crates/aimer-sig/Cargo.toml"
    # inside aimer-sig the features of aimer-tests are not visible: rust-impl is on, c-ref off
    sed -i -e 's/feature = "rust-impl"/all()/g' -e 's/feature = "c-ref"/any()/g' \
        "$W/crates/aimer-sig/tests/static_api.rs" "$W/crates/aimer-sig/tests/mutation_quick.rs" \
        "$W/crates/aimer-sig/tests/mutation_gaps.rs" "$W/slow/baseline.rs"
    sed -i 's/^default = \["c-ref"\]$/default = ["rust-impl"]/' "$W/verify/aimer-tests/Cargo.toml"
    grep -q '^default = \["rust-impl"\]$' "$W/verify/aimer-tests/Cargo.toml"
    cat > "$W/Cargo.toml" <<'T'
[workspace]
resolver = "3"
members = ["crates/aimer-sig", "verify/aimer-tests"]
[workspace.package]
edition = "2024"
publish = false
license = "MIT OR Apache-2.0"
[profile.mutants]
inherits = "dev"
opt-level = 3
debug = false
[profile.mutants.package."*"]
opt-level = 3
T
    cd "$W" && cargo +stable generate-lockfile --offline -q 2>/dev/null || true
    echo "set up $W"
    ;;
quick)
    # a mutant can make a test allocate without end (2026-12-28: 5.2 GB, the OOM killer then ended every
    # WSL session): cap each process. A mutant that hits the cap fails its test and counts as caught.
    ulimit -v 2000000
    cd "$W"
    AIMER_THREADS=1 cargo +stable mutants --package aimer-sig $FEATURES --profile=mutants \
        -j "${JOBS:-2}" --timeout 600 --output "$OUT/quick" "$@" -- -- --test-threads=1
    ;;
full)
    list=$1
    shift
    cp "$W/slow/baseline.rs" "$W/crates/aimer-sig/tests/"
    ulimit -v 2000000
    cd "$W"
    re=$(sed -e 's/[][\.*^$(){}+?|/]/\\&/g' "$list" | paste -sd'|')
    # cargo-mutants exits with 2 when a mutant survives: take baseline.rs out in any case
    rc=0
    AIMER_THREADS=1 cargo +stable mutants --package aimer-sig $FEATURES --profile=mutants \
        -j "${JOBS:-1}" --timeout 3000 --output "$OUT/full" --re "^($re)\$" "$@" -- -- --test-threads=1 || rc=$?
    rm "$W/crates/aimer-sig/tests/baseline.rs"
    exit $rc
    ;;
esac
