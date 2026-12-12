#!/bin/bash
# Fetches the NTRU+ C reference code that the verify crates build (ADR-0014: ntruplus/ntruplus
# main 0c64867, Reference_Implementation) for a checkout without the gitignored reference/ folder,
# e.g. the machine that runs the 24-hour fuzzing (ADR-0017 V-1). The sources are checked against
# baseline/ntru-plus/ref-sources.sha256, the hashes the baseline was generated with.
#
#   bash verify/scripts/ntru-plus-fetch-ref.sh [DEST]      (default DEST: reference/ntru-plus/git-main)
#   export NTRUP_REF_DIR=DEST/Reference_Implementation     (not needed for the default DEST)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/reference/ntru-plus/git-main}
COMMIT=0c648674f33c962bd067db0715cf2111f37916ea
URL=https://github.com/ntruplus/ntruplus.git
SUMS=$ROOT/baseline/ntru-plus/ref-sources.sha256

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# autocrlf off: the hashes are of the files with LF line ends
git -c core.autocrlf=false clone --quiet --filter=blob:none --no-checkout "$URL" "$TMP/ntruplus"
git -C "$TMP/ntruplus" -c core.autocrlf=false archive --format=tar "$COMMIT" Reference_Implementation > "$TMP/ref.tar"
mkdir -p "$DEST"
tar -xf "$TMP/ref.tar" -C "$DEST"
(cd "$DEST" && sha256sum --quiet -c "$SUMS")
echo "NTRU+ reference code: $DEST/Reference_Implementation (commit $COMMIT, $(wc -l < "$SUMS") files match ref-sources.sha256)"
if [ "$DEST" != "$ROOT/reference/ntru-plus/git-main" ]; then
  echo "export NTRUP_REF_DIR=$DEST/Reference_Implementation"
fi
