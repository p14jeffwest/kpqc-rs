#!/bin/bash
# AIMer baseline 생성 (검증 창 전용, WSL/Linux).
#
# 기대 결과는 모두 C 참조 코드(v3.0, 커밋 1453a7c, ADR-0024)를 실행해 얻는다. 손으로 넣은 값은 없다.
# 잠근 뒤(3단계 승인 후)에는 결정 기록 없이 다시 만들지 않는다.
#
#   baseline/aimer/gen.sh            전부 다시 만든다 (코어 2개로 수십 분)
#   baseline/aimer/gen.sh --verify   SHA256SUMS와, 목록에 없는 파일이 있는지 확인한다
#   baseline/aimer/gen.sh --lock     README만 바꿨을 때 다시 잠근다
#
# 환경 변수: AIMER_REFROOT (공식 zip을 푼 폴더), AIMER_THREADS (기본 2), CARGO_TARGET_DIR
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# 참조 원본은 저장소에 넣지 않는다 (gitignore). 작업 트리에서는 메인 체크아웃의 reference/를 쓴다.
REFROOT="${AIMER_REFROOT:-$ROOT/reference/build/aimer-v3/zip}"
if [ ! -d "$REFROOT" ]; then
  REFROOT="${ROOT%/.claude/worktrees/*}/reference/build/aimer-v3/zip"
fi
export AIMER_REF_DIR="$REFROOT/Reference_Implementation"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/kpqc-target/verify-aimer}"
export AIMER_THREADS="${AIMER_THREADS:-2}"

# 공식 KAT 해시 (docs/project/references.md, 1단계 보고서). .req는 여섯 셋이 같다
REQ_SHA="81ff60e3ef698751e5572f0bb7f831f069605229c220ee1cf27a92572d6ebc7e"
RSP_SHA="be34ec6df94f4d6ebf7907bfb4931016ac61e66bffb044c28628aafcdc33ca2e  aimer-128f/PQCsignKAT_48.rsp
bc342cd9bf8d772e23c44832d6149b55c2b23e4d2f2e764797a5205854682a99  aimer-128s/PQCsignKAT_48.rsp
99bac16644518d92b5538ae04a31db106be20f05264f5393e31af661ac8f3f1a  aimer-192f/PQCsignKAT_72.rsp
731a3fe5598c404d8e013d110a8b9e546857159b6ed10a4904734fd888af67ff  aimer-192s/PQCsignKAT_72.rsp
98fc8688751b59eceb5253dcf6975b2b2b980f0abfb856fc36240a477c287215  aimer-256f/PQCsignKAT_96.rsp
bf98e99b4539abbcd79af642acddd8783c2f55d1e5a3d89a5858145f92cf6693  aimer-256s/PQCsignKAT_96.rsp"

files() { find . -type f ! -name SHA256SUMS ! -name gen.log ! -name gen-env.txt | LC_ALL=C sort | sed 's|^\./||'; }
lock() {
  cd "$HERE"
  files | xargs sha256sum > SHA256SUMS
  echo "파일 $(wc -l < SHA256SUMS)개 잠금: baseline/aimer/SHA256SUMS"
}

case "${1:-}" in
  --verify)
    cd "$HERE"
    sha256sum --quiet -c SHA256SUMS
    diff <(files) <(cut -c67- SHA256SUMS) || { echo "SHA256SUMS에 없는 파일이 있다"; exit 1; }
    echo "baseline/aimer SHA256SUMS 확인"
    exit 0 ;;
  --lock) lock; exit 0 ;;
  "") ;;
  *) echo "사용: gen.sh [--verify|--lock]"; exit 2 ;;
esac

# 두 번 겹쳐 돌면 같은 파일에 섞어 쓴다. 하나만 돌게 한다
exec 9> "${TMPDIR:-/tmp}/aimer-gen.lock"
flock -n 9 || { echo "gen.sh가 이미 돌고 있다"; exit 1; }

# 1. 참조 코드 판 기록
( cd "$REFROOT" && find Reference_Implementation -type f \( -name '*.c' -o -name '*.h' \) | LC_ALL=C sort | xargs sha256sum ) > "$HERE/ref-sources.sha256"

# 2. 공식 KAT 확인. .req 하나와 라이선스(MIT)만 복사하고, .rsp(22 MB)는 짧은 형태로 줄인다 (kat.rs)
( cd "$REFROOT/KAT" && echo "$RSP_SHA" | sha256sum --quiet -c - )
mkdir -p "$HERE/kat"
for s in 128f 128s 192f 192s 256f 256s; do
  echo "$REQ_SHA  $(ls "$REFROOT/KAT/aimer-$s"/*.req)" | sha256sum --quiet -c -
done
cp "$REFROOT/KAT/aimer-128f/PQCsignKAT_48.req" "$HERE/kat/PQCsignKAT.req"
cp "$REFROOT/LICENSE" "$HERE/kat/LICENSE"

# 3. C를 실행해 기대 결과 생성 (T1 짧은 형태, T2~T5, 탐색 벡터, 누적 벡터)
rm -rf "$HERE"/T2 "$HERE"/T3 "$HERE"/T4 "$HERE"/T5 "$HERE"/T5S "$HERE"/ACC "$HERE"/kat/aimer-*.txt
cd "$ROOT/verify"
nice cargo build -j 2 --release -q -p aimer-tests
nice "$CARGO_TARGET_DIR/release/aimer-verify" gen --baseline "$HERE" --kat-dir "$REFROOT/KAT" | tee "$HERE/gen.log"
grep -q "FAIL" "$HERE/gen.log" && { echo "생성 실패"; exit 1; }

# 4. 생성 환경 기록
{
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "cc: $(cc --version | head -1)"
  echo "alt cc: $(clang --version | head -1)"
  echo "rustc: $(rustc --version)"
  echo "profile: release (cc 크레이트 기본 플래그, opt-level 3; 다른 컴파일러 형태는 clang -O1)"
  echo "reference: AIMer.zip (커밋 1453a7c) Reference_Implementation (ref-sources.sha256)"
} > "$HERE/gen-env.txt"

# 5. 잠금
lock
