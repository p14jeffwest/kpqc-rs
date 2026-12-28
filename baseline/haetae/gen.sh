#!/bin/bash
# HAETAE baseline 생성 (검증 창 전용, WSL/Linux).
#
# 기대 결과는 모두 C 참조 코드(1.2.1, ADR-0019)를 실행해 얻는다. 손으로 넣은 값은 없다.
# 잠근 뒤(3단계 승인 후)에는 결정 기록 없이 다시 만들지 않는다.
#
#   baseline/haetae/gen.sh            전부 다시 만든다 (8코어에서 몇 분)
#   baseline/haetae/gen.sh --verify   SHA256SUMS와, 목록에 없는 파일이 있는지 확인한다
#   baseline/haetae/gen.sh --lock     README만 바꿨을 때 다시 잠근다
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# 참조 원본은 저장소에 넣지 않는다 (gitignore). 작업 트리에서는 메인 체크아웃의 reference/를 쓴다.
REFROOT="${HAETAE_REFROOT:-$ROOT/reference/haetae/v1.2.1/HAETAE-1.2.1}"
if [ ! -d "$REFROOT" ]; then
  REFROOT="${ROOT%/.claude/worktrees/*}/reference/haetae/v1.2.1/HAETAE-1.2.1"
fi
export HAETAE_REF_DIR="$REFROOT/reference_implementation"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/kpqc-target/verify-haetae}"

# 공식 KAT 해시 (공식 zip의 kat/SHA256SUMS, 1단계 보고서와 같다)
KAT_SHA="d0880518f50098443b49bebc8e0d0530ff1bb1f8a2b1f36c3d83bef5169e064d  PQCsignKAT_haetae_mode2.req
d0880518f50098443b49bebc8e0d0530ff1bb1f8a2b1f36c3d83bef5169e064d  PQCsignKAT_haetae_mode3.req
d0880518f50098443b49bebc8e0d0530ff1bb1f8a2b1f36c3d83bef5169e064d  PQCsignKAT_haetae_mode5.req
62911d379a541e24c6f08b3af773a4f7aa43eb9c027d82ffb91c8475a9b8a0f8  PQCsignKAT_haetae_mode2.rsp
90a554781896f3b9fdb054c117e522870aa7a0b6d2349b86c6621e013ac341da  PQCsignKAT_haetae_mode3.rsp
a2f468aec35bd97425c0a90b3b51b2fc61bea1a66253c021d9931598b9b4b6e1  PQCsignKAT_haetae_mode5.rsp"

files() { find . -type f ! -name SHA256SUMS ! -name gen.log ! -name gen-env.txt | LC_ALL=C sort | sed 's|^\./||'; }
lock() {
  cd "$HERE"
  files | xargs sha256sum > SHA256SUMS
  echo "파일 $(wc -l < SHA256SUMS)개 잠금: baseline/haetae/SHA256SUMS"
}

case "${1:-}" in
  --verify)
    cd "$HERE"
    sha256sum --quiet -c SHA256SUMS
    diff <(files) <(cut -c67- SHA256SUMS) || { echo "SHA256SUMS에 없는 파일이 있다"; exit 1; }
    echo "baseline/haetae SHA256SUMS 확인"
    exit 0 ;;
  --lock) lock; exit 0 ;;
  "") ;;
  *) echo "사용: gen.sh [--verify|--lock]"; exit 2 ;;
esac

# 두 번 겹쳐 돌면 같은 파일에 섞어 쓴다. 하나만 돌게 한다
exec 9> "${TMPDIR:-/tmp}/haetae-gen.lock"
flock -n 9 || { echo "gen.sh가 이미 돌고 있다"; exit 1; }

# 1. 참조 코드 판 기록
( cd "$REFROOT" && find reference_implementation -type f \( -name '*.c' -o -name '*.h' \) | LC_ALL=C sort | xargs sha256sum ) > "$HERE/ref-sources.sha256"

# 2. 공식 KAT 복사 (T1, MIT). 고정 해시로 확인
mkdir -p "$HERE/kat"
cp "$REFROOT"/kat/PQCsignKAT_haetae_mode{2,3,5}.{req,rsp} "$REFROOT/LICENSE" "$HERE/kat/"
( cd "$HERE/kat" && echo "$KAT_SHA" | sha256sum --quiet -c - )

# 3. C를 실행해 기대 결과 생성 (T1 입력, T2~T5, 탐색 벡터, 누적 벡터)
rm -rf "$HERE"/T2 "$HERE"/T3 "$HERE"/T4 "$HERE"/T5 "$HERE"/T5S "$HERE"/ACC "$HERE"/kat/kat-inputs-*.txt
cd "$ROOT/verify"
cargo build --release -q -p haetae-tests
"$CARGO_TARGET_DIR/release/haetae-verify" gen --baseline "$HERE" | tee "$HERE/gen.log"

# 4. 생성 환경 기록
{
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "cc: $(cc --version | head -1)"
  echo "rustc: $(rustc --version)"
  echo "profile: release (cc 크레이트 기본 플래그, opt-level 3)"
  echo "reference: HAETAE-1.2.1.zip reference_implementation (ref-sources.sha256)"
} > "$HERE/gen-env.txt"

# 5. 잠금
lock
