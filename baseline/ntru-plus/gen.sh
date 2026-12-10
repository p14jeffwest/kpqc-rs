#!/bin/bash
# NTRU+ baseline 생성 (검증 창 전용, WSL/Linux).
#
# 기대 결과는 모두 C 참조 코드(ntruplus/ntruplus main 0c64867)를 실행해 얻는다. 손으로 넣은 값은 없다.
# 잠근 뒤(3단계 승인 후)에는 결정 기록 없이 다시 만들지 않는다.
#
#   baseline/ntru-plus/gen.sh            전부 다시 만든다
#   baseline/ntru-plus/gen.sh --verify   SHA256SUMS만 확인한다
#   baseline/ntru-plus/gen.sh --lock     README만 바꿨을 때 다시 잠근다
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# 참조 원본은 저장소에 넣지 않는다 (gitignore). 작업 트리에서는 메인 체크아웃의 reference/를 쓴다.
REFROOT="${NTRUP_REFROOT:-$ROOT/reference/ntru-plus/git-main}"
if [ ! -d "$REFROOT" ]; then
  REFROOT="${ROOT%/.claude/worktrees/*}/reference/ntru-plus/git-main"
fi
export NTRUP_REF_DIR="$REFROOT/Reference_Implementation"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/kpqc-target/verify-ntru}"

# 최종판 KAT (1단계 보고서 표: 768 rsp 22c72039…). main 0c64867에서도 같다.
KAT_SHA="22c72039845361ff142273150a59785bada5146c04018ce0a8b67b99a647eaa8  NTRU+768/PQCkemKAT_2336.rsp
0c91227497480095a43403852b3a46e423356cdd00242d654001c3c1566de61c  NTRU+864/PQCkemKAT_2624.rsp
2ddfc810c44f63f8d24086da7c33faf17d66c393f519a5b9cb76b0b7509464c3  NTRU+1152/PQCkemKAT_3488.rsp
36c27b6089b8910733a01fea1136469769b3ca3c35f2b375cfcc592f2112cfaa  NTRU+768/PQCkemKAT_2336.req
36c27b6089b8910733a01fea1136469769b3ca3c35f2b375cfcc592f2112cfaa  NTRU+864/PQCkemKAT_2624.req
36c27b6089b8910733a01fea1136469769b3ca3c35f2b375cfcc592f2112cfaa  NTRU+1152/PQCkemKAT_3488.req"

lock() {
  cd "$HERE"
  find . -type f ! -name SHA256SUMS ! -name gen.log ! -name gen-env.txt | LC_ALL=C sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS
  echo "파일 $(wc -l < SHA256SUMS)개 잠금: baseline/ntru-plus/SHA256SUMS"
}

if [ "${1:-}" = "--verify" ]; then
  cd "$HERE" && sha256sum --quiet -c SHA256SUMS && echo "baseline/ntru-plus SHA256SUMS 확인"
  exit 0
fi
if [ "${1:-}" = "--lock" ]; then
  lock
  exit 0
fi

# 1. 참조 코드 판 기록 (ADR-0014: main 0c64867)
( cd "$REFROOT" && find Reference_Implementation -type f \( -name '*.c' -o -name '*.h' \) | LC_ALL=C sort | xargs sha256sum ) > "$HERE/ref-sources.sha256"

# 2. 공식 KAT 복사 (T1, MIT). 고정 해시로 확인
for p in 768 864 1152; do mkdir -p "$HERE/kat/NTRU+$p"; cp "$REFROOT/KAT/NTRU+$p"/PQCkemKAT_*.{req,rsp} "$HERE/kat/NTRU+$p/"; done
( cd "$HERE/kat" && echo "$KAT_SHA" | sha256sum --quiet -c - )

# 3. C를 실행해 기대 결과 생성 (T1 입력, T2~T5, 누적 벡터)
rm -rf "$HERE"/T2 "$HERE"/T3 "$HERE"/T4 "$HERE"/T5 "$HERE"/ACC "$HERE"/kat/kat-inputs-*.txt
cd "$ROOT/verify"
cargo build --release -q -p ntru-plus-tests
BIN="$CARGO_TARGET_DIR/release/ntrup-verify"
"$BIN" gen --baseline "$HERE" | tee "$HERE/gen.log"

# 4. 생성 환경 기록
{
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "cc: $(cc --version | head -1)"
  echo "rustc: $(rustc --version)"
  echo "profile: release (cc 크레이트 기본 플래그, opt-level 3)"
  echo "reference: ntruplus/ntruplus main 0c64867 Reference_Implementation (ref-sources.sha256)"
  echo "verify: $(cd "$ROOT" && git rev-parse --short HEAD 2>/dev/null || echo '-') + 작업 트리"
} > "$HERE/gen-env.txt"

# 5. 잠금
lock
