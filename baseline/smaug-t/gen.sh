#!/bin/bash
# SMAUG-T baseline 생성 (검증 창 전용, WSL/Linux).
#
# 기대 결과는 모두 C 참조 코드(v1.2.1)를 실행해 얻는다. 손으로 넣은 값은 없다.
# 잠근 뒤(3단계 승인 후)에는 결정 기록 없이 다시 만들지 않는다.
#
#   baseline/smaug-t/gen.sh            전부 다시 만든다
#   baseline/smaug-t/gen.sh --verify   SHA256SUMS만 확인한다
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
REF="$ROOT/reference/smaug-t/v1.2.1/SMAUG-T-1.2.1"
ZIP="$ROOT/reference/smaug-t/downloads/SMAUG-T-1.2.1-dist.zip"
ZIP_SHA=3fc6b6bbf85d9f0bd9b96567bab339f781acd63642f93f2b2090caaced5b0fc9
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/kpqc-target/verify}"

lock() {
  cd "$HERE"
  find . -type f ! -name SHA256SUMS ! -name gen.log ! -name gen-env.txt | LC_ALL=C sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS
  echo "파일 $(wc -l < SHA256SUMS)개 잠금: baseline/smaug-t/SHA256SUMS"
}

if [ "${1:-}" = "--verify" ]; then
  cd "$HERE" && sha256sum --quiet -c SHA256SUMS && echo "baseline/smaug-t SHA256SUMS 확인"
  exit 0
fi
if [ "${1:-}" = "--lock" ]; then  # 설명 파일(README)만 바꿨을 때
  lock
  exit 0
fi

# 1. Check the reference code version (ADR-0005)
if [ -f "$ZIP" ]; then
  echo "$ZIP_SHA  $ZIP" | sha256sum --quiet -c -
fi
( cd "$REF/reference_implementation" && find src include -type f | LC_ALL=C sort | xargs sha256sum ) > "$HERE/ref-sources.sha256"

# 2. 공식 KAT 복사 (T1). 업스트림 SHA256SUMS로 확인
mkdir -p "$HERE/kat"
cp "$REF"/kat/PQCkemKAT_smaugt_mode{1,3,5,t}.rsp "$REF/kat/SHA256SUMS" "$HERE/kat/"
( cd "$HERE/kat" && grep '\.rsp$' SHA256SUMS | sha256sum --quiet -c - )
mv "$HERE/kat/SHA256SUMS" "$HERE/kat/SHA256SUMS.upstream"

# 3. C를 실행해 기대 결과 생성 (T1 입력, T2~T5, 누적 벡터)
rm -rf "$HERE"/T2 "$HERE"/T3 "$HERE"/T4 "$HERE"/T5 "$HERE"/ACC
cd "$ROOT/verify"
cargo build --release -q -p smaug-t-tests
BIN="$CARGO_TARGET_DIR/release/smaugt-verify"
"$BIN" gen --baseline "$HERE" | tee "$HERE/gen.log"

# 4. 생성 환경 기록
{
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "cc: $(cc --version | head -1)"
  echo "rustc: $(rustc --version)"
  echo "profile: release (cc 크레이트 기본 플래그, opt-level 3)"
  echo "verify: $(cd "$ROOT" && git rev-parse --short HEAD 2>/dev/null || echo '-') + 작업 트리"
} > "$HERE/gen-env.txt"

# 5. 잠금
lock
