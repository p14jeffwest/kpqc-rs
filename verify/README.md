# verify (verification only, not published)

검증 창(ADR-0006)이 쓴다. 설계와 판정 기준은 `docs/smaug-t/3-test-design.md`, `docs/ntru-plus/3-test-design.md`에 있다.

| 경로 | 내용 |
|---|---|
| `smaug-t-ref/` | SMAUG-T v1.2.1 C 참조 코드를 `cc`로 4개 모드 빌드해 FFI로 부르는 크레이트. `unsafe`는 여기에만 있다 |
| `smaug-t-tests/` | 시험 실행기 `smaugt-verify`와 `cargo test`. baseline 생성(C), 비교, 차등 시험 |
| `scripts/c-check.sh` | C를 여러 컴파일러, ASan·UBSan, gcov로 다시 빌드해 baseline과 비교 |
| `ntru-plus-ref/` | NTRU+ (`main` `0c64867`) C 참조 코드를 3개 파라미터로 빌드해 FFI로 부르는 크레이트 |
| `ntru-plus-tests/` | NTRU+ 시험 실행기 `ntrup-verify`와 `cargo test` |
| `scripts/ntru-plus-c-check.sh` | NTRU+ C를 여러 컴파일러, ASan·UBSan, gcov로 다시 빌드해 baseline과 비교 |
| `fuzz-ntru-plus/` | NTRU+ cargo-fuzz 대상 4개 (C와 Rust 차등, 5단계). 사용법은 그 폴더의 `README.md` |
| `scripts/ntru-plus-fetch-ref.sh` | `reference/`가 없는 체크아웃에서 NTRU+ C 참조 코드를 공개 원본에서 받아 `ref-sources.sha256`으로 검사 (ADR-0017 V-1) |
| `scripts/ntru-plus-rust-cov.sh` | NTRU+ Rust 커버리지 (5단계) |

WSL(Ubuntu)에서 실행한다. Windows와 target 폴더가 섞이지 않게 `CARGO_TARGET_DIR`을 WSL 홈에 둔다.

```bash
cd verify
export CARGO_TARGET_DIR=$HOME/kpqc-target/verify
cargo test --release                                    # T1, T3~T5를 C로 재현
cargo run --release --bin smaugt-verify -- check --baseline ../baseline/smaug-t --target c
scripts/c-check.sh matrix | sanitize | coverage
```

C 참조 코드는 `reference/smaug-t/v1.2.1/`, `reference/ntru-plus/git-main/`(커밋하지 않음, `docs/project/references.md`)에서 읽는다.
