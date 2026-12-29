# verify (verification only, not published)

검증 창(ADR-0006)이 쓴다. 설계와 판정 기준은 `docs/smaug-t/3-test-design.md`, `docs/ntru-plus/3-test-design.md`, `docs/haetae/3-test-design.md`에 있다.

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
| `haetae-ref/` | HAETAE 1.2.1 C 참조 코드를 3개 모드 × 2개 형(64비트, 32비트 경로)으로 빌드해 FFI로 부르는 크레이트 |
| `haetae-tests/` | HAETAE 시험 실행기 `haetae-verify`와 `cargo test` |
| `scripts/haetae-c-check.sh` | HAETAE C를 여러 컴파일러, ASan·UBSan, gcov로 다시 빌드해 baseline과 비교. 입력 범위 밖의 UB 확인(`probe`) |
| `fuzz-haetae/` | HAETAE cargo-fuzz 대상 5개 (C와 Rust 차등, 5단계). 사용법은 그 폴더의 `README.md` |
| `haetae-asm/` | thumbv7em과 aarch64 기계어를 보기 위한 심볼 모음 (자체 워크스페이스, 5단계 상수 시간 확인) |
| `scripts/haetae-ct.sh` | HAETAE 상수 시간 확인: Valgrind(x86_64, i686), thumbv7em 분기 목록. `haetae-ct-sites.py`, `haetae-asm-branches.py`를 쓴다 |
| `scripts/haetae-ct-matrix.sh` | 위 상수 시간 확인을 rustc 버전(1.87, 안정판, nightly)과 최적화 옵션(0~3, s, z, 3+LTO)마다 반복. aarch64 memcheck(qemu-system)와 aarch64 기계어도 본다. 결과 정리는 `haetae-ct-summary.py` |
| `scripts/haetae-rust-cov.sh` | HAETAE Rust 커버리지 (5단계) |
| `aimer-ref/` | AIMer v3.0 C 참조 코드를 6개 파라미터로 빌드해 FFI로 부르는 크레이트 |
| `aimer-tests/` | AIMer 시험 실행기 `aimer-verify`와 `cargo test` |
| `fuzz-aimer/` | AIMer cargo-fuzz 대상 5개 (C와 Rust 차등, 5단계). 사용법은 그 폴더의 `README.md` |
| `aimer-asm/` | thumbv7em과 aarch64 기계어를 보기 위한 심볼 모음 (자체 워크스페이스, 5단계 상수 시간 확인) |
| `scripts/aimer-*` | AIMer 5단계: 전체 시험(`rust-check`), 정적 검사(`static`), 상수 시간 조건 반복(`ct-matrix`), 스택, 변이 시험, 퍼징. 사용법은 `docs/aimer/5-verification-certificate.md` 11절 |

WSL(Ubuntu)에서 실행한다. Windows와 target 폴더가 섞이지 않게 `CARGO_TARGET_DIR`을 WSL 홈에 둔다.

```bash
cd verify
export CARGO_TARGET_DIR=$HOME/kpqc-target/verify
cargo test --release                                    # T1, T3~T5를 C로 재현
cargo run --release --bin smaugt-verify -- check --baseline ../baseline/smaug-t --target c
scripts/c-check.sh matrix | sanitize | coverage
```

C 참조 코드는 `reference/smaug-t/v1.2.1/`, `reference/ntru-plus/git-main/`, `reference/haetae/v1.2.1/`(커밋하지 않음, `docs/project/references.md`)에서 읽는다.
