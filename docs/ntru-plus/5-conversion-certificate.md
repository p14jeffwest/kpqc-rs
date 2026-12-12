# NTRU+ Stage 5: Conversion Certificate

- 작성: 2026-12-11 (검증 창). 1차 검증(cb7b51b), 2차 검증(969ef1d)
- 상태: 초안. 2차 검증 끝, 24시간 퍼징 끝 (4.1절), 최종 커밋 39994bb 확인 (4.2절). 메인 창 승인 대기
- 대상: `crates/ntru-plus` 커밋 969ef1d (4단계 2차 작업: 키 생성 스택, `4-intervention-log.md` 9절). 최종 커밋 39994bb는 `Generate`의 시드 분할과 문서만 다르다 (4.2절). 1차는 cb7b51b (태그 `ntru-plus/stage-4`)
- 기준: `3-test-design.md` (T1~T8, 강도 기준), baseline `baseline/ntru-plus/SHA256SUMS` (변경 없음), ADR-0014~0017, 공통 품질 기준 (ADR-0010 E-1 스택, 방법론 1.8 성능)

## 설명

4단계 Rust 구현이 C 참조 코드(`main` `0c64867`)와 같은지 3단계의 시험 T1~T8로 확인한다. 시험 강도(커버리지, 변이 점수, 퍼징 시간)와 성능·스택도 잰다. 방법은 SMAUG-T 5단계(`docs/smaug-t/5-conversion-certificate.md`)와 같고, 다른 점만 적는다.

Rust 어댑터는 검증 창이 직접 썼다 (ADR-0017, `4-intervention-log.md` R-2 (a)). 이름 대응은 그 문서 5절만 봤고, 구현 창의 어댑터 전체판은 보지 않았다.

## 1. 결론

**2차 검증 (969ef1d): 모든 기준을 충족한다. 24시간 퍼징(4개 대상, 1억 3,681만 회)도 충돌·차이 0이다. 최종 커밋 39994bb에서도 같은 결과를 확인했다 (4.2절).**

- **C와 같다.**
  - KAT 300/300, baseline T2~T5 157,676건, 누적 시험(ACC) 30,000회까지 모두 일치한다.
  - 실패·미지원·panic은 모두 0이다. hazmat 선택 함수도 모두 노출돼 SKIP이 없다.
  - C 없이 Rust만으로 만든 입력도 baseline과 일치한다.
- **panic·넘침 없음 (T6):** debug 빌드에서 panic 0. 퍼징(ASan) 4개 대상에서 충돌 0.
- **차등 시험 차이 0 (T7):**
  - 1차: 무작위 차등 1시간 58,299,884건, 퍼징 4개 대상 × 1시간 8,702,779회.
  - 2차: 무작위 차등 30분 27,943,872건, 퍼징 4개 대상 × 30분 4,200,692회.
- **스택 충족 (2차):**
  - 기본 release에서 모든 공개 경로가 32 KiB 이하다. 진입 함수가 인라인되든 안 되든 같다 (7절).
  - 1152 `keypair_derand`는 인라인되지 않을 때 정확히 32 KiB다 (여유 없음). LTO로 인라인되면 27 KiB다.
  - opt-level s / z / 1에서는 1152 키 생성이 33~40 KiB다. 기준은 기본 release에만 적용한다 (ADR-0017 V-5). 참고값으로 적는다 (7.2절).
- **강도:**
  - 변이 점수 97.9% (750/766). 살아남은 16개는 같은 동작의 변이 12개와 소거 `Drop` 4개다.
  - Rust 커버리지 줄 98.9% / 분기 90.7%.
  - 원본 C 커버리지 95.9% / 93.8% (3단계 8절).
  - 변이 실행에서 검증 시험의 빈틈 5가지를 찾아 `static_api.rs`에 시험을 더했다 (5.2절). 구현 문제는 아니다.
- **성능 충족:** C 대비 0.78~1.05배. 기준은 +10% 이내.
- **정적 검사 (T8) 통과.** 2차 작업의 바뀐 코드도 봤다 (6절). 새 분기는 f/g 구분과 공개된 가역 판정뿐이다. 작업 다항식, 블록 복사, 시드 임시값은 모두 지운다.
- **1차 결과 (cb7b51b):** 기능·강도·성능은 같았고, 키 생성 스택만 31~59 KiB로 기준을 넘었다. 구현 창이 2차 작업으로 줄였다 (ADR-0017 V-4).

## 2. 시험 결과

| 시험 | 방법 | 결과 (2차, 969ef1d) |
|---|---|---|
| T1 공식 KAT | `ntrup-verify check --target rust` | 3개 파라미터 100/100 (count마다 9가지 경로) |
| T2~T5 합계 | release, baseline | **통과 157,676, 실패 0, 미지원 0, panic 0** |
| ACC 누적 | `--acc-max 30000` | 3개 파라미터 100 / 1,000 / 30,000회 일치 |
| 같은 시험, debug | 넘침 검사 켬, ACC 1,000 | 통과 157,676, panic 0 |
| 같은 시험, Rust만 | `--no-default-features --features rust-impl` | 통과 157,676, ACC 30,000 일치 |
| verify 시험 | `cargo test --release --features rust-impl` (`baseline.rs`, `mutation_quick.rs`, `static_api.rs`) | 모두 통과 (`static_api.rs` 8개. C 없이도 `baseline.rs` 5개 통과) |
| T4 잘못된 길이 | `static_api.rs`: `try_decapsulate_slice`에 길이 0, 1, 3n/2 ± 1, 3n | 모두 `Err`, 맞는 길이는 `Ok` |
| T6 퍼징 (ASan) | cargo-fuzz 4개 대상 × 30분 (1차: × 1시간) | 4,200,692회, 충돌 0, artifacts 0 (1차: 8,702,779회, 충돌 0) |
| T6 스택 | 7절 | 충족 (1차: 키 생성 미달) |
| T7 차등 (무작위) | `diff --a c --b rust --seconds 1800 --seed 20261211` (1차: 3600, 20261210) | **27,943,872건, 차이 0, 미지원 0** (1차: 58,299,884건, 차이 0) |
| T7 차등 (퍼징) | 퍼징 대상마다 C와 비교 | 차이 0 |
| T8 정적 검사 | 6절 | 통과 (2차 변경분 포함) |

- 어댑터는 카탈로그의 함수 34개를 모두 연결한다 (`verify/ntru-plus-tests/src/target_rust.rs`).
- API의 `Err`는 같은 함수의 C 실패 출력으로 옮긴다 (`3-test-design.md` 9절). 예외 표가 없으므로 모든 사례를 바이트 비교한다.
- 실행 출력: 메인 체크아웃 `reference/build/verify-ntru-plus/s5/` (1차: check-release, check-debug, check-rustonly, t7-diff-3600, bench, stack) 과 `s5/r2/` (2차: stack-direct*, stack-adapter, bench-1·2). 2차 T7은 `s5/t7-diff-1800.txt`.
- 1차 (cb7b51b)도 위 시험이 모두 같은 결과였다 (T1~T5 통과 157,676, panic 0).
- baseline 잠금: 모든 실행 전후 `sha256sum -c SHA256SUMS` OK.

## 3. 원본과 다른 점

모두 2단계 설계(ADR-0015)에서 정한 차이다. 출력 비교에는 영향이 없다 (baseline 차이 0).

| 번호 | 내용 | 근거 | 시험 |
|---|---|---|---|
| X-1 | `EncapsulationKey::from_bytes`(`TryKeyInit`)가 비정규 공개키를 불러올 때 거부한다. C는 캡슐화할 때마다 검사해 실패한다 | 설계 2.4, BUG-NTRU-001 | T4 `ek_from_bytes`, `kem_enc_*` |
| X-2 | `from_expanded_bytes`가 f·h⁻¹의 정규성, h⁻¹의 가역성, F(pk)를 검사한다. C 형식에는 공개키가 없어 h = (h⁻¹)⁻¹로 다시 만든다 | 설계 2.2 | T4 bad-sk 33종, `dk_from_expanded` |
| X-3 | `KeyInit`은 실패하지 않는다. 가역이 아닌 시드 반쪽은 `SHAKE256(0xFF ‖ coins)[..32]`로 바꿔 다시 뽑는다. C에는 없는 규칙이다 | 설계 2.1, ADR-0016 D-2 | T5 noninv, `kem_keypair_seed` |
| X-4 | `baseinv`가 조기 반환하지 않는다. 끝까지 계산하고 0 판정을 마스크로 한다. 출력은 같다 | 설계 2.1 | T2·T3 `baseinv`, `poly_baseinv` |
| X-5 | `decapsulate_c`가 비정규 ct·f·h⁻¹에서도 계산을 끝까지 하고 실패 비트에 합친다. C는 바로 끝낸다. 출력(공유키 0, 반환 1)은 같다 | `4-intervention-log.md` 3.2절 7 | T4 bad-ct·bad-sk, T5 |
| X-6 | 해시는 입력을 버퍼에 복사하지 않고 흡수한다 (지울 복사본이 없음) | 같은 문서 3.2절 6 | T2 `hash_f/g/h` |
| X-7 | 구현 정의 변환(U-1)과 정의된 자름(U-2), 의도된 부호 없는 넘침(U-3)을 `as`·`wrapping_*`로 명시 | `3-test-design.md` 10.1 | debug 빌드 panic 0 |
| X-8 | `to_expanded_bytes`가 `Zeroizing<Array>`를 돌려준다 | 같은 문서 3.1절 I-3 | `static_api.rs` |

## 4. 퍼징 (T6·T7)

| 대상 | 내용 | 1시간: 실행 수 (초당), 충돌·차이 | 최대 RSS |
|---|---|---|---|
| `kem_dec` | `kem_dec_api`(`from_expanded_bytes` + `TryDecapsulate`)와 `kem_dec`(`decapsulate_c`). 시드로 만든 키 또는 임의 키 바이트. 암호문은 임의 바이트 또는 실제 암호문에 입력을 XOR. 올바른 키에서는 두 경로가 같은지도 본다 | 1,201,946 (333/s), 0 | 419 MB |
| `kem_enc` | `ek_from_bytes`, `kem_enc_derand`, `kem_enc_rng`. 시드로 만든 공개키 또는 임의 바이트. RNG 경로가 결정적 경로와 같은지도 본다 | 1,342,203 (372/s), 0 | 449 MB |
| `keygen` | `kem_keypair_seed`(`KeyInit`), `kem_keypair_derand`, `kem_keypair_rng`(`Generate`, 재생 RNG) | 3,341,923 (928/s), 0 | 433 MB |
| `unpack` | `poly_frombytes`→`poly_tobytes` 왕복, `ek_from_bytes` 왕복, `dk_from_expanded`(임의 바이트, 또는 올바른 키에 입력을 XOR) | 2,816,707 (782/s), 0 | 426 MB |
| 무작위 차등 | 함수 34개 × 3개 파라미터, 새 시드로 T2 생성기 | 58,299,884건, 0 | 90 MB |

- 위 표는 1차(cb7b51b)다. 2차(969ef1d)는 1차 말뭉치에서 이어서 대상별 30분 돌렸다 (같은 기계, 네 대상 동시):

| 대상 | 2차 30분: 실행 수 (초당), 충돌·차이 | 최대 RSS | 끝의 `cov` |
|---|---|---|---|
| `kem_dec` | 584,128 (324/s), 0 | 410 MB | 3,972 |
| `kem_enc` | 733,936 (407/s), 0 | 414 MB | 2,488 |
| `keygen` | 1,412,946 (784/s), 0 | 451 MB | 2,107 |
| `unpack` | 1,469,682 (816/s), 0 | 410 MB | 2,235 |
| 무작위 차등 (`--seed 20261211`) | 27,943,872건, 0 | — | — |

- `cov`는 1차와 코드가 달라 직접 비교하지 않는다 (키 생성 경로가 바뀜).

- 대상별 1시간, 네 대상을 동시에, ASan, nightly 1.102.0 (2026-12-07) + cargo-fuzz 0.13.2, WSL2 (8코어). 2026-12-11 아침에 네 대상 모두 3,601초에 `Done`으로 끝났다.
- `artifacts/`는 비어 있다.
- 커버리지 유도의 피드백은 Rust 쪽만 받는다 (C는 계측하지 않음). 끝의 `cov`: 4,182 / 2,320 / 1,723 / 2,262.
- 말뭉치: `cargo fuzz cmin`으로 줄여 `verify/fuzz-ntru-plus/corpus/`에 커밋했다 (417개, 54 KB, ADR-0017 V-3). 줄인 말뭉치로 다시 시작해도 `cov`가 같다.
- 깨끗한 체크아웃 확인: `reference/` 없이 파일을 복사하고 `verify/scripts/ntru-plus-fetch-ref.sh`를 돌렸다. 공개 원본을 받아 57개 해시가 일치했다. 그 뒤 `cargo +nightly fuzz build --fuzz-dir .`와 대상마다 20초 실행이 됐다 (ADR-0017 V-1).

### 4.1 24시간 퍼징

**대상마다 24시간, 합계 136,806,886회. 충돌·차이·타임아웃·메모리 초과·누수 0.** ADR-0017 V-4에 따라 2차 구현 커밋(969ef1d)으로 돌렸다. 메인 창이 Jeff의 Linux 노트북에서 돌리고 결과를 넘겨 주었다 (2026-12-12). 방법은 `verify/fuzz-ntru-plus/README.md`에 있다.

| 대상 | 실행 수 (초당) | 충돌·차이 | 끝의 `cov` / `ft` | 말뭉치 | 최대 RSS |
|---|---|---|---|---|---|
| `kem_dec` | 17,144,136 (198/s) | 0 | 3,972 / 7,253 | 80 | 468 MB |
| `kem_enc` | 23,219,731 (268/s) | 0 | 2,490 / 3,640 | 43 | 451 MB |
| `keygen` | 46,385,464 (536/s) | 0 | 2,095 / 4,201 | 72 | 448 MB |
| `unpack` | 50,057,555 (579/s) | 0 | 2,235 / 3,880 | 88 | 419 MB |

- 대상 커밋: 969ef1d. dev `ntru-plus`의 git bundle로 만든 깨끗한 체크아웃에서 돌렸다.
- C 참조 코드: `verify/scripts/ntru-plus-fetch-ref.sh`로 받은 `0c64867`. 57개 파일이 `baseline/ntru-plus/ref-sources.sha256`과 일치.
- 기계: Ubuntu 24.04, 4코어, 15 GB. 툴체인: rustc 1.102.0-nightly (3839a756d 2026-12-08), cargo-fuzz 0.13.2, cc 13.3.0.
- 실행: 네 대상 동시, `-max_total_time=86400 -print_funcs=0 -print_final_stats=1`. 시작 말뭉치는 커밋된 `corpus/<대상>`의 복사본이다 (커밋된 말뭉치는 바뀌지 않음).
- 시작 2026-12-11 12:02:23 KST, 끝 2026-12-12 12:02 KST경. 네 대상 모두 86,401초 뒤 종료 코드 0.
- `artifacts/`는 비어 있다. 로그에서 leak, out-of-memory, timeout, deadly, panicked를 찾아 0건이다.

### 4.2 퍼징한 커밋과 최종 커밋

최종 커밋은 39994bb다 (dev `ntru-plus`, 2026-12-12). 969ef1d 뒤의 두 커밋은 **`Generate`의 시드 분할과 문서만** 바꿨다.

| 커밋 | 바뀐 것 |
|---|---|
| c16e880 (R-1 수정) | `kem.rs` `DrawCoins`가 시드를 64바이트 조각 하나 대신 `[u8; 32]` 두 개로 받는다 (`expect` 제거). `Generate`는 두 반쪽을 `seed_of`로 합쳐 시드로 두고 둘 다 지운다. `genf_derand`·`geng_derand` 문서에 소거 책임 한 줄. `README.md`에 스택 절 |
| 39994bb | BUG-NTRU-001 문서 한 줄 (코드 없음) |

- 동작이 같은 이유: 뽑는 순서(f 반쪽을 가역이 될 때까지, 다음 g 반쪽)와 시드 배치(`coins_f ‖ coins_g`)가 그대로다. 임시값 소거도 그대로다 (`seed` 하나 → `cf`, `cg` 둘).
- 39994bb에서 다시 확인했다 (2026-12-12, WSL, 출력은 메인 체크아웃 `reference/build/verify-ntru-plus/s5/r3/`). 모두 969ef1d와 같은 결과다:

| 확인 | 결과 |
|---|---|
| 크레이트 시험 (`cargo test -p ntru-plus --release --all-features`, KAT 포함) | 모두 통과 |
| `cargo clippy -p ntru-plus --all-features --all-targets -- -D warnings` | 경고 0 |
| verify 시험 (`baseline.rs`, `mutation_quick.rs`, `static_api.rs` 8개) | 모두 통과 |
| `ntrup-verify check --target rust`, release ACC 30,000 / debug ACC 1,000 | 통과 157,676, 실패·미지원·panic 0 (둘 다) |
| T7 무작위 차등 10분 (`--seed 20261212`) | 12,725,084건, 차이 0, 미지원 0 |
| `keygen` 퍼징 10분 (`Generate` 경로 `kem_keypair_rng` 포함, 기존 말뭉치에서) | 759,237회, 충돌 0 |
| 스택 직접 경로 (키 생성 3경로, `-np`, 캡슐화, 역캡슐화) | 7.1절과 같은 값 (1152 `Generate` 29) |
| baseline 잠금 | 실행 전후 `sha256sum -c` OK |

## 5. 강도 측정

| 지표 | 목표 | 2차 (969ef1d) | 1차 (cb7b51b) | 판정 (2차) |
|---|---|---|---|---|
| 원본(C) 커버리지 줄 / 분기 | 90% / 80% | 95.9% / 93.8% (3단계 8절) | 같음 | 충족 |
| Rust 커버리지 줄 / 분기 (참고) | — | 98.9% (911/921) / 90.7% (49/54) | 98.75% / 93.5% | — |
| 변이 점수 (Rust) | 80% | **97.9% (750/766)** | 98.0% (727/742) | 충족 |
| 실행 시간 (방법론 1.8) | C 대비 +10% 이내 | 0.78~1.05배 (8절) | 0.77~1.02배 | 충족 |
| 스택 (ADR-0010 E-1, 기본 release) | Rust ≤ 2 × max(C, 16 KiB) | 최대 32 KiB (1152 `keypair_derand`) (7절) | 31~59 KiB | 충족 |
| 퍼징 시간 | 대상별 CPU 24시간 (v0.1 전 최소 1시간) | 대상별 24시간 (4.1절) + 30분 | 1시간 | 충족 |
| 차이 | 0건 | 0건 | 0건 | 충족 |

### 5.1 Rust 커버리지

2차(969ef1d) 값이다. baseline 전체(T1~T5, ACC 1,000), verify의 `static_api.rs`, 크레이트 자체 시험(`cargo test -p ntru-plus --features hazmat`)을 합쳤다. nightly `-C instrument-coverage -Z coverage-options=branch`, `llvm-cov`. 스크립트는 `verify/scripts/ntru-plus-rust-cov.sh`다. 분기는 LLVM이 세는 `if` 계열만이다.

| 파일 | 줄 | 분기 |
|---|---|---|
| `kem.rs` | 326/331 | 28/30 |
| `ntt.rs` | 246/248 | 11/14 |
| `hazmat.rs` | 28/31 | — |
| 나머지 7개 | 100% | 100% |

실행 안 된 곳:
- `ntt.rs` 187 `if P::D == 3`의 분기 3개: 파라미터마다 상수라 인스턴스마다 한쪽만 간다. 세 파라미터를 합치면 양쪽 다 실행된다.
- `ntt.rs` 378: 크레이트 단위 시험 안의 줄 (가역이 아닌 무작위 입력이 나오지 않음).
- `kem.rs` 576·584 (2차에서 생김): `Generate`의 `if let Ok(dk) = &mut r`. 바로 앞에서 `r = Ok(..)`로 만들어 `else` 쪽은 실행될 수 없다.
- `hazmat::zetas`: 어댑터가 쓰지 않는다 (zeta는 시험 입력으로 받음).
- `kem.rs` 272~274: `ExpandedDecapsulationKey`의 `Decapsulator::encapsulation_key`. 시험은 같은 이름의 고유 메서드를 부른다.
- 1차의 `kem.rs` `From<TryFromSliceError>`(줄 49~51)은 2차 실행에서 실행됐다.
- `llvm-cov`가 "1 functions have mismatched data"를 알렸다. 같은 제네릭 함수가 여러 실행 파일에 다르게 들어간 경우로 보이며, 위 수치는 그대로 적는다.
- 1차 스크립트는 `cargo test --no-run`이 `ntrup-verify`를 다시 링크해 baseline 실행분이 빠졌다. 순서를 바꿔 고쳤다 (1차 값은 고친 뒤 값이다).

### 5.2 변이 시험

**2차 (969ef1d): 변이 점수 97.9% (750/766), 기준 80% 충족.** 살아남은 16개는 모두 동작이 같은 변이이거나, 기능 시험으로는 볼 수 없는 소거 코드다.

cargo-mutants 27.1.0, WSL, `-p ntru-plus`, `--profile mutants`(dev, opt-level 1), 변이마다 시간 제한 120초, 4개 동시 실행. 시험은 크레이트 자체 시험과 `ntru-plus-tests`(`baseline.rs`, `mutation_quick.rs`, `static_api.rs`)다. 911개, 15분.

| 결과 | 2차 | 1차 |
|---|---|---|
| 잡힘 | 742 | 720 |
| 시간 초과 (무한 반복, 잡힌 것으로 셈) | 8 | 7 |
| 놓침 | 16 | 15 |
| 컴파일 안 됨 (점수에서 뺌) | 145 | 161 |
| 점수 | 97.9% (750/766) | 98.0% (727/742) |

- 시간 초과는 가역 판정이 늘 실패하는 변이다: `is_zero`·`baseinv*`·`gen_secret` → 1, `RederiveCoins::next`의 `!=` → `==`, `DrawCoins::next`의 `==` → `!=`, `rederive` → `()`.
- 2차의 잡힘 742는 `seed_of` 변이 1개를 포함한다. 시험을 더한 뒤 해당 함수의 변이 4개만 다시 돌려 모두 잡혔다.
- 1차의 잡힘 720은 `poly_baseinv`의 마스크 변이 1개를 포함한다 (같은 방식으로 다시 확인). 시험을 고치기 전 1차 실행은 잡힘 708, 놓침 27이었다 (96.4%).

놓친 16개 (2차 줄 번호):

| 묶음 | 수 | 위치 | 판단 |
|---|---|---|---|
| 소거 | 4 | `kem.rs` 238 (`Drop for ExpandedDecapsulationKey`), 342 (`Drop for Work`, 2차에서 생김), 411 (`Drop for RederiveCoins`, 2차에서 생김), 520 (`Drop for DecapsulationKey`) | 지운 뒤의 메모리는 안전한 Rust 시험으로 볼 수 없다. 6절 검토로 확인 |
| 겹치지 않는 비트의 `\|` → `^` | 2 | `pack.rs` 60·61 `frombytes_into` (12비트 값을 두 바이트에서 모음) | 같은 동작 |
| 같은 결과를 내는 상수식 | 3 | `poly.rs` 41 (`3 / 2` → `3 % 2`, 둘 다 1), 48 (`(q − 1) / 2` → `(q / 1) / 2`, 둘 다 1728), `reduce.rs` 29 (Barrett 상수, 나눗셈 결과가 같음) | 같은 동작 |
| 쓰지 않는 표 값 | 3 | `params.rs` 128·155·194: `ZETAS[0]`의 부호. 정·역 NTT 모두 첨자 1부터 쓴다 | 같은 동작 |
| 반복 조건 | 1 | `ntt.rs` 111 `n / 6` → `n * 6`: 반복이 더 돌지만 `chunks_exact_mut(3 · step)`에 들어갈 조각이 없다 | 같은 동작 |
| 비트 자리가 다른 `^=` → `\|=` | 1 | `sotp.rs` 48 (`t1`의 비트 j) | 같은 동작 |
| 다른 검사가 같은 키를 거부 | 1 | `kem.rs` 211 `fail_f \| fail_h \| fail_inv`의 두 번째 `\|` → `^`: h⁻¹가 비정규이면서 가역이 아닐 때만 다르다. 그때 h = 0이라 F(pk) 비교가 거부한다 | 같은 동작 |
| 단위 구조체 | 1 | `kem.rs` 50 `From` → `Default::default()` | 같은 동작 |

변이 실행에서 찾은 검증 시험의 빈틈 (`static_api.rs`에 더함. 구현은 모두 이미 맞게 동작했다):

| 빈틈 | 놓쳤던 변이 | 더한 시험 |
|---|---|---|
| 같은 나머지의 비정규 인코딩(x + q)이 T4에 없었다. T4의 비정규 값은 다른 검사도 거부한다 | `decapsulate_c`의 실패 비트 합 4개, `from_expanded_bytes` 2개 | f·h⁻¹·ct의 7가지 조합에 x + q를 넣고 거부 확인. 공개키도 |
| `poly_baseinv`가 실패 때 `r`을 지우는지 (C 비교는 실패 시 반환값만 봄) | 마스크의 `-` 삭제 | 한 블록만 0인 다항식 |
| `DecapsulationKey`의 같음 비교가 시드를 보는지 | `s & k` → `s \| k` | 재유도로 같은 f가 되는 두 시드 (baseline의 비가역 coins) |
| 오류 타입의 `Display` | 2개 | 빈 문자열이 아님 |
| 공개 상수 `MSG_BYTES` (크레이트 안에서 쓰지 않음) | 2개 | n/8과 같은지 |
| 2차: `keypair_derand`가 만든 키의 시드 (어댑터는 확장 키만 비교) | `seed_of` → `Default::default()` | 시드가 `coins_f ‖ coins_g`이고 `KeyInit::new(시드)`와 같은 키인지 (3개 파라미터) |

## 6. 정적 검사 (T8)

| 항목 | 확인 | 결과 |
|---|---|---|
| `unsafe` 0 | `#![forbid(unsafe_code)]` (`lib.rs`), `Cargo.toml` lint `unsafe_code = "forbid"`, `grep -r unsafe crates/ntru-plus/src` | 0 |
| 비밀값 타입 | `DecapsulationKey`, `ExpandedDecapsulationKey`가 `ZeroizeOnDrop`. `Debug`에 시드·f·h⁻¹ 바이트가 나오지 않음 (`static_api.rs`, 3개 파라미터) | 통과. `to_expanded_bytes`는 `Zeroizing`. 공유키는 `Array`, 호출자 책임 (SMAUG-T E-3과 같음) |
| 비밀값 분기·첨자 | 모든 `if`/`match`/반복을 봤다. 반복 횟수와 첨자는 모두 공개 상수(n, d, 바이트 길이)다. 비밀에 걸린 분기는 키 생성의 가역 판정 재시도(`gen_draw`, `gen_rederive`, `from_coins`)뿐이다. 설계 2.1의 예외(결과가 공개)와 같다 | 예외 목록과 일치 |
| `baseinv` 조기 반환 | `baseinv3/4`는 0 판정을 `is_zero`(값 장벽) 마스크로 하고 끝까지 계산한다. `poly_baseinv`는 실패 비트를 모아 `r`을 마스크로 지운다 | 조기 반환 없음 |
| 역캡슐화 실패 | `decapsulate_c`: ct·f·h⁻¹ 정규성, SOTP, 재암호화 비교(`ctutils::CtEq`)를 `fail`에 OR로 모은다. 공유키는 `value_barrier_u8` 마스크로 지운다. `Ok`/`Err` 분기는 `decapsulate_result` 마지막 한 곳 | 설계 2.3과 일치 |
| SOTP 이진 검사 | `poly_sotp_decode`: `fail \|= t2`, `fail >>= 1` 그대로 (ePrint 2023/1188). T5 malleable 96건(파라미터별 32)이 행동으로도 확인 | 있음 |
| 값 장벽 | `ct.rs` 한 곳(`black_box`). 거치는 곳: 공유키 마스크, SOTP 실패 마스크 2곳, `poly_crepmod3` 부호 마스크 2곳, `poly_tobytes` 부호 마스크, `is_zero`, `poly_baseinv` 지움 마스크 | 설계 7절의 측정 지점 모두 |
| 비밀키 형식 검사 | `from_expanded_bytes`의 분기는 키 형식에만 의존 (설계 2.2: 상수 시간 불필요). 역원 계산은 분기 없는 `poly_baseinv` | 설계와 일치 |
| 소거 | C `kem.c`의 `poly_clear`/`u8_clear` 지점(키 생성 h, h⁻¹, coins, buf, f, f⁻¹, g, g⁻¹, 캡슐화 msg, buf0, buf1, r, m, 역캡슐화 msg, buf0~2, c, f, h⁻¹, r0, r1, m0, m1, `poly_sotp_encode` tmp)과 Rust `zeroize` 39곳을 대조했다. 추가로 Rust는 `u`, `g`, `cm`, `m`, 시드 반쪽, `SecretPoly`(drop)를 지운다 | 모든 C 지점에 대응 |
| 의존성 | `cargo tree -p ntru-plus -e normal --depth 1`: ctutils 0.4.9, hybrid-array 0.4.15, kem 0.3.0, rand_core 0.10.1, shake 0.1.0, zeroize 1.9.2 | 공통설계서 4절 안 (`sha3` 불필요) |
| 정수 연산 | 3단계 10.1의 U-1~U-3 위치가 `as`·`wrapping_*`로 명시됨. `basemul`/`baseinv`의 `i32` 합도 `wrapping_add` | debug 실행 panic 0 |
| 2차 변경분 (969ef1d, `kem.rs` `fill`·`Coins`, `ntt::basemul_assign`, `pack::tobytes_into`·`frombytes_into`, `poly::cbd1_into`) | 비밀값 분기: 새 분기는 `plus_one`(f/g 구분, 공개)과 가역 판정 재시도(위의 예외와 같음)뿐. 소거: `Work`(작업 다항식 3개, 조기 반환 포함 drop에서), `RederiveCoins`, `basemul_assign`의 블록 배열 `t`, `Generate`의 `seed` 임시값, `gen_secret`의 `buf`. 오류로 끝나면 반쯤 채운 키는 drop에서 지워짐. `frombytes_into`의 실패 비트를 버리는 곳은 키 생성의 f 다시 풀기뿐이고, 그 인코딩은 같은 함수가 방금 쓴 정규형이다 | 통과 |

## 7. 스택

**2차 (969ef1d): 기본 release에서 모든 공개 경로가 기준 안이다. 진입 함수의 인라인 여부와 무관하다.** 방법은 SMAUG-T와 같다 (ADR-0010 R-5 직접 경로, `ntrup-verify stack`, `src/stack_direct.rs`).

- 연산 하나만 부르는 클로저를 정한 크기의 스레드 스택에서 돌린다. 넘치지 않는 최소 크기를 하위 프로세스로 찾는다 (WSL x86_64, C는 cc 크레이트 기본 `-O3`, KiB).
- 입력은 스레드 밖 힙에 만든다. C 출력 버퍼는 힙이다. Rust는 키·암호문을 값으로 돌려주므로 그 크기도 포함된다.
- glibc 최소 스레드 스택(16 KiB) 아래는 잴 수 없어 "≤ 16"으로 적는다. 아무것도 하지 않는 클로저도 ≤ 16이다.
- 2차에서 측정을 보강했다 (ADR-0017 "검증 창이 정한 것"):
  - 넘침 지점이 실행마다 한 페이지쯤 흔들린다. 이분 탐색(4 KiB) 뒤 1 KiB씩 올리며 **5번 모두 통과하는 최소값**을 결과로 한다. 두 번 돌려 모든 값이 같았다.
  - 클로저는 결과를 참조로 `black_box`에 넘긴다. 1차는 값으로 넘겨 결과가 한 번 더 복사됐다.
  - **`-np` 연산:** 공개 함수를 `black_box`로 감춘 함수 포인터로 부른다. 진입 함수가 호출자에 인라인될 수 없다. 다른 크레이트, `dyn`, 다른 최적화에서 호출자가 받는 프레임이다. C는 FFI라 늘 인라인되지 않는다.
  - 키 생성은 세 공개 경로를 잰다: `hazmat::keypair_derand`(C `crypto_kem_keypair_derand`), `KeyInit::new`(C는 같은 재유도 규칙의 조합 함수), `Generate::try_generate_from_rng`(같은 64바이트를 재생하는 RNG. C는 `keypair_derand`와 같은 코드).

### 7.1 기본 release (opt-level 3) — 기준 적용

| 파라미터 | 연산 | C | Rust | Rust `-np` (인라인 안 됨) | Rust, LTO fat / `-np` | 기준 2 × max(C, 16) | 판정 |
|---|---|---|---|---|---|---|---|
| 768 | 모든 연산 (키 생성 3경로, 캡슐화, 역캡슐화) | ≤ 16 | ≤ 16 | ≤ 16 | ≤ 16 / ≤ 16 | 32 | 충족 |
| 864 | 키 생성 `keypair_derand` | ≤ 16 | 26 | 26 | ≤ 16 / 26 | 32 | 충족 |
| 864 | 키 생성 `KeyInit`, `Generate` | ≤ 16 | ≤ 16 | ≤ 16 | ≤ 16 / ≤ 16 | 32 | 충족 |
| 864 | 캡슐화, 역캡슐화 | ≤ 16 | ≤ 16 | ≤ 16 | ≤ 16 / ≤ 16 | 32 | 충족 |
| 1152 | 키 생성 `keypair_derand` | ≤ 16 | 32 | 32 | 27 / 32 | 32 | 충족 (여유 없음) |
| 1152 | 키 생성 `KeyInit` | ≤ 16 | ≤ 16 | ≤ 16 | ≤ 16 / ≤ 16 | 32 | 충족 |
| 1152 | 키 생성 `Generate` | ≤ 16 | 29 | 29 | 29 / 29 | 32 | 충족 |
| 1152 | 캡슐화 | ≤ 16 | ≤ 16 | ≤ 16 | ≤ 16 / ≤ 16 | 32 | 충족 |
| 1152 | 역캡슐화 | 28 | 30 | 30 | 30 / 30 | 56 | 충족 |

인라인 여부 (메인 창 R-1 질문):

- **인라인과 무관하게 32 KiB 이하:** 세 파라미터의 모든 공개 경로. `-np`(진입 함수가 인라인될 수 없음)에서도 같은 값이다.
- **인라인에 기대는 값:** 1152 `keypair_derand`의 27 KiB는 LTO로 호출자에 인라인될 때만이다. 인라인되지 않으면 32 KiB로, 기준과 같다. 864 `keypair_derand`도 LTO 인라인 때만 ≤ 16이고 아니면 26이다. LTO 없는 기본 release에서는 크레이트 밖 호출자에 인라인되지 않았다 (직접 호출과 `-np`가 같은 값).
- 구현 창이 적은 "인라인되지 않으면 약 39 KiB"(`4-intervention-log.md` 9.3)는 1차 측정 클로저가 결과를 값으로 한 번 더 복사한 몫을 포함한 값으로 보인다. 결과를 참조로 넘기는 2차 클로저에서는 함수 포인터로 불러도 32 KiB다.
- 1152 `keypair_derand`는 여유가 없다. 반환값 `(DecapsulationKey, EncapsulationKey)`만 약 7 KiB다 (시드 64 + 확장 키 3,488 + 공개키 1,728 × 2). 공개 API(`KeyInit`, `Generate`)는 공개키를 따로 돌려주지 않아 더 작다.

### 7.2 다른 최적화 수준 — 참고값 (ADR-0017 V-5)

Rust만 바꿨다 (`CARGO_PROFILE_RELEASE_OPT_LEVEL`). C는 늘 `-O3`이다. 모든 값에서 직접 호출과 `-np`가 같았다. 32 KiB를 넘는 값은 굵게 적었다.

| 파라미터 | 연산 | opt-level s | z | 1 |
|---|---|---|---|---|
| 768 | 키 생성 `keypair_derand` | 27 | 28 | 28 |
| 768 | 키 생성 `KeyInit` / `Generate` | ≤ 16 / ≤ 16 | ≤ 16 / ≤ 16 | ≤ 16 / 26 |
| 768 | 캡슐화 / 역캡슐화 | ≤ 16 / ≤ 16 | ≤ 16 / ≤ 16 | ≤ 16 / ≤ 16 |
| 864 | 키 생성 `keypair_derand` | 29 | 31 | 30 |
| 864 | 키 생성 `KeyInit` / `Generate` | 26 / 27 | ≤ 16 / ≤ 16 | 27 / 28 |
| 864 | 캡슐화 / 역캡슐화 | ≤ 16 / ≤ 16 | ≤ 16 / 26 | ≤ 16 / 25 |
| 1152 | 키 생성 `keypair_derand` | **37** | **40** | **38** |
| 1152 | 키 생성 `KeyInit` / `Generate` | 32 / **34** | 29 / 29 | **33** / **35** |
| 1152 | 캡슐화 / 역캡슐화 | ≤ 16 / 31 | 26 / 33 | ≤ 16 / 31 |

- 1152 역캡슐화의 기준은 56 KiB라 어느 수준에서도 안이다. 넘는 것은 1152 키 생성뿐이다.
- 크레이트 안의 인라인(작업 다항식 프레임과 반환값 복사가 합쳐지는지)이 최적화 수준에 따라 달라진 결과다. 크기 최적화 빌드의 사용자에게 알릴지는 메인 창이 정한다 (9.3절).

### 7.3 참고: 어댑터 경로와 1차

| 파라미터 | Rust 어댑터 경로 (2차): 키 생성 / 캡슐화 / 역캡슐화 | 1차 직접 경로: `keypair_derand` / `KeyInit` / 캡슐화 / 역캡슐화 |
|---|---|---|
| 768 | 43 / 40 / 46 | 39 / 31 / ≤ 16 / ≤ 16 |
| 864 | 48 / 45 / 51 | 43 / 35 / ≤ 16 / ≤ 16 |
| 1152 | 61 / 57 / 66 | 59 / 43 / 27 / 31 |

- 어댑터 경로는 실행기 `call_p`의 프레임(입력 해석, 출력 `Vec`)이 더해진 값이다. C의 어댑터 경로는 직접 경로와 같다 (1152 역캡슐화 29, 나머지 ≤ 16).
- 1차 값은 4 KiB 이분 탐색 한 번, 결과를 값으로 복사한 클로저다.
- 호스트 값이라 thumbv7em과 다르다.

## 8. 성능

**기준(방법론 1.8: C 대비 +10% 이내) 충족. 2차는 C의 0.78~1.05배다** (1차 0.77~1.02배).

- `ntrup-verify bench --iters 500 --rounds 5`, WSL x86_64. 1회 평균 µs, 라운드 5개 중 최소다.
- 두 대상 모두 같은 `Target` 경로를 지난다 (입력 해석·출력 복사 포함).
- 연산: 키 생성 `kem_keypair_derand`, 캡슐화 `kem_enc_derand`, 역캡슐화 `kem_dec`.
- C는 gcc `-O3`(cc 크레이트 기본, `-march` 없음), Rust는 release(기본 target-cpu)다. 다른 작업이 없을 때 두 번 돌렸다.

| 파라미터 | 연산 | C (2차, 두 번째) | Rust (2차, 두 번째) | 비율 (2차, 두 번째) | 비율 (2차, 첫 번째) | 비율 (1차, 두 번) |
|---|---|---|---|---|---|---|
| 768 | 키 생성 | 39.0 | 36.6 | 0.94 | 0.94 | 1.02 / 0.86 |
| 768 | 캡슐화 | 20.3 | 19.0 | 0.94 | 0.91 | 0.77 / 1.02 |
| 768 | 역캡슐화 | 26.0 | 27.3 | 1.05 | 1.02 | 0.96 / 0.99 |
| 864 | 키 생성 | 60.2 | 46.8 | 0.78 | 0.80 | 0.83 / 0.83 |
| 864 | 캡슐화 | 26.8 | 22.5 | 0.84 | 0.82 | 0.87 / 0.86 |
| 864 | 역캡슐화 | 31.9 | 27.9 | 0.87 | 0.87 | 0.88 / 0.90 |
| 1152 | 키 생성 | 54.9 | 51.8 | 0.94 | 0.93 | 0.95 / 0.92 |
| 1152 | 캡슐화 | 31.9 | 29.3 | 0.92 | 0.92 | 0.89 / 1.01 |
| 1152 | 역캡슐화 | 36.4 | 36.3 | 1.00 | 0.99 | 0.99 / 0.96 |

- 2차의 두 실행 차이는 비율로 ±0.03 안이다. 키 생성은 2차 작업 뒤에도 1차와 같은 범위다.
- 가장 나쁜 비율은 768 역캡슐화 1.05로 기준 안이다. 역캡슐화 코드는 2차에서 바뀌지 않았다 (`#[inline(never)]` 3곳만).

## 9. 메인 창에 올릴 목록

### 9.1 기준 미달

| 번호 | 내용 | 상태 |
|---|---|---|
| S-1 | 스택: 키 생성 31~59 KiB > 32 KiB (7절) | 해결: 2차 작업(969ef1d) 뒤 최대 32 KiB (7.1절) |
| S-2 | 퍼징: 대상별 24시간 목표 중 1시간 | 해결: 969ef1d 대상별 24시간, 0건 (4.1절) |

### 9.2 구현 문제 (`crates/`는 고치지 않았다)

| 번호 | 내용 | 제안 |
|---|---|---|
| I-1 | 키 생성 스택이 기준을 넘음 (S-1) | 해결 (969ef1d). 출력 그대로 (baseline 차이 0), 상수 시간·소거 검토 통과 (6절) |

### 9.3 결정 요청

| 번호 | 결정할 것 | 상태 |
|---|---|---|
| V-1~V-4 | C 코드 받기, 상수 시간 범위, 말뭉치, 스택 | ADR-0017에서 결정 (2026-12-11) |
| V-5 | 스택 기준을 다른 최적화 수준에도 적용하는지 | ADR-0017: 기본 release만 (2026-12-11). 크기 최적화 빌드에서 1152 키 생성이 33~40 KiB라는 점(7.2절)은 c16e880에서 크레이트 `README.md` "Stack use" 절에 적었다 |
| R-1 | C 등급 6묶음의 사람 검토 (`4-intervention-log.md` 4절). 1152 `keypair_derand` 스택의 인라인 의존 여부는 7.1절 | 완료 (2026-12-11): Jeff 검토, 이견 없음 (`4-intervention-log.md` 10·11절). 작은 수정은 c16e880 (4.2절) |
| E-5 | 5단계 통과와 `ntru-plus/stage-5` 태그 | 메인 창 승인과 Jeff 승인 대기 |

## 10. 재현

```bash
# WSL, verify/ 에서 (CARGO_TARGET_DIR은 WSL 홈)
cargo build --release -p ntru-plus-tests --features rust-impl
target/release/ntrup-verify check --baseline ../baseline/ntru-plus --target rust --acc-max 30000
cargo test --release -p ntru-plus-tests --features rust-impl     # T1·T3~T5, mutation_quick, static_api
target/release/ntrup-verify diff --a c --b rust --seconds 3600 --seed 20261210
target/release/ntrup-verify stack --ops none,keygen,keygen-np,keygen-seed,keygen-seed-np,keygen-rng,keygen-rng-np,encaps,encaps-np,decaps,decaps-np
                                                                 # 직접 경로, 5번 통과 (--reps). --path adapter
CARGO_PROFILE_RELEASE_OPT_LEVEL=s cargo build --release -p ntru-plus-tests --features rust-impl   # 7.2절 (s, z, 1; LTO는 CARGO_PROFILE_RELEASE_LTO=fat)
target/release/ntrup-verify bench --iters 500 --rounds 5
bash scripts/ntru-plus-rust-cov.sh                               # nightly. Rust 커버리지
# verify/fuzz-ntru-plus/ 에서 (nightly, README.md)
cargo +nightly fuzz run --fuzz-dir . kem_dec corpus/kem_dec -- -max_total_time=3600 -print_funcs=0
```

- 변이 시험은 WSL에서 사본을 만들어 돌렸다. 사본의 최상위 워크스페이스 members에 `crates/ntru-plus`, `verify/ntru-plus-ref`, `verify/ntru-plus-tests`를 넣고, `ntru-plus-tests`의 기본 기능에 `rust-impl`을 더했다.
- 명령: `cargo mutants -p ntru-plus --test-package ntru-plus --test-package ntru-plus-tests --features ntru-plus/hazmat --profile mutants --timeout 120 -j 4` (SMAUG-T와 같은 `profile.mutants`: dev, opt-level 1).

## 산출물

- [x] `verify/ntru-plus-tests/src/target_rust.rs`: Rust 어댑터 (함수 34개)
- [x] `verify/ntru-plus-tests/src/fuzzing.rs`, `stack_direct.rs`, `tests/mutation_quick.rs`, `tests/static_api.rs`, `ntrup-verify bench`·`stack`
- [x] `verify/fuzz-ntru-plus/`: cargo-fuzz 대상 4개, 최소화한 말뭉치, `README.md`
- [x] `verify/scripts/ntru-plus-fetch-ref.sh`, `ntru-plus-rust-cov.sh`
- [x] ADR-0017
- [x] 2차 검증 (969ef1d)
- [x] 24시간 퍼징 결과 (4.1절), 최종 커밋 확인 (4.2절)
- [ ] 메인 창 승인과 태그

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| T1~T5 차이 0 | 예 | 2절 |
| T6 panic 0 | 예 | 2절, 4절 |
| T7 차이 0 | 예 (1차 1시간, 2차 30분) | 4절 |
| T8 검토 | 예 | 6절 |
| 강도 기준 (커버리지, 변이, 퍼징 최소 1시간) | 예 | 5절 |
| 성능 (+10% 이내) | 예 | 8절 |
| 스택 (2 × max(C, 16 KiB), 기본 release) | 예 (2차. 1차는 키 생성 미달) | 7절 |
| 원본과 다른 점 정리 | 예 | 3절 |
| baseline 변경 없음 | 예 | 실행마다 `sha256sum -c` |
| 24시간 퍼징 | 예 (969ef1d, 최종 커밋과의 차이는 4.2절) | 4.1절 |
| 메인 창 승인 | 아니오 | 9.3절 |
