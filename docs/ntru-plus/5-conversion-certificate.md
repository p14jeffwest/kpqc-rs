# NTRU+ Stage 5: Conversion Certificate

- 작성: 2026-12-11 (검증 창). 1차 검증
- 상태: 초안. 1차 검증 끝, 구현 2차 작업 대기 (ADR-0017 V-4). 24시간 퍼징 결과 대기 (4.1절)
- 대상: `crates/ntru-plus` 커밋 cb7b51b (태그 `ntru-plus/stage-4`)
- 기준: `3-test-design.md` (T1~T8, 강도 기준), baseline `baseline/ntru-plus/SHA256SUMS` (변경 없음), ADR-0014~0017, 공통 품질 기준 (ADR-0010 E-1 스택, 방법론 1.8 성능)

## 설명

4단계 Rust 구현이 C 참조 코드(`main` `0c64867`)와 같은지 3단계의 시험 T1~T8로 확인한다. 시험 강도(커버리지, 변이 점수, 퍼징 시간)와 성능·스택도 잰다. 방법은 SMAUG-T 5단계(`docs/smaug-t/5-conversion-certificate.md`)와 같고, 다른 점만 적는다.

Rust 어댑터는 검증 창이 직접 썼다 (ADR-0017, `4-intervention-log.md` R-2 (a)). 이름 대응은 그 문서 5절만 봤고, 구현 창의 어댑터 전체판은 보지 않았다.

## 1. 결론

**1차 검증: 기능은 C와 같다. 키 생성 스택만 기준을 넘어 2차 작업이 필요하다 (ADR-0017 V-4).**

- **C와 같다.**
  - KAT 300/300, baseline T2~T5 157,676건, 누적 시험(ACC) 30,000회까지 모두 일치한다.
  - 실패·미지원·panic은 모두 0이다. hazmat 선택 함수도 모두 노출돼 SKIP이 없다.
  - C 없이 Rust만으로 만든 입력도 baseline과 일치한다.
- **panic·넘침 없음 (T6):** debug 빌드에서 panic 0. 퍼징(ASan) 4개 대상에서 충돌 0.
- **차등 시험 차이 0 (T7):** 무작위 차등 1시간 58,299,884건, 커버리지 유도 퍼징 4개 대상 × 1시간 8,702,779회.
- **강도:**
  - 변이 점수 98.0% (727/742). 살아남은 15개는 같은 동작의 변이 12개와 소거 `Drop` 3개다.
  - Rust 커버리지 줄 98.75% / 분기 93.5%.
  - 원본 C 커버리지 95.9% / 93.8% (3단계 8절).
  - 첫 변이 실행에서 검증 시험의 빈틈 4가지를 찾아 `static_api.rs`에 시험을 더했다 (5.2절). 구현 문제는 아니다.
- **성능 충족:** C 대비 0.77~1.02배. 기준은 +10% 이내.
- **스택 미달 (키 생성):**
  - 기준은 2 × max(C, 16 KiB) = 32 KiB다 (C는 모두 16 KiB 이하).
  - `KeyInit`이 31 / 35 / 43 KiB, `keypair_derand`가 39 / 43 / 59 KiB다 (768 / 864 / 1152).
  - 캡슐화·역캡슐화는 기준 안이다.
- **정적 검사 (T8) 통과.** 비밀값 분기는 설계가 허용한 곳뿐이다. 역캡슐화는 실패 비트를 모아 마지막에만 고른다. SOTP 이진 검사가 있다. 소거 지점은 C와 대응한다.
- **남은 것 (9절):** 구현 2차 작업(I-1 스택), 2차 검증, 24시간 퍼징.

## 2. 시험 결과

| 시험 | 방법 | 결과 (cb7b51b) |
|---|---|---|
| T1 공식 KAT | `ntrup-verify check --target rust` | 3개 파라미터 100/100 (count마다 9가지 경로) |
| T2~T5 합계 | release, baseline | **통과 157,676, 실패 0, 미지원 0, panic 0** |
| ACC 누적 | `--acc-max 30000` | 3개 파라미터 100 / 1,000 / 30,000회 일치 |
| 같은 시험, debug | 넘침 검사 켬, ACC 1,000 | 통과 157,676, panic 0 |
| 같은 시험, Rust만 | `--no-default-features --features rust-impl` | 통과 157,676, ACC 30,000 일치 |
| verify 시험 | `cargo test --release --features rust-impl` (`baseline.rs`, `mutation_quick.rs`, `static_api.rs`) | 모두 통과 (C 없이도 `baseline.rs` 5개 통과) |
| T4 잘못된 길이 | `static_api.rs`: `try_decapsulate_slice`에 길이 0, 1, 3n/2 ± 1, 3n | 모두 `Err`, 맞는 길이는 `Ok` |
| T6 퍼징 (ASan) | cargo-fuzz 4개 대상 × 1시간 | 8,702,779회, 충돌 0, artifacts 0 |
| T6 스택 | 7절 | 키 생성 기준 미달 |
| T7 차등 (무작위) | `diff --a c --b rust --seconds 3600 --seed 20261210` | **58,299,884건, 차이 0, 미지원 0** |
| T7 차등 (퍼징) | 퍼징 대상마다 C와 비교 | 차이 0 |
| T8 정적 검사 | 6절 | 통과 |

- 어댑터는 카탈로그의 함수 34개를 모두 연결한다 (`verify/ntru-plus-tests/src/target_rust.rs`).
- API의 `Err`는 같은 함수의 C 실패 출력으로 옮긴다 (`3-test-design.md` 9절). 예외 표가 없으므로 모든 사례를 바이트 비교한다.
- 실행 출력: 메인 체크아웃 `reference/build/verify-ntru-plus/s5/` (check-release, check-debug, check-rustonly, t7-diff-3600, bench, stack).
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

- 대상별 1시간, 네 대상을 동시에, ASan, nightly 1.102.0 (2026-12-07) + cargo-fuzz 0.13.2, WSL2 (8코어). 2026-12-11 아침에 네 대상 모두 3,601초에 `Done`으로 끝났다.
- `artifacts/`는 비어 있다.
- 커버리지 유도의 피드백은 Rust 쪽만 받는다 (C는 계측하지 않음). 끝의 `cov`: 4,182 / 2,320 / 1,723 / 2,262.
- 말뭉치: `cargo fuzz cmin`으로 줄여 `verify/fuzz-ntru-plus/corpus/`에 커밋했다 (417개, 54 KB, ADR-0017 V-3). 줄인 말뭉치로 다시 시작해도 `cov`가 같다.
- 깨끗한 체크아웃 확인: `reference/` 없이 파일을 복사하고 `verify/scripts/ntru-plus-fetch-ref.sh`를 돌렸다. 공개 원본을 받아 57개 해시가 일치했다. 그 뒤 `cargo +nightly fuzz build --fuzz-dir .`와 대상마다 20초 실행이 됐다 (ADR-0017 V-1).

### 4.1 24시간 퍼징

ADR-0017 V-4에 따라 2차 구현 커밋으로 돌린다. 메인 창이 Jeff의 Linux 노트북에서 돌리고 결과를 넘겨 준다. 방법은 `verify/fuzz-ntru-plus/README.md`에 있다.

| 대상 | 실행 수 (초당) | 충돌·차이 | 최대 RSS | 비고 |
|---|---|---|---|---|
| `kem_dec` | (대기) | | | |
| `kem_enc` | (대기) | | | |
| `keygen` | (대기) | | | |
| `unpack` | (대기) | | | |

- 대상 커밋, 기계(CPU, OS), 툴체인(`rustc +nightly`, `cargo fuzz`, `cc`), 시작·끝 시각: (대기)
- `artifacts/` 확인: (대기)

## 5. 강도 측정

| 지표 | 목표 | 1차 (cb7b51b) | 판정 |
|---|---|---|---|
| 원본(C) 커버리지 줄 / 분기 | 90% / 80% | 95.9% / 93.8% (3단계 8절) | 충족 |
| Rust 커버리지 줄 / 분기 (참고) | — | 98.75% (872/883) / 93.5% (43/46) | — |
| 변이 점수 (Rust) | 80% | **98.0% (727/742)** | 충족 |
| 실행 시간 (방법론 1.8) | C 대비 +10% 이내 | 0.77~1.02배 (8절) | 충족 |
| 스택 (ADR-0010 E-1) | Rust ≤ 2 × max(C, 16 KiB) | 키 생성 31~59 KiB > 32 (7절) | **미달** |
| 퍼징 시간 | 대상별 CPU 24시간 (v0.1 전 최소 1시간) | 대상별 1시간 | 최소 충족. 24시간은 4.1절 |
| 차이 | 0건 | 0건 | 충족 |

### 5.1 Rust 커버리지

baseline 전체(T1~T5, ACC 1,000), verify의 `static_api.rs`, 크레이트 자체 시험(`cargo test -p ntru-plus --features hazmat`)을 합쳤다. nightly `-C instrument-coverage -Z coverage-options=branch`, `llvm-cov`. 스크립트는 `verify/scripts/ntru-plus-rust-cov.sh`다. 분기는 LLVM이 세는 `if` 계열만이다.

| 파일 | 줄 | 분기 |
|---|---|---|
| `kem.rs` | 310/316 | 22/22 |
| `ntt.rs` | 235/237 | 11/14 |
| `hazmat.rs` | 27/30 | — |
| 나머지 7개 | 100% | 100% |

실행 안 된 곳:
- `ntt.rs` 186 `if P::D == 3`의 분기 3개: 파라미터마다 상수라 인스턴스마다 한쪽만 간다. 세 파라미터를 합치면 양쪽 다 실행된다.
- `ntt.rs` 360: 크레이트 단위 시험 안의 줄 (가역이 아닌 무작위 입력이 나오지 않음).
- `hazmat::zetas`: 어댑터가 쓰지 않는다 (zeta는 시험 입력으로 받음).
- `kem.rs` 49~51 `From<TryFromSliceError>`: `kem` 크레이트의 `try_decapsulate_slice` 기본 구현이 이 변환을 쓰지 않는다. 길이 오류는 `static_api.rs`가 확인한다.
- `kem.rs` 267~269: `ExpandedDecapsulationKey`의 `Decapsulator::encapsulation_key`. 시험은 같은 이름의 고유 메서드를 부른다.
- `llvm-cov`가 "1 functions have mismatched data"를 알렸다. 같은 제네릭 함수가 여러 실행 파일에 다르게 들어간 경우로 보이며, 위 수치는 그대로 적는다.

### 5.2 변이 시험

**변이 점수 98.0% (727/742), 기준 80% 충족.** 살아남은 15개는 모두 동작이 같은 변이이거나, 기능 시험으로는 볼 수 없는 소거 코드다.

cargo-mutants 27.1.0, WSL, `-p ntru-plus`, `--profile mutants`(dev, opt-level 1), 변이마다 시간 제한 120초, 4개 동시 실행. 시험은 크레이트 자체 시험과 `ntru-plus-tests`(`baseline.rs`, `mutation_quick.rs`, `static_api.rs`)다. 903개, 12분.

| 결과 | 수 |
|---|---|
| 잡힘 | 720 |
| 시간 초과 (무한 반복, 잡힌 것으로 셈) | 7: 가역 판정이 늘 실패하는 변이(`is_zero`, `baseinv*` → 1, `gen_draw`·`gen_rederive`의 `==` → `!=`)와 `rederive` → `()` |
| 놓침 | 15 |
| 컴파일 안 됨 (점수에서 뺌) | 161 |

- 잡힘 720은 `poly_baseinv`의 마스크 변이 1개를 포함한다. 시험을 고친 뒤 이 함수의 변이 15개만 다시 돌려 모두 잡혔다.
- 시험을 고치기 전 실행은 잡힘 708, 놓침 27이었다 (96.4%).

놓친 15개:

| 묶음 | 수 | 위치 | 판단 |
|---|---|---|---|
| 소거 | 3 | `kem.rs` 233 (`Drop for ExpandedDecapsulationKey`), 318 (`Drop for SecretPoly`), 449 (`Drop for DecapsulationKey`) | 지운 뒤의 메모리는 안전한 Rust 시험으로 볼 수 없다. 6절 검토로 확인 |
| 겹치지 않는 비트의 `\|` → `^` | 2 | `pack.rs` 40·41 (12비트 값을 두 바이트에서 모음) | 같은 동작 |
| 같은 결과를 내는 상수식 | 3 | `poly.rs` 41 (`3 / 2` → `3 % 2`, 둘 다 1), 48 (`(q − 1) / 2` → `(q / 1) / 2`, 둘 다 1728), `reduce.rs` 29 (Barrett 상수, 나눗셈 결과가 같음) | 같은 동작 |
| 쓰지 않는 표 값 | 3 | `params.rs` 128·155·194: `ZETAS[0]`의 부호. 정·역 NTT 모두 첨자 1부터 쓴다 | 같은 동작 |
| 반복 조건 | 1 | `ntt.rs` 110 `n / 6` → `n * 6`: 반복이 더 돌지만 `chunks_exact_mut(3 · step)`에 들어갈 조각이 없다 | 같은 동작 |
| 비트 자리가 다른 `^=` → `\|=` | 1 | `sotp.rs` 48 (`t1`의 비트 j) | 같은 동작 |
| 다른 검사가 같은 키를 거부 | 1 | `kem.rs` 206 `fail_f \| fail_h \| fail_inv`의 두 번째 `\|` → `^`: h⁻¹가 비정규이면서 가역이 아닐 때만 다르다. 그때 h = 0이라 F(pk) 비교가 거부한다 | 같은 동작 |
| 단위 구조체 | 1 | `kem.rs` 50 `From` → `Default::default()` | 같은 동작 |

첫 실행에서 찾은 검증 시험의 빈틈 (`static_api.rs`에 더함. 구현은 모두 이미 맞게 동작했다):

| 빈틈 | 놓쳤던 변이 | 더한 시험 |
|---|---|---|
| 같은 나머지의 비정규 인코딩(x + q)이 T4에 없었다. T4의 비정규 값은 다른 검사도 거부한다 | `decapsulate_c`의 실패 비트 합 4개, `from_expanded_bytes` 2개 | f·h⁻¹·ct의 7가지 조합에 x + q를 넣고 거부 확인. 공개키도 |
| `poly_baseinv`가 실패 때 `r`을 지우는지 (C 비교는 실패 시 반환값만 봄) | 마스크의 `-` 삭제 | 한 블록만 0인 다항식 |
| `DecapsulationKey`의 같음 비교가 시드를 보는지 | `s & k` → `s \| k` | 재유도로 같은 f가 되는 두 시드 (baseline의 비가역 coins) |
| 오류 타입의 `Display` | 2개 | 빈 문자열이 아님 |
| 공개 상수 `MSG_BYTES` (크레이트 안에서 쓰지 않음) | 2개 | n/8과 같은지 |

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

## 7. 스택

**캡슐화·역캡슐화는 충족, 키 생성은 미달이다.** 방법은 SMAUG-T와 같다 (ADR-0010 R-5 직접 경로, `ntrup-verify stack`, `src/stack_direct.rs`).

- 연산 하나만 부르는 클로저를 정한 크기의 스레드 스택에서 돌린다. 넘치지 않는 최소 크기를 하위 프로세스로 이분 탐색한다 (WSL x86_64 release, C는 cc 크레이트 기본 `-O3`, KiB, 4 KiB 정밀도).
- 입력은 스레드 밖 힙에 만든다. C 출력 버퍼는 힙이다. Rust는 키·암호문을 값으로 돌려주므로 그 크기도 포함된다.
- glibc 최소 스레드 스택(16 KiB) 아래는 잴 수 없어 "≤ 16"으로 적는다. 아무것도 하지 않는 클로저도 ≤ 16이다.
- 키 생성은 두 경로를 잰다. `keygen`은 `hazmat::keypair_derand`(C `crypto_kem_keypair_derand`)다. `keygen-seed`는 공개 API `KeyInit::new`(C는 같은 규칙의 조합 함수)다.

| 파라미터 | 연산 | C | Rust (직접) | 기준 2 × max(C, 16) | 판정 | 참고: Rust (어댑터 경로) |
|---|---|---|---|---|---|---|
| 768 | 키 생성 (`keypair_derand`) | ≤ 16 | 39 | 32 | **미달** | 59 |
| 768 | 키 생성 (`KeyInit`) | ≤ 16 | 31 | 32 | 충족 (경계) | — |
| 768 | 캡슐화 | ≤ 16 | ≤ 16 | 32 | 충족 | 43 |
| 768 | 역캡슐화 | ≤ 16 | ≤ 16 | 32 | 충족 | 47 |
| 864 | 키 생성 (`keypair_derand`) | ≤ 16 | 43 | 32 | **미달** | 67 |
| 864 | 키 생성 (`KeyInit`) | ≤ 16 | 35 | 32 | **미달** | — |
| 864 | 캡슐화 | ≤ 16 | ≤ 16 | 32 | 충족 | 47 |
| 864 | 역캡슐화 | ≤ 16 | ≤ 16 | 32 | 충족 | 51 |
| 1152 | 키 생성 (`keypair_derand`) | ≤ 16 | 59 | 32 | **미달** | 87 |
| 1152 | 키 생성 (`KeyInit`) | ≤ 16 | 43 | 32 | **미달** | — |
| 1152 | 캡슐화 | ≤ 16 | 27 | 32 | 충족 | 59 |
| 1152 | 역캡슐화 | 31 | 31 | 62 | 충족 | 67 |

- 어댑터 경로 값은 실행기 `call_p`의 프레임이 더해진 참고값이다. C의 어댑터 경로는 직접 경로와 같았다.
- `keypair_derand`는 `(DecapsulationKey, EncapsulationKey)`를 값으로 돌려준다. 1152에서 반환값만 약 7 KiB다 (시드 64 + 확장 키 3,488 + 공개키 1,728 × 2). 나머지는 키 생성 중의 다항식 임시값(1152에서 다항식 하나 2,304 B)이다. 어디를 줄일지는 구현 창이 정한다.
- 호스트 값이라 thumbv7em과 다르다.

## 8. 성능

**기준(방법론 1.8: C 대비 +10% 이내) 충족. C의 0.77~1.02배다.**

- `ntrup-verify bench --iters 500 --rounds 5`, WSL x86_64. 1회 평균 µs, 라운드 5개 중 최소다.
- 두 대상 모두 같은 `Target` 경로를 지난다 (입력 해석·출력 복사 포함).
- 연산: 키 생성 `kem_keypair_derand`, 캡슐화 `kem_enc_derand`, 역캡슐화 `kem_dec`.
- C는 gcc `-O3`(cc 크레이트 기본, `-march` 없음), Rust는 release(기본 target-cpu)다. 다른 작업이 없을 때 두 번 돌렸다.

| 파라미터 | 연산 | C | Rust | 비율 (두 번째) | 비율 (첫 번째) |
|---|---|---|---|---|---|
| 768 | 키 생성 | 50.9 | 51.8 | 1.02 | 0.86 |
| 768 | 캡슐화 | 33.2 | 25.5 | 0.77 | 1.02 |
| 768 | 역캡슐화 | 33.6 | 32.4 | 0.96 | 0.99 |
| 864 | 키 생성 | 65.2 | 54.2 | 0.83 | 0.83 |
| 864 | 캡슐화 | 29.3 | 25.3 | 0.87 | 0.86 |
| 864 | 역캡슐화 | 35.0 | 30.6 | 0.88 | 0.90 |
| 1152 | 키 생성 | 69.8 | 66.3 | 0.95 | 0.92 |
| 1152 | 캡슐화 | 36.5 | 32.5 | 0.89 | 1.01 |
| 1152 | 역캡슐화 | 37.8 | 37.3 | 0.99 | 0.96 |

- 같은 연산의 두 실행 차이는 최대 ±25%다 (768 캡슐화의 C 값 27.1 / 33.2 µs). 가장 나쁜 비율(1.02)도 기준 안이다. 2차 검증에서 라운드를 늘려 다시 잰다.

## 9. 메인 창에 올릴 목록

### 9.1 기준 미달

| 번호 | 내용 | 상태 |
|---|---|---|
| S-1 | 스택: 키 생성 31~59 KiB > 32 KiB (7절) | ADR-0017 V-4: 구현 창 2차 작업 |
| S-2 | 퍼징: 대상별 24시간 목표 중 1시간 | v0.1 전 최소 충족. 24시간은 2차 구현으로 (4.1절) |

### 9.2 구현 문제 (`crates/`는 고치지 않았다)

| 번호 | 내용 | 제안 |
|---|---|---|
| I-1 | 키 생성 스택이 기준을 넘음 (S-1) | 구현 창이 줄인다. 출력과 ADR-0015의 상수 시간·소거 규칙은 그대로 |

### 9.3 결정 요청

| 번호 | 결정할 것 | 상태 |
|---|---|---|
| V-1~V-4 | C 코드 받기, 상수 시간 범위, 말뭉치, 스택 | ADR-0017에서 결정 (2026-12-11) |
| R-1 | C 등급 6묶음의 사람 검토 (`4-intervention-log.md` 4절) | 메인 창 결정 대기 |
| E-5 | 5단계 통과와 `ntru-plus/stage-5` 태그 | 2차 검증, 24시간 퍼징, R-1 검토 뒤 |

## 10. 재현

```bash
# WSL, verify/ 에서 (CARGO_TARGET_DIR은 WSL 홈)
cargo build --release -p ntru-plus-tests --features rust-impl
target/release/ntrup-verify check --baseline ../baseline/ntru-plus --target rust --acc-max 30000
cargo test --release -p ntru-plus-tests --features rust-impl     # T1·T3~T5, mutation_quick, static_api
target/release/ntrup-verify diff --a c --b rust --seconds 3600 --seed 20261210
target/release/ntrup-verify stack                                # 직접 경로. --ops keygen-seed, --path adapter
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
- [ ] 2차 검증 (구현 2차 작업 뒤)
- [ ] 24시간 퍼징 결과 (4.1절)
- [ ] 메인 창 승인과 태그

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| T1~T5 차이 0 | 예 | 2절 |
| T6 panic 0 | 예 | 2절, 4절 |
| T7 차이 0 | 예 (1시간) | 4절 |
| T8 검토 | 예 | 6절 |
| 강도 기준 (커버리지, 변이, 퍼징 최소 1시간) | 예 | 5절 |
| 성능 (+10% 이내) | 예 | 8절 |
| 스택 (2 × max(C, 16 KiB)) | **아니오** (키 생성) | 7절 |
| 원본과 다른 점 정리 | 예 | 3절 |
| baseline 변경 없음 | 예 | 실행마다 `sha256sum -c` |
| 24시간 퍼징 | 아니오 (대기) | 4.1절 |
| 메인 창 승인 | 아니오 | 9.3절 |
