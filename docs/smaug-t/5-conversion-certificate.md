# SMAUG-T Stage 5: Conversion Certificate

- 작성: 2026-12-09 (검증 창). 1차 검증 뒤 2차 검증으로 갱신
- 상태: 승인 (2026-12-09, Jeff. R-1 검토 이견 없음, 태그: smaug-t/stage-5)
- 대상: `crates/smaug-t` 커밋 35e17d4 (2차 구현). 1차 대상은 e58126a (태그 smaug-t/stage-4)
- 기준: `3-test-design.md` (T1~T8, 강도 기준), baseline `baseline/smaug-t/SHA256SUMS` (변경 없음), ADR-0008, ADR-0009, ADR-0010 (R-5 포함)

## 설명

4단계 Rust 구현이 C 참조 코드 v1.2.1과 같은지 3단계의 시험 T1~T8로 확인하고, 시험 강도(커버리지, 변이 점수, 퍼징 시간)와 성능·스택을 잰다.

- 1차 검증(e58126a)에서 성능(+23~49%)과 스택(C의 3~10배)이 기준에 못 미쳤다.
- ADR-0010에 따라 구현 창이 2차 작업을 했다 (35e17d4).
- 검증 창은 같은 시험과 측정을 다시 했다. 1차 수치는 비교용으로 남긴다.

Rust 어댑터는 검증 창이 직접 썼다 (ADR-0009 R-3). 이름 대응은 `4-intervention-log.md` 5절만 참고했고, 구현 창의 어댑터 파일은 보지 않았다. 2차 구현에서 hazmat API가 바뀌었지만 어댑터는 고칠 필요가 없었다.

## 1. 결론

**5단계 통과 제안.** 2차 구현(35e17d4)은 모든 시험에서 C v1.2.1과 같고, 강도·성능·스택 기준을 모두 충족한다. 퍼징 24시간은 ADR-0010 E-2대로 v0.1 공개 뒤에 한다.

- **C와 같다.**
  - KAT 400/400, baseline T2~T5 301,847건, 누적 시험(ACC) 30,000회까지 모두 일치한다.
  - 실패·미지원·panic은 모두 0이다.
  - D-1 거부 52건은 결정대로 모두 거부됐다.
  - C 없이 Rust만으로 만든 입력도 baseline과 일치한다.
- **panic·넘침 없음 (T6):** debug 빌드에서 panic 0, 퍼징(ASan) 4개 대상에서 충돌 0.
- **차등 시험 차이 0 (T7):** 무작위 차등 1시간 69,471,000건, 커버리지 유도 퍼징 4개 대상 × 1시간 1,114만 회.
- **강도:**
  - 변이 점수 98.0% (1차 94.7%).
  - Rust 커버리지 줄 98.5% / 분기 75.0%. 놓친 분기는 모두 도달할 수 없는 길이 검사다.
  - 원본 C 커버리지 99.0% / 98.8%.
- **성능 충족:** C 대비 0.89~1.05배 (1차 1.23~1.49배). 기준은 +10% 이내.
- **스택 충족 (R-5 방식):** Rust는 모든 모드·연산에서 16 KiB 이하다. 기준 2 × max(C, 16 KiB)는 32~62 KiB.
- **정적 검사 (T8) 통과.**
  - 새 분기는 공개 첨자·상수 길이에만 걸린다.
  - 소거 지점은 유지되거나 늘었다 (52 → 60곳).
  - 1차 구현 문제 I-2~I-4가 고쳐졌다.
- **남은 것** (9절): 결정 E-2(퍼징 24시간)만 남았다. 새 구현 문제는 없다. 참고 2건을 9.2절에 적었다.

## 2. 시험 결과

| 시험 | 방법 | 2차 (35e17d4) | 1차 (e58126a) |
|---|---|---|---|
| T1 공식 KAT | `smaugt-verify check --target rust` | 4개 모드 100/100 | 같음 |
| T2~T5 합계 | release, baseline + 예외 표 | **통과 301,847, 실패 0, 미지원 0, panic 0** | 같음 |
| ACC 누적 | `--acc-max 30000` | 4개 모드 100 / 1,000 / 30,000회 일치 | 같음 |
| 같은 시험, debug | 넘침 검사 켬, ACC 1,000 | 통과, panic 0 | 같음 |
| 같은 시험, Rust만 | `--no-default-features --features rust-impl` | 통과 301,847, 입력 요약 일치 | 같음 |
| verify 시험 | `cargo test --release --features rust-impl` (D-1 표, `static_api`, `mutation_quick`) | 모두 통과 | 같음 |
| T6 퍼징 (ASan) | cargo-fuzz 4개 대상 × 1시간 | 11,142,715회, 충돌 0, artifacts 0 | 7,330,876회, 충돌 0 |
| T6 스택 | 7절 | 기준 충족 | 기록만 (C의 3~10배) |
| T7 차등 (무작위) | `diff --a c --b rust --seconds 3600` | **69,471,000건, 차이 0** (시드 20261209) | 52,464,744건, 차이 0 (시드 20261208) |
| T7 차등 (퍼징) | 퍼징 대상마다 C와 비교 | 차이 0 | 차이 0 |
| T8 정적 검사 | 6절 | 통과 | 통과 (구현 정리 4건) |

- 어댑터는 부록 A의 함수 80개를 모두 연결한다 (`verify/smaug-t-tests/src/target_rust.rs`). 미지원 0.
- 거부(`from_expanded_bytes`의 `Err`)는 `CallError::Rejected`로 돌려주고, 예외 표(`exceptions.rs`)에 있는 사례만 통과로 센다.
- 2차 실행 출력: `reference/build/verify/r2/` (check-release, check-debug, check-rustonly, t7-diff-1h).

## 3. 원본과 다른 점

모두 의도한 차이다. 출력 비교에는 영향이 없다 (baseline 차이 0).

| 번호 | 내용 | 근거 | 시험 |
|---|---|---|---|
| X-1 | `from_expanded_bytes`가 s의 2비트 패턴 `11`을 거부한다. C는 계수 −2로 받아들인다 | ADR-0008 D-1, BUG-SMAUG-005 | T4 예외 표 52건 |
| X-2 | 곱셈 중간값을 지운다 (C v1.2.1 코드와 같고, 원본 주석과는 다름) | ADR-0008 D-2, BUG-SMAUG-004 | 6절 소거 대조 |
| X-3 | `DecapsulationKey`는 `KeyExport`를 구현하지 않는다. 시드는 `to_seed() -> Option`으로만 내보낸다 | ADR-0009 R-2 | `tests/static_api.rs` |
| X-4 | `shl16`의 시프트 양이 32 이상이면 C는 UB, Rust는 32로 나눈 나머지만큼 민다 | 구현 주석 (`poly.rs`). 호출부의 시프트 양은 16 이하라 도달하지 않음 | T3 `shl16` 경계 |
| X-5 | 구현 정의 변환(3-test-design 10.1 U-1)과 정의된 자름(U-2)을 `wrapping_*`·`as`로 명시 | 공통설계서 7절 | debug 빌드 panic 0 |
| X-6 | `to_expanded_bytes`가 `Zeroizing<Array>`를 돌려준다 (2차) | ADR-0010 E-3 | `static_api.rs` (값 비교) |

## 4. 퍼징 (T6·T7)

| 대상 | 내용 | 2차: 실행 수, 충돌·차이 | 1차 |
|---|---|---|---|
| `kem_dec` | 확장 비밀키 읽기 + 디캡슐레이션, C와 비교 (D-1 거부 포함) | 2,077,924회 (577/s), 0 | 1,583,755회, 0 |
| `kem_enc` | 공개키 읽기 + 캡슐화, C와 비교 | 916,512회 (254/s), 0 | 834,912회, 0 |
| `keygen` | 키 생성 (d, seed), C와 비교 | 976,312회 (271/s), 0 | 814,183회, 0 |
| `unpack` | 공개키·암호문·비밀키·환 원소를 풀고 다시 묶기, C와 비교 + 왕복 일치 | 7,171,967회 (1,991/s), 0 | 4,098,026회, 0 |
| 무작위 차등 | 함수 80개 × 4개 모드, 새 시드로 T2 생성기 (Windows) | 69,471,000건, 0 | 52,464,744건, 0 |

- 대상별 1시간, ASan, nightly + cargo-fuzz 0.13.2, WSL (D-5). 2차는 1차 말뭉치에서 이어 돌렸다. 4개 대상 모두 3,601초에 `Done`으로 끝났다 (2026-12-09 11:57).
- `verify/fuzz/artifacts/`는 비어 있다. 최대 RSS 391~439 MB.
- 커버리지 유도 퍼징의 피드백은 Rust 쪽만 받는다 (C는 계측하지 않음). 2차의 `cov` 수가 1차보다 작은 것은 구현이 바뀌어 계측 지점이 달라졌기 때문이다. 대상 간 비교에는 쓰지 않는다.
- WSL 작업 폴더 크기: 말뭉치·로그 812 KB (`~/kpqc-fuzz`), 변이 시험 197 MB (`~/kpqc-mut`), 빌드 출력 1.3 GB (`~/kpqc-target`).

## 5. 강도 측정

| 지표 (요구사항 11절) | 목표 | 2차 | 1차 | 판정 |
|---|---|---|---|---|
| 원본(C) 커버리지 줄 / 분기 | 90% / 80% | 99.0% / 98.8% (3단계 8절) | 같음 | 충족 |
| Rust 커버리지 줄 / 분기 (참고) | — | 98.45% (1,268/1,288) / 75.0% (24/32) | 97.0% / 82.1% | — |
| 변이 점수 (Rust) | 80% | **98.0% (740/755)** | 94.7% (841/888) | 충족 |
| 실행 시간 (방법론 1.8) | C 대비 +10% 이내 | 0.89~1.05배 (8절) | 1.23~1.49배 | 충족 |
| 스택 (ADR-0010 E-1) | Rust ≤ 2 × max(C, 16 KiB) | 모두 ≤ 16 KiB (7절) | C의 3~10배 | 충족 |
| 퍼징 시간 | 대상별 CPU 24시간 (v0.1 전 최소 1시간) | 대상별 1시간 | 1시간 | v0.1 최소 충족. 24시간은 공개 뒤 (E-2) |
| 차이 | 0건 | 0건 | 0건 | 충족 |

### 5.1 Rust 커버리지

baseline 전체(T1~T5, ACC 1,000)와 크레이트 자체 시험(`cargo test -p smaug-t --features hazmat`)을 합쳤다. nightly `-C instrument-coverage -Z coverage-options=branch`, `llvm-cov`. 스크립트: `verify/scripts/rust-cov.sh`. 분기는 LLVM이 세는 `if` 계열만이다.

| 파일 | 줄 | 분기 |
|---|---|---|
| `kem.rs` | 177/180 | 2/2 |
| `pack.rs` | 215/218 | 5/8 |
| `pke.rs` | 262/274 | 7/12 |
| `sample/cbd.rs` | 41/43 | — |
| 나머지 9개 | 100% | 100% |

실행 안 된 곳은 모두 도달할 수 없거나 크레이트 밖 시험이 부른다:
- **분기 8개:**
  - 길이가 상수인 `chunks_exact` + `try_from`의 실패 갈래 (`pack.rs` 201·218, `pke.rs` 248·278·403). 도달할 수 없다.
  - 같은 구조의 `pack.rs` 28 `start >= out.len()`. 도달할 수 없다.
  - `pke.rs` 179 `if P::TIMER`: 상수라 모드마다 한쪽만 간다. 네 모드를 합치면 양쪽 다 실행된다.
  - `pke.rs` 91 HWT 재시도: KEM 경로 판에서는 실제 시드로 재시도가 드물어 baseline에 나오지 않았다. 재시도 갈래는 T5가 `expand_s_with` 주입 판으로 시험한다 (C와 일치).
  - 2차에서 `try_from` 검사가 늘어 분기 비율이 1차(82.1%)보다 낮아졌다.
- **`kem.rs` 92~94:** `EncapsulationKey`의 `KeyExport::to_bytes`. verify 쪽 `static_api.rs`가 부르지만 이 측정에는 넣지 않았다.
- **나머지 줄:** 위 `try_from` 실패 갈래의 닫는 줄이다.

### 5.2 변이 시험

**변이 점수 98.0% (740/755), 기준 80% 충족.** 살아남은 15개는 모두 동작이 같은 변이이거나, 기능 시험으로는 볼 수 없는 소거 코드다. 이를 빼면 실질 점수는 100%다.

cargo-mutants 27.1.0, WSL, `-p smaug-t`, 시험은 크레이트 자체 시험 + `smaug-t-tests`(`mutation_quick.rs`, `static_api.rs`, D-1 표 시험). 변이마다 시간 제한 120초. 2차는 처음부터 다시 돌렸다 (1,023개, 25분).

| 결과 | 2차 | 1차 |
|---|---|---|
| 잡힘 | 739 | 839 |
| 시간 초과 (무한 루프, 잡힌 것으로 셈) | 1 (`rej_sample_mod`의 `+=` → `*=`) | 2 |
| 놓침 | 15 | 47 |
| 컴파일 안 됨 (점수에서 뺌) | 268 | 335 |

놓친 15개:

| 묶음 | 수 | 위치 | 판단 |
|---|---|---|---|
| 소거 | 3 | `kem.rs` 212 (`Drop for DecapsulationKey`), `mul.rs` 40 (`Zeroize for KaraScratch`), `mul.rs` 69 (`Drop for MulScratch`) | 지운 뒤의 메모리는 안전한 Rust 시험으로 볼 수 없다. 6절 검토로 확인 |
| 버퍼 크기 상수 | 2 | `pke.rs` 45 (`a_entry`), 132 (`expand_r`) | 버퍼가 커질 뿐이고 앞부분만 쓴다. 같은 동작 |
| 겹치지 않는 비트의 `\|` → `^` | 8 | `dg.rs` 51·54·56·57·64, `cbd.rs` 23 ×2, `hwt.rs` 23 | `^`가 `\|`보다 먼저 묶여 바뀐 연산은 인접한 두 항에만 걸린다. 두 항은 x[6] 또는 x[8]이 서로 반대라 동시에 1이 될 수 없다 (나머지는 서로 다른 비트 자리). 같은 동작 |
| 같은 결과를 내는 식 | 2 | `pke.rs` 160 (`round_poly`의 마스크: 아래 비트는 어차피 시프트로 버려짐), `pke.rs` 424 (`decrypt`의 `^=` → `\|=`, 비트 자리가 다름) | 같은 동작 |

1차에서 놓친 죽은 코드(I-2, 7개)와 hazmat 감싸개(I-4, 12개)는 2차에서 코드가 지워져 없어졌다. `karatsuba_simple`의 버퍼 상수(13개)도 곱셈을 다시 짜면서 없어졌다.

`mutation_quick.rs`는 변이마다 도는 빠른 C 비교다 (T2 함수별 첫 32건, T3·T4 전부, T5 그룹별 첫 512건, 약 1.2초).

## 6. 정적 검사 (T8)

2차 변경(8개 파일)을 중심으로 다시 봤다.

| 항목 | 확인 | 결과 |
|---|---|---|
| `unsafe` 0 | `#![forbid(unsafe_code)]`, `grep -r unsafe crates/smaug-t` | 0 |
| 비밀값 타입 | `DecapsulationKey`가 `ZeroizeOnDrop`. `Debug`에 d·seed·s가 나오지 않음 (`static_api.rs`, 4개 모드) | 통과. `to_expanded_bytes`는 `Zeroizing` (E-3). 공유키는 `Array`, 호출자 책임 |
| 키 구조 (2차) | `DecapsulationKey`는 `s`를 C 형식으로 묶은 바이트(`Array<u8, PkeSecretKeySize>`), `d`, `seed`, 공개키 바이트만 든다. `EncapsulationKey`는 공개키 바이트만 든다 (펼친 행렬 A와 `H(pk)`를 들지 않음) | 필드는 모두 바이트 배열이라 패딩에 비밀이 남을 자리가 없다 |
| **새 분기 (2차)** | `pke.rs`·`pack.rs`·`mul.rs`·`poly.rs`의 `if`/`match`/`while`을 모두 봤다: `try_from`(상수 길이), `pack_bits`의 `start >= out.len()`(공개 첨자), `mul.rs`의 평가점 `match k`(공개 반복 변수), `Reduced::add`의 `p < N`(공개 첨자), `P::TIMER`(상수) | **비밀값에 걸리는 분기 없음** |
| 비밀값 분기·첨자 (기존) | `rej_sample_mod`의 거부 루프와 `s_poly`(`expand_s`) 재시도만 반복 횟수가 난수에 따라 달라진다 (변환설계서 4절 예외와 같음). `from_expanded_bytes`의 거부 분기는 비밀키의 형식 오류 여부에만 의존 | 예외 목록과 일치 |
| 값 장벽 | C의 5곳: `verify`·`cmov` → `ct_eq`·`ct_assign` (`kem::decapsulate`), `flipabs`·`d2_ecd` → `value_barrier_i32/u32`, `sp_cbd` → `select_sign`의 `value_barrier_u32`. 쓰지 않던 u16/i16/u64 장벽은 지워짐 (I-2) | 5곳 모두 |
| **소거 (2차)** | Rust `zeroize` 52 → 60곳. 새 경로: `keypair_into`(ext, seed_s), `gen_s_packed`(다항식마다 `p`), `gen_b_packed`(e_ext, sj, res), `encrypt_into`(r, ci, c2, res: 디캡슐레이션의 재암호화), `decrypt`(delta, sj, res, dm), `MulScratch`(drop 때 kara·aw·bw·ws), `from_expanded_bytes`(풀어 본 s를 곧바로 지움, 지역 `d` 없음), `decapsulate`(mu, buf, buf_tmp, seed_r, hash_res, ct_temp, k, k_prime) | 유지됨. C `smaugt_secure_clear` 지점과 대응 |
| 1차 구현 문제 | I-2 죽은 장벽 삭제, I-3 `PartialEq`를 필드별 `ct_eq`로 바꾸고 지역 사본 제거, I-4 hazmat 감싸개 삭제 (`sp_cbd`만 남음) | 모두 고쳐짐 |
| 의존성 | `cargo tree -p smaug-t -e normal --depth 1`: ctutils 0.4.9, hybrid-array 0.4.15, kem 0.3.0, rand_core 0.10.1, sha3 0.12.0, shake 0.1.0, zeroize 1.9.2 | 1차와 같음 (공통설계서 4절) |
| 정수 연산 | U-1·U-2 위치는 `wrapping_*`·`as`로 명시 | debug 실행 panic 0 |
| clippy | 크레이트 설정(`pedantic`) 그대로 `--all-targets --features hazmat` | 경고 0 |

## 7. 스택

**ADR-0010 R-5 방식으로 다시 쟀다. 모든 모드·연산에서 Rust ≤ 16 KiB, 기준 충족.**

방법:
- 연산 하나만 부르는 작은 클로저를 정한 크기의 스레드 스택에서 돌린다 (`smaugt-verify stack`, 기본 `--path direct`, `src/stack_direct.rs`).
- 넘치지 않는 최소 크기를 하위 프로세스로 이분 탐색했다 (WSL x86_64 release, gcc −O3 C, KiB).
- 입력(키, 암호문)은 스레드 밖 힙에 미리 만든다.
- C: `Ref`의 KEM 함수 (출력 버퍼는 힙).
- Rust: `KeyInit::new`, `hazmat::encapsulate_internal`, `hazmat::decapsulate`. Rust는 키·암호문을 값으로 돌려주므로 그 크기도 포함된다.
- glibc의 최소 스레드 스택(16 KiB) 아래는 잴 수 없어 "≤ 16"으로 적는다. 아무것도 하지 않는 클로저(`none`)도 ≤ 16이다.

| 모드 | 연산 | C | Rust 2차 (직접) | 기준 2 × max(C, 16) | 판정 | 참고: Rust 2차 (어댑터 경로) | Rust 1차 (어댑터 경로) |
|---|---|---|---|---|---|---|---|
| mode1 | 키 생성 | ≤ 16 | ≤ 16 | 32 | 충족 | 31 | 71 |
| mode1 | 캡슐화 | ≤ 16 | ≤ 16 | 32 | 충족 | 31 | 51 |
| mode1 | 디캡슐레이션 | ≤ 16 | ≤ 16 | 32 | 충족 | 31 | 55 |
| mode3 | 키 생성 | ≤ 16 | ≤ 16 | 32 | 충족 | 39 | 115 |
| mode3 | 캡슐화 | ≤ 16 | ≤ 16 | 32 | 충족 | 39 | 75 |
| mode3 | 디캡슐레이션 | ≤ 16 | ≤ 16 | 32 | 충족 | 39 | 91 |
| mode5 | 키 생성 | 27 | ≤ 16 | 54 | 충족 | 51 | 171 |
| mode5 | 캡슐화 | 31 | ≤ 16 | 62 | 충족 | 51 | 111 |
| mode5 | 디캡슐레이션 | 31 | ≤ 16 | 62 | 충족 | 51 | 139 |
| modet | 키 생성 | ≤ 16 | ≤ 16 | 32 | 충족 | 31 | 71 |
| modet | 캡슐화 | ≤ 16 | ≤ 16 | 32 | 충족 | 27 | 51 |
| modet | 디캡슐레이션 | ≤ 16 | ≤ 16 | 32 | 충족 | 31 | 55 |

- 어댑터 경로 값(참고)은 1차와 같은 방법이다. 어댑터 `call_p`의 프레임(함수 80개 분기)이 Rust 쪽에만 15~35 KiB를 더한다. R-5에서 말한 것과 같다.
- 어댑터 경로의 C 값(1차 표의 mode3 캡슐화 27, mode5 디캡슐레이션 35 등)은 C 어댑터 프레임이 더해진 값이다. 직접 경로에서는 위 표처럼 작다.
- 호스트 값이라 thumbv7em과 다르다. 임베디드 대상 측정은 이 증명서 범위 밖이다.

## 8. 성능

**기준(방법론 1.8: C 대비 +10% 이내) 충족. 2차는 C의 0.89~1.05배다.**

방법:
- `smaugt-verify bench --iters 500 --rounds 5`, WSL x86_64, 1회 평균 µs, 라운드 5개 중 최소. 1차와 같은 방법이다.
- C는 gcc `-O3`(cc 크레이트 기본, `-march` 없음), Rust는 release(기본 target-cpu).
- 다른 작업이 없을 때 두 번 돌렸다. 아래 표는 두 번째 실행이다.

| 모드 | 연산 | C | Rust | 비율 (2차) | 비율 (2차 첫 실행) | 비율 (1차) |
|---|---|---|---|---|---|---|
| mode1 | 키 생성 | 22.2 | 22.6 | 1.02 | 1.01 | 1.37 |
| mode1 | 캡슐화 | 22.6 | 20.2 | 0.89 | 1.01 | 1.42 |
| mode1 | 디캡슐레이션 | 29.0 | 29.1 | 1.00 | 0.98 | 1.47 |
| mode3 | 키 생성 | 44.8 | 42.8 | 0.95 | 0.90 | 1.33 |
| mode3 | 캡슐화 | 44.2 | 40.2 | 0.91 | 1.01 | 1.42 |
| mode3 | 디캡슐레이션 | 54.1 | 54.0 | 1.00 | 0.96 | 1.43 |
| mode5 | 키 생성 | 74.5 | 71.2 | 0.96 | 0.94 | 1.23 |
| mode5 | 캡슐화 | 69.0 | 65.3 | 0.95 | 0.90 | 1.49 |
| mode5 | 디캡슐레이션 | 85.2 | 83.6 | 0.98 | 1.10 | 1.45 |
| modet | 키 생성 | 22.8 | 23.6 | 1.04 | 1.05 | 1.32 |
| modet | 캡슐화 | 21.3 | 20.8 | 0.97 | 0.92 | 1.38 |
| modet | 디캡슐레이션 | 30.1 | 28.8 | 0.96 | 1.00 | 1.42 |

- 첫 실행의 mode5 디캡슐레이션(1.10)은 기준 경계라 `--mode mode5 --rounds 9`로 세 번 더 쟀다: 0.92, 0.99, 0.92.
- 측정 잡음은 ±5% 정도다 (같은 연산의 두 실행 차이). 가장 나쁜 값(modet 키 생성 1.05)도 기준 안이다.
- 1차와 2차 사이에 C의 절대값도 달라졌다 (예: mode1 키 생성 31.4 → 22.2 µs). 기계 상태 차이로 보고, 판정은 같은 실행 안의 비율로만 한다.

## 9. 메인 창에 올릴 목록

### 9.1 기준 미달

없음. 1차의 S-3(성능)은 충족으로 바뀌었다 (8절).

| 번호 | 내용 | 상태 |
|---|---|---|
| S-1 | 퍼징: 대상별 24시간 목표 중 1시간 | v0.1 전 최소 1시간 충족. 24시간은 ADR-0010 E-2대로 공개 뒤 |
| S-2 | 변이 점수 | 충족 (98.0%) |
| S-3 | 실행 시간 | 2차에서 충족 (0.89~1.05배) |

### 9.2 구현 문제 (`crates/`는 고치지 않았다)

1차의 I-1~I-5는 모두 고쳐졌거나 기준 안으로 들어왔다.

| 번호 | 1차 내용 | 2차 결과 |
|---|---|---|
| I-1 | 스택이 C의 3~10배 | 직접 경로 ≤ 16 KiB (7절) |
| I-2 | 쓰지 않는 값 장벽 | 지워짐 |
| I-3 | 지워지지 않는 비밀 사본 | 고쳐짐 (6절) |
| I-4 | 쓰지 않는 hazmat 감싸개 | 지워짐 |
| I-5 | C보다 23~49% 느림 | 0.89~1.05배 (8절) |

새 문제는 없다. 참고 2건 (고칠 필요 없음, 기록만):
- **N-1:** 캡슐화·디캡슐레이션이 매번 `H(pk)`를 계산한다. 1차는 키에 저장했다. C와 같은 방식이고 성능 기준 안이다.
- **N-2:** 2차 구현의 공개 hazmat 함수 가운데 `expand_a`, `expand_b`, `gen_pub_key`, `compute_c1` 등 행렬 전체를 다루는 판은 KEM 경로에서 더 쓰지 않는다. 함수 단위 시험(T2)이 C와 비교하므로 그대로 둬도 된다. KEM 경로의 새 함수(`keypair_into`, `encrypt_into`, `decrypt`)는 T1·T3~T5·ACC·퍼징이 시험한다.

### 9.3 결정 요청

1차의 E-1, E-3, E-4는 ADR-0010에서 결정됐다. 남은 것:

| 번호 | 결정할 것 | 검증 창의 의견 |
|---|---|---|
| E-2 | 퍼징 24시간 (ADR-0010 3항: v0.1 공개 뒤 WSL) | 그대로. 결과는 이 문서 4절에 덧붙인다 |
| E-5 | 5단계 통과와 `smaug-t/stage-5` 태그 (ADR-0010 6항) | 통과 제안. 태그 대상은 35e17d4와 이 증명서·verify 변경을 담은 커밋 |

## 10. 재현

```bash
# Windows 또는 WSL, verify/ 에서
cargo build --release -p smaug-t-tests --features rust-impl
target/release/smaugt-verify check --baseline ../baseline/smaug-t --target rust --acc-max 30000
cargo test --release --features rust-impl            # T1·T3·T4·T5, D-1 예외 표, T8 시험, 변이용 빠른 비교
target/release/smaugt-verify diff --a c --b rust --seconds 3600 --seed 20261209
target/release/smaugt-verify stack                   # WSL. 기본 --path direct (R-5), 1차 방식은 --path adapter
target/release/smaugt-verify bench --iters 500 --rounds 5
bash scripts/rust-cov.sh                             # WSL, nightly. Rust 커버리지
# WSL, verify/fuzz/ 에서 (nightly)
cargo +nightly fuzz run kem_dec -- -max_total_time=3600 -print_funcs=0
```

- 변이 시험은 WSL에서 저장소 사본을 만들어 돌렸다. `verify/` 두 크레이트를 최상위 워크스페이스 members에 넣었다 (`crates/`를 건드리지 않기 위해).
- 시험은 크레이트 자체 시험과 `smaug-t-tests`(`mutation_quick.rs`, `static_api.rs`).

## 산출물

- [x] `verify/smaug-t-tests/src/target_rust.rs`: Rust 어댑터 (함수 80개, ADR-0009 R-3)
- [x] `verify/fuzz/`: cargo-fuzz 대상 4개 (C와 Rust 차등)
- [x] `verify/smaug-t-tests/tests/static_api.rs`, `mutation_quick.rs`, `src/fuzzing.rs`, `smaugt-verify bench`·`stack`
- [x] `verify/smaug-t-tests/src/stack_direct.rs`: R-5 직접 경로 스택 측정 (2차)
- [x] `verify/scripts/rust-cov.sh`: Rust 커버리지 (2차)
- [x] 이 증명서 (2차)
- [x] 메인 창 승인과 태그 (E-5, 2026-12-09)

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| T1~T5 차이 0 | 예 | 2절 |
| T6 panic 0 | 예 | 2절, 4절 |
| T7 차이 0 | 예 | 4절 |
| T8 검토 | 예 | 6절 |
| 강도 기준 (커버리지, 변이, 퍼징 최소 1시간) | 예 | 5절 |
| 성능 (+10% 이내) | 예 | 8절 |
| 스택 (2 × max(C, 16 KiB)) | 예 | 7절 |
| 원본과 다른 점 정리 | 예 | 3절 |
| baseline 변경 없음 | 예 | `gen.sh --verify` |
| 메인 창 승인 | 예 (2026-12-09) | 9.3절 E-5 |

## 추가 기록: 퍼징 24시간 (2026-12-10, E-2)

**결론: 4개 대상 × 24시간, 모두 246,298,869회, 충돌·시간 초과·OOM·누수 0.** 승인된 본문은 바꾸지 않았다. 수치는 메인 창이 노트북 로그에서 SSH로 읽어 전해 준 것이다.

| 대상 | 실행 수 (exec/s) | cov / ft | 말뭉치 (파일) | 최대 RSS |
|---|---|---|---|---|
| `kem_dec` | 37,844,738 (438) | 2484 / 4038 | 25 (30) | 403 MB |
| `kem_enc` | 20,127,063 (232) | 2180 / 4642 | 17 (18) | 459 MB |
| `keygen` | 23,677,659 (274) | 2754 / 5421 | 22 (36) | 426 MB |
| `unpack` | 164,649,409 (1905) | 1470 / 1879 | 55 (58) | 448 MB |

- 기간: 2026-12-09 22:58:35 KST ~ 2026-12-10 22:58 KST. 4개 대상을 함께 돌렸고 대상마다 `-max_total_time=86400`이다. 모두 86,401초 뒤 종료 코드 0으로 끝났다.
- 환경: 집 Linux 노트북 (Ubuntu 24.04, 4코어, 15 GB), rustc 1.102.0-nightly (3839a756d 2026-12-08), cargo-fuzz 0.13.2 (libFuzzer), release 프로필.
- 코드: 커밋 5b0f3fc. smaug-t 0.1.0 크레이트 코드는 공개본 (vcs 4ccdf2d)과 같다. 대상은 `verify/fuzz`.
- `artifacts/` 4곳 모두 비어 있다.
- 커버리지는 일찍 멈췄다. 시작 (INITED) 대 끝 (DONE)의 cov: 2484/2484, 2178/2180, 2754/2754, 1469/1470. 24시간 동안 새로 닿은 곳이 거의 없었으므로, 이 대상들로 더 오래 돌려도 얻을 것은 적다.
- 4절의 1시간 결과와 cov 수는 환경 (WSL 대 노트북, 툴체인)이 달라 직접 비교하지 않는다.
