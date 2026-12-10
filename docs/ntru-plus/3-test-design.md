# NTRU+ Stage 3: Test Design

- 작성: 2026-12-10 (검증 창)
- 상태: 승인 (ADR-0016, 태그: ntru-plus/stage-3). 2026-12-10
- 입력: `3-test-requirements.md`, `2-conversion-design.md`, `1-analysis-report.md`, `common-design.md`, ADR-0014, ADR-0015
- 기준: `ntruplus/ntruplus` `main` `0c64867`의 `Reference_Implementation` (ADR-0014)

## 설명

Rust 구현과 C 참조 코드가 "같다"는 것을 확인할 시험 T1~T8을 정하고, 기대 결과를 C를 실행해 만들어 `baseline/ntru-plus/`에 잠근다. 구현 전에 끝낸다. 구조는 SMAUG-T(`docs/smaug-t/3-test-design.md`)와 같고, 다른 점만 자세히 적는다.

## 1. 결론

- **기대 결과를 모두 만들고 잠갔다.** 3개 파라미터, 함수 34개(파라미터별 29~34개), 사례 157,676건(T2~T5)과 KAT 300건. 기대값은 전부 C 실행 결과다 (`baseline/ntru-plus/gen.sh`). 파일 256개, 8.1 MB, `SHA256SUMS`로 잠금.
- **공식 KAT 3개 파라미터 재현.** 결정적 경로, 64 B 시드 경로, RNG 재생 경로, 역캡슐화, API 규칙(공개키·확장 비밀키 검사)까지 count마다 9가지를 확인한다. 1152는 100건 중 61건이 키 생성에서 f나 g를 다시 뽑는다. 재생 RNG로 이 재시도까지 맞춘다.
- **ePrint 2023/1188 벡터를 만들었다.** 재암호화 비교는 통과하고 SOTP 이진 검사만 거부하는 암호문을 파라미터마다 32개. C는 모두 거부한다. 이진 검사를 빠뜨린 구현은 이 벡터에서 실패한다.
- **C 자체 검사 통과:** baseline 157,676건과 ACC 30,000회를 gcc −O0/−O2, clang −O3, ASan+UBSan으로 다시 돌려 모두 차이 0. **UB 보고 0건** (D-1 범위가 실제로 UB 없음). 원본 커버리지 줄 95.9%, 분기 93.8% (8절).
- **Rust 연결은 아직 안 된다.** `crates/ntru-plus`가 없어서 `rust-impl` 기능은 `compile_error!`로 실패한다 (요구사항 12절). 연결 방법은 9절.
- **결정 (ADR-0016):** D-1 UB 없는 전체 입력 범위, D-2 `KeyInit` 재유도는 C 부품 조합, D-3 CTR_DRBG 없이 KAT 난수 재생, D-4 `hazmat` 필수는 다항식 단위와 KEM. 기대 결과 예외 표는 두지 않는다.

## 2. "같다"의 정의

1. **함수 단위:** 같은 정규 형식 입력(5.1절)에 대해 출력 바이트가 모두 같다. 반환값(0/1)도 출력의 일부다.
2. **C가 실패를 돌려주는 경로** (`poly_frombytes`, `baseinv`, `poly_baseinv`, `genf/geng_derand`, 키 생성·캡슐화의 비정규 입력): 반환값 1만 비교하고 출력은 비교하지 않는다 (`ret_then`). C가 실패하면서도 출력을 정해 두는 함수(`poly_sotp_decode`는 메시지를 0으로, `crypto_kem_dec`는 공유키를 0으로)는 출력도 비교한다.
3. **입력 범위:** C에 UB가 없는 범위만 기준이다 (ADR-0016 D-1). 범위 밖 입력을 받은 실행기는 `BadInput`을 돌려준다.
4. **API 규칙:** ADR-0015로 Rust API가 C보다 엄격한 곳(`TryKeyInit` 공개키 검사, `from_expanded_bytes` 검사, `TryDecapsulate`, `KeyInit` 재유도)은 C 부품을 조합한 규칙 함수(`ek_from_bytes`, `dk_from_expanded`, `kem_dec_api`, `kem_keypair_seed`)로 기준값을 만든다. Rust 어댑터는 API의 `Err`를 같은 함수의 C 실패 출력으로 옮긴다. 그래서 SMAUG-T와 달리 기대 결과 예외 표가 없다.
5. 상수 시간과 소거는 "같다"에 넣지 않는다 (ct-study와 T8 검토).

## 3. 구성과 실행

| 경로 | 내용 |
|---|---|
| `verify/ntru-plus-ref/` | C 참조 코드를 `cc`로 3개 파라미터 빌드, FFI. `publish = false`, `unsafe`는 여기만 |
| `verify/ntru-plus-ref/csrc/` | shim. 원본 `.c`를 고치지 않고 `#include`해 static 함수까지 함수 표(`ntrup_ref_vtable`)로 낸다 |
| `verify/ntru-plus-tests/` | 실행기 `ntrup-verify`(gen, check, diff, catalog)와 `cargo test` |
| `verify/scripts/ntru-plus-c-check.sh` | C를 gcc −O0/−O2, clang −O3, ASan+UBSan, gcov로 다시 빌드해 baseline과 비교 |
| `baseline/ntru-plus/` | 기대 결과와 `SHA256SUMS`, 생성 스크립트 `gen.sh` |

### 3.1 C 빌드 (ntru-plus-ref)

- C 원본에는 이름공간이 없다. 파라미터마다 `shim_param.c` 하나가 `#define`으로 모든 외부 심볼을 `ntrup<n>_…`로 바꾼 뒤 `kem.c`, `poly.c`, `symmetric.c`를 `#include`한다. `-DNTRUP_P=<n>`과 포함 경로(`NTRU+<n>/`)만 다르다.
- 파라미터 무관: `fips202.c`(세 파라미터가 같은 파일), KAT DRBG `kat/rng.c`, `kat/aes.c`, 주입판 `randombytes`(`shim_common.c`)는 한 번만.
- `randombytes`는 주입 버퍼에서 읽는다. 버퍼가 바닥나면 0을 주고 표시를 남긴다 (C `randombytes`는 실패하지 않는다).
- 조합 함수 (C에 없는 규칙, ADR-0016 D-2):
  - `keypair_seed(seed64)`: f나 g가 가역이 아니면 그 32 B를 `SHAKE256(0xFF ‖ coins)[..32]`로 바꿔 다시 (C `shake256`, `genf_derand`, `geng_derand`). 1만 번 넘으면 중단.
  - `dk_from_expanded(sk)`: f̂, ĥ⁻¹의 정규 인코딩, ĥ⁻¹ 가역, `F(Encode(h)) == sk의 F(pk)`. 통과하면 pk = Encode(h).
- 빌드 조건은 환경 변수로 바꾼다: `NTRUP_REF_DIR`, `NTRUP_REF_CC`, `NTRUP_REF_CFLAGS`. 링크 옵션은 `RUSTFLAGS`로 준다. 참조 코드는 작업 트리에서 위로 올라가며 `reference/ntru-plus/git-main/Reference_Implementation`을 찾는다 (gitignore, 저장소에 넣지 않음).

### 3.2 실행

```bash
# WSL. target 폴더는 WSL 홈에 둔다
export CARGO_TARGET_DIR=$HOME/kpqc-target/verify-ntru
baseline/ntru-plus/gen.sh --verify                        # 잠금 확인 (시험 전후)
cd verify && cargo test --release -p ntru-plus-tests      # T1, T3~T5 (빠름)
ntrup-verify check --baseline ../baseline/ntru-plus --target c|rust [--suite T2] [--param 1152] [--acc-max 30000]
ntrup-verify diff --a c --b rust --seconds 3600           # T7
scripts/ntru-plus-c-check.sh matrix | sanitize | coverage # C 쪽 T6, 강도
```

## 4. 시험별 설계

### T1 공식 KAT

| 항목 | 내용 |
|---|---|
| 입력 | `kat/NTRU+<n>/PQCkemKAT_<sk>.rsp` 각 100건 (기준 코드의 `KAT/`에서 복사. 해시는 1단계 보고서의 최종판 KAT와 같음: 768 `22c72039…`) |
| 생성 | 각 count의 seed(48 B)로 KAT DRBG를 초기화하고, `crypto_kem_keypair`·`crypto_kem_enc`와 같은 순서로 뽑는다: f용 32 B를 f가 가역일 때까지, g용 32 B를 g가 가역일 때까지, 그다음 m(n/8 B). 모두 `kat-inputs-<n>.txt`에 적는다 (ADR-0016 D-3). 대상 구현은 DRBG가 필요 없다 |
| 기대 결과 출처 | 공식 파일 |
| 비교 (count마다 9가지) | `kem_keypair_derand(마지막 f 32 B, 마지막 g 32 B)` = pk ‖ sk, `kem_keypair_seed(같은 64 B)` = pk ‖ sk, `kem_keypair_rng(뽑은 바이트 전부)` = pk ‖ sk ‖ 시드 ‖ 뽑은 바이트 수, `kem_enc_derand(pk, m)` = ct ‖ ss, `kem_enc_rng`, `kem_dec`, `kem_dec_api`, `dk_from_expanded(sk)` = pk, `ek_from_bytes(pk)` = pk |
| 판정 | 3 × 100건 모두 같음. 재시도 count 수: 768 0, 864 0, 1152 61 |

`kem_keypair_rng`가 Rust `Generate`(재생 RNG)에 해당한다. 뽑은 바이트 수까지 같아야 하므로 F-4(난수 순서는 semver로 지킴)를 시험한다.

### T2 함수 단위 무작위 벡터

| 항목 | 내용 |
|---|---|
| 대상 | 부록 A의 34개 (B·C 등급 + 해시 확인 + API 규칙) |
| 수 | 함수당 1,000건. `barrett_reduce`, `fqinv`는 i16 전체 65,536값을 256건에 나눠 전수 |
| 생성 | 시드 = 라벨 `"T2/<n>/<함수>"`의 FNV-1a 64 → xoshiro256** (5.2절). 사례 i가 짝수면 실제와 비슷한 분포(계수는 [0, q) 또는 {−1, 0, 1}, 키·암호문은 올바른 값), 홀수면 함수의 UB 없는 범위 전체 균등 (ADR-0016 D-1: 대부분 i16 전체, `basemul`류 \|x\| ≤ 2¹⁴, `poly_tobytes` [−q, 32767]) |
| 키·암호문 인자 | 올바른 값은 빌더 구현으로 만든다 (기준 생성 때 빌더는 C). 홀수 사례는 깨진 비밀키(6종), 임의 암호문, 한 비트 뒤집은 암호문을 섞는다 |
| 기대 결과 출처 | C 실행 |
| 비교 | 사례마다 출력 SHA-256 앞 8바이트, 파일 전체 입력·출력 SHA-256 |
| 판정 | 모든 사례 같음. 입력 요약이 baseline과 다르면 생성기나 빌더가 바뀐 것으로 실패 |

파라미터 무관 함수(`shake256`, 스칼라 함수 6개)는 768에서만 만든다. 그래서 768은 34개, 864·1152는 29개다.

### T3 경계·극단값

인자 하나를 경계 패턴으로 바꾸고 나머지 인자는 고정 시드의 전형값으로 둔다 (`inputs.rs` `boundary`). 파라미터별 1,757~1,903건.

| 인자 종류 | 패턴 (요구사항 5절) |
|---|---|
| 바이트열 (coins, m, buf, pk, ct, sk) | 모두 00, 모두 FF, 00FF·FF00 번갈아, 마지막만 다름(…00 01, …FF FE), 한 바이트만 01 (여러 위치) |
| 다항식·블록 계수 | 상수 0, ±1, ±2, 3, q−1, −(q−1), ±q, q+1, ±(q∓1)/2, ±2q, ±3q, 4095, 2¹⁴−1, ±2¹⁴, −2¹⁴−1, 2¹⁵−1, −2¹⁵, −2¹⁵+1 중 함수의 범위 안의 것. 0과 번갈아, 극값 번갈아, 한 계수만 |
| 범위 쓸기 (`poly_tobytes`, `poly_add/sub/triple/crepmod3`) | 범위 전체를 다항식 여러 개에 나눠 차례로 |
| 12비트 인코딩 | 4095, q, q−1이 짝·홀 계수 위치(바이트 경계)에 |
| SOTP | 메시지 모두 0/FF, 버퍼 모두 0/FF |
| 해시 길이 | 0, 1, 31~33, 135~137, 271~273, 600 (SHAKE256 rate 136 경계) |
| 스칼라 | `montgomery_reduce` ±MONT_MAX 근처, `fqmul` 극값 쌍 |

### T4 형식이 틀린 입력

| 묶음 | 입력 | 기대 결과 |
|---|---|---|
| `ek_from_bytes-bad-pk`, `kem_enc_derand-bad-pk` | 계수 하나가 q 또는 4095 (위치 0, 1, n/2, n−1), 전부 q, 전부 q−1, 전부 FF, 전부 0, 임의 16개 | C 출력 (BUG-NTRU-001 검사: 비정규면 실패) |
| `kem_dec-bad-ct` | 올바른 sk + 계수 하나가 q·4095인 암호문, 전부 0, FF, q−1, 임의 16개 | C 출력 (실패면 공유키 0) |
| `kem_dec-bad-sk`, `kem_dec_api-bad-sk`, `dk_from_expanded-bad-sk` | 확장 비밀키 33종: 깨는 방법 6종 × 2 (F(pk) 비트, ĥ⁻¹ 비정규, f̂ 비정규, ĥ⁻¹ 블록 0, f̂ 0, 다른 ĥ⁻¹), 계수 하나를 q·4095로, ĥ⁻¹ 0, F(pk) 첫·끝 비트, 다른 키의 ĥ⁻¹·f̂·F(pk), 전부 0, 전부 FF, 임의 8개 | `kem_dec`: C 출력. `kem_dec_api`, `dk_from_expanded`: 규칙 함수 출력 |
| `poly_frombytes-noncanonical` | 계수 하나가 q (모든 위치), 첫 두 계수에 12비트 값 4,096개 전부 | C 출력 |

**생성 때 확인한 것:** 확장 비밀키 33종 중 32종을 `from_expanded_bytes` 규칙이 거부한다. 거부되는 32종 모두에서 C `crypto_kem_dec`도 실패한다 (출력이 같다). 즉 규칙 검사를 넣어도 관찰되는 결과는 C와 같다.

**길이가 틀린 입력:** 벡터가 아니라 Rust 쪽 검토로 확인한다 (T8). 타입(`hybrid-array`)으로 막히는지, 슬라이스 경로는 길이마다 `Err`인지. 구현 API가 정해진 뒤 추가한다.

### T5 예외 경로와 ML-KEM식 시험

| 묶음 | 입력 | 판정 |
|---|---|---|
| `kem_dec-bitflip` | 올바른 암호문의 모든 비트를 하나씩 (768 9,216 / 864 10,368 / 1152 13,824건) | C 출력과 같음. 생성 때 확인: **전부 실패(공유키 0)** |
| `kem_dec-reenc` | 원래 암호문, 첫·마지막 바이트 전체 반전, 첫 바이트 bit0, 마지막 바이트 bit7 | C 출력 |
| `poly_sotp_decode-nonbinary` | 올바른 SOTP 부호 4개에서 계수 하나(위치 0, 1, 7, 8, n/2, n−1)의 t2를 2 또는 −1로, 전부 2로 | C 출력 (반환값 1, 메시지 0) |
| `kem_dec-sotp-malleable` | **ePrint 2023/1188 벡터** 32개: c′ = c + NTT(δ·xʲ). m0ⱼ = −1이고 u2 비트가 1이면 δ = +2, m0ⱼ = +1이고 비트가 0이면 δ = −2 | C 출력. 생성 때 단언: m0′가 j에서만 δ만큼 다름, 재암호화 값 r이 같음, `& 1` 디코더 모형은 원래 m을 되찾음, C `poly_sotp_decode`와 `crypto_kem_dec`는 거부 |
| `genf_derand-noninv`, `geng_derand-noninv`, `poly_baseinv-noninv` | 가역인 시드 1개 + 가역이 아닌 시드 4개씩 (C로 찾음) | C 출력 |
| `kem_keypair_derand-noninv` | 가역·가역, 비가역 f, 비가역 g | C 출력 (실패면 반환값 1) |
| `kem_keypair_rng-retry` | 재시도 없음, f 1번, g 1번, f·g 4번씩 | pk ‖ sk ‖ 시드 ‖ 뽑은 바이트 수 |
| `kem_keypair_seed-rederive` | 가역·가역, 비가역 f, 비가역 g, 둘 다, f를 두 번 재유도해야 하는 시드 (1152만 2개) | 조합 함수 출력 (ADR-0016 D-2) |
| `ACC/<n>.txt` 누적 벡터 | 고정 시드로 64 B 시드 키 생성 → 캡슐화 → 역캡슐화(같은지 확인) → 임의 암호문·한 비트 뒤집은 암호문 역캡슐화를 반복. 출력을 SHA-256에 흡수 | 100, 1,000, 30,000회의 해시가 같음 |

**가역이 아닌 시드:** 768은 13만 8천 번에서 f·g 4개씩, 1152는 26번에서 4개씩 (재유도를 두 번 해야 하는 f 2개 포함). **864는 300만 번 찾아 하나도 없다.** 2단계의 실측(2만 개 중 0)과 맞는다. 그래서 864의 비가역 묶음에는 가역 사례만 있다. 864의 재시도·재유도 경로는 같은 코드인 768, 1152로 확인한다.

### T6 메모리 안전과 중단

| 대상 | 방법 | 판정 |
|---|---|---|
| C | T1~T5, ACC 1,000회를 clang −O1 + ASan + UBSan(`-fno-sanitize-recover`)로 (`ntru-plus-c-check.sh sanitize`). ADR-0016 D-1 범위가 실제로 UB가 없는지 확인한다 | 보고 없음 |
| C (참고) | 같은 입력을 정수 변환 검사로 | 기록만. Rust에서 `wrapping_*`가 필요한 곳의 목록 |
| C | gcc −O0, gcc −O2, clang −O3로 baseline 전체 (`matrix`) | 차이 없음 |
| Rust | 같은 입력을 debug(정수 넘침 검사 켬)와 release로. 실행기가 panic을 잡아 센다 (`call_guarded`) | panic 0 |
| Rust 퍼징 | 공개 API(`from_expanded_bytes`, 공개키 불러오기, 캡슐화, 역캡슐화)와 직렬화 | T7과 같이 |
| 스택 | 1152 키 생성·역캡슐화의 최대 스택 | 기록만 (5단계) |

### T7 차등 퍼징

- `ntrup-verify diff --a c --b rust --seconds S`: 함수와 파라미터를 고르고, 새 시드(`"T7/<n>/<함수>/<seed>"`)로 T2 생성기를 돌려 두 구현을 비교한다. 다르면 입력을 남긴다.
- 커버리지 유도 퍼징(cargo-fuzz)은 SMAUG-T와 같이 nightly로 한다 (ADR-0008 D-5). 대상은 공개 API 4개 + 직렬화.
- 판정: 차이 0건.

### T8 정적 검사 (5단계 검토 목록)

| 항목 | 확인 방법 |
|---|---|
| `unsafe` 0 | `#![forbid(unsafe_code)]`, `grep -r unsafe crates/ntru-plus` |
| 비밀값 타입 | `DecapsulationKey`, `ExpandedDecapsulationKey`, 시드, 공유키가 `ZeroizeOnDrop`. `Debug`에 비밀 바이트 없음 |
| 첨자 | panic 가능 지점 목록 (검토 때만 clippy `indexing_slicing`) |
| 비밀값 분기·첨자 | 공통설계서 6.1. 예외: 키 생성의 가역 판정 반복 (2단계 2.1). `baseinv`의 조기 반환을 쓰지 않는지 |
| 역캡슐화 실패 | 실패 비트를 모으고 함수 마지막에서만 `Ok`/`Err`를 고르는지 (ADR-0015) |
| SOTP 이진 검사 | `poly_sotp_decode`의 t2 ∈ {0, 1} 검사가 있는지 (T5 malleable이 행동으로도 확인) |
| 소거 | C의 소거 지점과 Rust의 `zeroize` 지점 대조표 |
| 의존성 | `cargo tree -e normal`이 공통설계서 4절과 같음 |
| 정수 연산 | 8절 정수 변환 보고 위치가 Rust에서 `wrapping_*`인지 |

## 5. 입력 생성과 형식

### 5.1 정규 형식 (`codec.rs`)

- 다항식: 계수 n개, i16 리틀 엔디언. 블록: 계수 d개. C `poly`와 같은 값.
- 반환값: u8 1바이트 (0 성공, 1 실패). 실패 시 출력이 없는 함수는 `ret ‖ (성공이면 출력)`.
- i32 배열, u32: 리틀 엔디언. 가변 길이 바이트: u16 길이 + 바이트.
- 키·암호문: 명세의 바이트 형식 그대로. 확장 비밀키 = Encode(f̂) ‖ Encode(ĥ⁻¹) ‖ F(pk).
- `Stream`(RNG 재생): 512 B. 어댑터는 이 바이트를 앞에서부터 돌려주는 RNG를 만든다.
- 함수별 인자와 출력: 부록 A, `catalog.rs`.

### 5.2 고정 시드

- 생성기: xoshiro256** (SplitMix64로 채움), 시드는 라벨의 FNV-1a 64비트. SMAUG-T와 같은 코드 (`rng.rs`).
- 라벨: `T2/<n>/<함수>`, `T3/<n>/<함수>/base`, `T4/<n>`, `T5/<n>`, `ACC/<n>`, `NONINV/<n>`, `T7/<n>/<함수>/<seed>`.
- 암호용 난수가 아니다. 재현만 목적이다.

### 5.3 baseline 파일

- `baseline/ntru-plus/<시험>/<n>/<묶음>.txt`. SMAUG-T와 같은 형식이고 `mode` 대신 `param`이다.
- 입력과 출력을 hex로 적어 32 KiB 이하면 full, 넘으면 digest(출력 SHA-256 앞 8바이트, 입력은 생성기가 다시 만듦).

## 6. 강도 측정

| 지표 | 목표 | 측정 방법 | 현재 |
|---|---|---|---|
| 원본 커버리지 줄/분기 | 90% / 80% | `ntru-plus-c-check.sh coverage`: gcc −O0 `--coverage`로 T1~T5와 ACC 1,000회, `gcov -b`. 파라미터마다 `poly.c`가 다르므로 원본 상대 경로별로 모은다 (`gcov-summary.py <폴더> Reference_Implementation/`) | 8절 |
| 변이 점수 (Rust) | 80% | 5단계. `cargo mutants -p ntru-plus`에 `ntru-plus-tests` baseline 시험을 시험 명령으로 | 구현 후 |
| 퍼징 시간 | 대상별 CPU 24시간 (v0.1 전 최소 1시간) | T7, cargo-fuzz | 구현 후 |
| 차이 | 0건 | T1~T7 | C 자체 0건 |

## 7. ML-KEM 공개 시험 자료 조사

출처는 SMAUG-T 조사와 같다 (NIST ACVP ML-KEM, C2SP CCTV `ML-KEM/`, Wycheproof; `docs/smaug-t/3-test-design.md` 7절). NTRU+에 대한 판단만 새로 했다.

| 자료 | 항목 | NTRU+ 해당 | 판단과 조치 |
|---|---|---|---|
| ACVP | keyGen AFT | 예 | T1, T2 `kem_keypair_derand`, `kem_keypair_seed` |
| ACVP | encapsulation AFT | 예 | T1, T2 `kem_enc_derand` |
| ACVP | decapsulation VAL (정상, 암호문 변형, 재암호화 불일치) | 예 | T5 `kem_dec-bitflip`(모든 비트), `kem_dec-reenc`, T2 홀수 사례 |
| ACVP | encapsulationKeyCheck: 계수 ≥ q | **예** | q = 3457이고 12비트 인코딩이라 4096 − 3457개의 비정규 값이 있다. T4 `ek_from_bytes-bad-pk`, `kem_enc_derand-bad-pk`, `poly_frombytes-noncanonical` (BUG-NTRU-001, C `main`이 거부) |
| ACVP | decapsulationKeyCheck: dk 안의 H(ek) 변형 | **예** | 확장 비밀키에 F(pk)가 있다. T4 `dk_from_expanded-bad-sk`의 `fpk-*` 사례 (ADR-0015 검사) |
| CCTV | accumulated | 예 | T5 ACC: 100, 1,000, 30,000회 |
| CCTV | unluckysample (드문 거부 샘플링) | 다른 위치 | NTRU+에는 거부 샘플링이 없다 (`poly_cbd1`은 SHAKE 출력을 그대로 씀). 드문 경로는 다항식이 가역이 아닌 경우다. T5 비가역 묶음과 KAT 1152의 재시도 61건 |
| CCTV | strcmp | 일부 | `kem_dec-bitflip`이 모든 위치를 바꾼다. 비교는 고정 길이 (T8 검토) |
| CCTV | modulus (q 이상 계수를 모든 위치에) | **예** | T4 `poly_frombytes-noncanonical`의 `q@j` (모든 j) |
| CCTV | intermediate | 예 | T2가 함수 단위로 더 촘촘하다 |
| Wycheproof | 시드로 키 생성, 잘못된 공개키 캡슐화, 비밀키 형식 역캡슐화 | 예 | T1/T2, T4. 잘못된 길이는 Rust API 시험 (T8) |
| (NTRU+ 고유) | ePrint 2023/1188: SOTP 이진 검사가 없는 구현에 대한 CCA 공격 | 예 | T5 `kem_dec-sotp-malleable`, `poly_sotp_decode-nonbinary` |

## 8. C 자체 검사 결과

WSL2, gcc 15.2, clang 21.1. 대상은 baseline 전체(T1~T5)와 ACC 1,000회. 기록은 메인 체크아웃 `reference/build/verify-ntru-plus/` (gitignore).

| 검사 | 설정 | 결과 |
|---|---|---|
| 생성 직후 재실행 | 기본 (cc 크레이트 기본 설정), ACC 30,000회 | 통과 157,676, 실패 0, ACC 3개 파라미터 일치 |
| `cargo test` | T1, T3~T5, `t5_malleable_rejected` | 5개 통과 |
| 컴파일러 행렬 | gcc −O0, gcc −O2, clang −O3 | 셋 다 통과 157,676, 실패 0 |
| 메모리·UB | clang −O1 + ASan + UBSan, `-fno-sanitize-recover=undefined` | 통과 157,676. **보고 0건** |
| 정수 변환 (참고) | `implicit-integer-truncation`, `sign-change`, `shift`, `signed/unsigned-integer-overflow` | 통과. 고유 위치 파라미터당 18~19곳. 분류는 10.1절 |
| C 대 C 차등 | `diff --seconds 5` | 124,420건, 차이 0 |
| `rust-impl` | `cargo build --features rust-impl` | `compile_error!`로 실패 (의도대로) |
| 커버리지 | gcc −O0 `--coverage` | 아래 표 |

커버리지 (원본 상대 경로별. 파라미터마다 `poly.c`, `kem.c`가 따로 컴파일된다):

**줄 95.9% (1,347/1,404), 분기 93.8% (300/320). 목표(90%/80%) 달성.**

| 파일 | 줄 | 분기 |
|---|---|---|
| `NTRU+{768,864,1152}/poly.c`, `symmetric.c`, `util.h` | 100% | 100% |
| `NTRU+768/kem.c`, `NTRU+1152/kem.c` | 100% | 100% |
| `NTRU+864/kem.c` | 108/108 | 18/20 (90.0%) |
| `NTRU+768/fips202/fips202.c` (세 파라미터 공용) | 283/340 (83.2%) | 26/44 (59.1%) |

실행 안 된 곳 (이유 있음):

- `NTRU+864/kem.c`의 분기 2개: 키 생성에서 f, g가 가역이 아닐 때 다시 뽑는 분기. 864는 가역이 아닌 시드를 300만 번에서 찾지 못했다 (T5). 같은 코드가 768, 1152에서는 실행된다.
- `fips202.c` 419~549, 582~584: 증분 SHAKE256(`shake256_inc_*`)과 `shake256_ctx_clone`. NTRU+ KEM은 쓰지 않는다.

## 9. Rust 구현 연결 방법

1. 구현 창이 `crates/ntru-plus`에 `hazmat` 기능을 만든 뒤, 검증 창이 `verify/ntru-plus-tests/Cargo.toml`의 `ntru-plus` 의존성 주석을 풀고 `rust-impl = ["dep:ntru-plus"]`로 바꾸고, `lib.rs`의 `compile_error!`를 `target_rust` 모듈로 바꾼다.
2. `src/target_rust.rs`를 검증 창이 쓴다 (SMAUG-T ADR-0009 R-3과 같음). 함수 이름 대응은 구현 창이 `docs/ntru-plus/`에 남긴 기록만 본다. 입출력 형식은 `target_c.rs`와 같다. 노출되지 않은 선택 함수는 `Unsupported` → SKIP.
3. 대응 규칙:
   - `Result::Err`/`None` → C의 실패 출력 (반환값 1, 함수가 정한 0 출력).
   - `kem_dec_api` = `TryDecapsulate` (`Err` → 1 ‖ 0³²), `kem_dec` = `hazmat::decapsulate_c`.
   - `kem_keypair_seed` = `KeyInit::new(seed)` + 내보내기. `kem_keypair_rng` = `Generate`에 재생 RNG(입력 512 B를 앞에서부터 돌려주고 뽑은 수를 셈). 시드는 `KeyExport`로.
   - `ek_from_bytes` = `TryKeyInit` → 내보내기. `dk_from_expanded` = `from_expanded_bytes` → 공개키.
4. 실행: `cargo test --release --features rust-impl` (C와 같이). C 없이도 된다: `--no-default-features --features rust-impl`. 이때 올바른 키·암호문은 Rust가 만들어 입력 요약으로 검사된다.
5. 이 파일들은 검증 창이 관리한다. 구현 창은 읽기만 한다 (ADR-0006).

## 10. 메인 창에 올릴 목록

### 10.1 UB 분류 후보

**정의되지 않은 동작은 찾지 못했다** (ASan·UBSan 보고 0, 8절). 1단계 분석에서 정한 UB 조건 밖에서만 입력을 만들었다 (ADR-0016 D-1).

정수 변환 검사(정의된 동작이지만 값이 바뀜)는 아래 위치에서 보고가 나왔다 (줄 번호는 `NTRU+768`. 864·1152의 `poly.c`는 같은 코드가 4~12줄 아래). Rust debug 빌드가 panic하지 않으려면 이 위치를 `wrapping_*` 또는 명시적 `as` 변환으로 옮겨야 한다.

| 분류 | 위치 | 내용 | Rust 대응 |
|---|---|---|---|
| U-1 구현 정의 변환 (i32 → i16) | `poly.c` 83 `montgomery_reduce`, 290 `poly_ntt`, 357·358 `poly_invntt`, 577 `poly_add`, 594 `poly_sub`, 609 `poly_triple` | 합·차·곱이 i16 범위를 넘은 값을 `int16_t`로 되담음 (넓은 입력 범위 사례에서만) | `wrapping_add`/`wrapping_sub`/`wrapping_mul`, `as i16` |
| U-2 바이트 자름 | `poly.c` 125~127 `poly_tobytes` | 계수를 `uint8_t`로 자름 (의도) | `as u8` |
| U-3 부호 없는 넘침 (의도된 마스크) | `poly.c` 156·157 `poly_frombytes`, 258·260 `poly_sotp_decode`, 247 (i32 → u16), `util.h` 32 `u8_verify` | 비정규·실패 판정을 마스크로 만드는 상수 시간 기법 | `wrapping_sub`, `wrapping_neg` |
| U-4 반복 종료 | `util.h` 49·67 `u8_clear`, `i16_clear` | `while (n-- > 0)`의 마지막 감소 | 해당 없음 (`zeroize`) |

UB 조건 (시험하지 않은 범위):

| 위치 | 조건 | 처리 |
|---|---|---|
| `poly.c` `basemul`, `baseinv` | int16 곱 int32 합이 넘칠 수 있는 \|x\| > 2¹⁴ | 시험하지 않음. 정상 경로의 입력은 \|x\| < q |
| `poly.c` `poly_tobytes` | 계수 < −q이면 `t << 4`가 음수 시프트 | 시험하지 않음. 정상 경로의 입력은 [0, q) |
| `poly.c` `montgomery_reduce` | \|a\| > MONT_MAX | 시험하지 않음 |

### 10.2 원본 버그·불일치 후보

새로 찾은 것은 없다. BUG-NTRU-001(비정규 공개키, `main`에서 고쳐짐)은 T4가 C `main`의 거부 동작으로 확인한다.

### 10.3 `hazmat` 노출 요청 (H)

이름은 Rust식으로 바꿔도 된다. 대응을 `docs/ntru-plus/`에 적어 주면 검증 창이 어댑터에 넣는다 (ADR-0016 D-4).

| 번호 | 요청 | 필수 | 이유 |
|---|---|---|---|
| H-1 | 다항식 함수: `poly_tobytes`, `poly_frombytes`(실패 반환), `poly_cbd1`, `poly_sotp_encode`, `poly_sotp_decode`(실패 반환), `poly_ntt`, `poly_invntt`, `poly_basemul`, `poly_baseinv`(실패 반환), `poly_add`, `poly_sub`, `poly_triple`, `poly_crepmod3`. 계수 i16, C와 같은 범위에서 같은 비트 결과 | 예 | T2~T5 함수 단위 |
| H-2 | 해시 `hash_f`, `hash_g`, `hash_h` | 예 | 해시 대체 확인 |
| H-3 | `keypair_derand(coins_f, coins_g)`, `encapsulate_derand(ek, m)`, `decapsulate_c(sk, ct)` (2단계 2절) | 예 | T1, T4, T5, ACC |
| H-4 | `KeyInit`, `Generate`(RNG에서 뽑는 순서와 크기가 C와 같음), `TryKeyInit`, `from_expanded_bytes`, `TryDecapsulate` | 예 (공개 API) | T1, T4, T5 |
| H-5 | 스칼라·블록: `barrett_reduce`, `montgomery_reduce`, `fqmul`, `fqinv`, `basemul`, `baseinv` | 아니오 | 있으면 경계 시험이 더 촘촘해진다 |
| H-6 | `genf_derand`, `geng_derand` (f 또는 g와 그 역원, 실패 반환) | 아니오 | 비가역 경로를 함수 단위로. 없으면 `keypair_derand`로 확인 |
| H-7 | SHAKE256 원형 | 아니오 | 대체 라이브러리 확인 |

### 10.4 결정 요청과 결과

ADR-0016에 기록 (D-1~D-4, Jeff 결정 2026-12-10).

## 부록 A. 함수 목록

`ntrup-verify catalog`의 출력. 입력의 `Poly(Reduced, Full)`은 (짝수 사례 분포, 홀수 사례 범위)다.

| 함수 | C 파일 | 등급 | hazmat | 파라미터 | 입력 | 출력 | T2 |
|---|---|---|---|---|---|---|---|
| `shake256` | fips202.c | D | 선택 | 768 | OutLen(600), VarBytes(600) | outlen B | 1000 |
| `hash_f` | symmetric.c | B | 필수 | 전부 | Bytes(PolyBytes) | 32 B | 1000 |
| `hash_g` | symmetric.c | B | 필수 | 전부 | Bytes(PolyBytes) | n/4 B | 1000 |
| `hash_h` | symmetric.c | B | 필수 | 전부 | Bytes(HashH) | 32 + n/4 B | 1000 |
| `barrett_reduce` | poly.c | B | 선택 | 768 | I16Block | i16 x 256 | 256 (전수) |
| `montgomery_reduce` | poly.c | B | 선택 | 768 | I32s(64) | i16 x 64 | 1000 |
| `fqmul` | poly.c | B | 선택 | 768 | I16Pairs(64) | i16 x 64 | 1000 |
| `fqinv` | poly.c | C | 선택 | 768 | I16Block | i16 x 256 | 256 (전수) |
| `basemul` | poly.c | B | 선택 | 전부 | Block(Reduced, B14) x 2, Zeta | block | 1000 |
| `baseinv` | poly.c | C | 선택 | 전부 | Block(Reduced, B14), Zeta | ret ‖ block | 1000 |
| `poly_tobytes` | poly.c | B | 필수 | 전부 | Poly(Reduced, GeNegQ) | 3n/2 B | 1000 |
| `poly_frombytes` | poly.c | B | 필수 | 전부 | EncPoly | ret ‖ poly | 1000 |
| `poly_cbd1` | poly.c | B | 필수 | 전부 | Bytes(Buf) | poly | 1000 |
| `poly_sotp_encode` | poly.c | B | 필수 | 전부 | Bytes(Msg), Bytes(Buf) | poly | 1000 |
| `poly_sotp_decode` | poly.c | C | 필수 | 전부 | Sotp | ret ‖ msg (실패면 0) | 1000 |
| `poly_ntt` | poly.c | B | 필수 | 전부 | Poly(Reduced, Full) | poly | 1000 |
| `poly_invntt` | poly.c | B | 필수 | 전부 | Poly(Reduced, Full) | poly | 1000 |
| `poly_basemul` | poly.c | B | 필수 | 전부 | Poly(Reduced, B14) x 2 | poly | 1000 |
| `poly_baseinv` | poly.c | C | 필수 | 전부 | Poly(Reduced, B14) | ret ‖ poly | 1000 |
| `poly_add` | poly.c | B | 필수 | 전부 | Poly(Reduced, Full) x 2 | poly | 1000 |
| `poly_sub` | poly.c | B | 필수 | 전부 | Poly(Reduced, Full) x 2 | poly | 1000 |
| `poly_triple` | poly.c | B | 필수 | 전부 | Poly(Ternary, Full) | poly | 1000 |
| `poly_crepmod3` | poly.c | C | 필수 | 전부 | Poly(Reduced, Full) | poly | 1000 |
| `genf_derand` | kem.c | B | 선택 | 전부 | Bytes(32) | ret ‖ f ‖ f⁻¹ | 1000 |
| `geng_derand` | kem.c | B | 선택 | 전부 | Bytes(32) | ret ‖ g ‖ g⁻¹ | 1000 |
| `kem_keypair_derand` | 조합 | B | 필수 | 전부 | Bytes(32) x 2 | ret ‖ pk ‖ sk | 1000 |
| `kem_keypair_seed` | 조합 | B | 필수 | 전부 | Bytes(64) | pk ‖ sk | 1000 |
| `kem_keypair_rng` | kem.c | B | 필수 | 전부 | Stream | pk ‖ sk ‖ 시드(64 B) ‖ u32 뽑은 바이트 수 | 1000 |
| `kem_enc_derand` | kem.c | B | 필수 | 전부 | Pk, Bytes(Msg) | ret ‖ ct ‖ ss | 1000 |
| `kem_enc_rng` | kem.c | B | 필수 | 전부 | Pk, Bytes(Msg) | ret ‖ ct ‖ ss ‖ u32 뽑은 바이트 수 | 1000 |
| `kem_dec` | kem.c | C | 필수 | 전부 | SkCt | ret ‖ ss (실패면 0) | 1000 |
| `ek_from_bytes` | 조합 | B | 필수 | 전부 | Pk | ret ‖ pk | 1000 |
| `dk_from_expanded` | 조합 | B | 필수 | 전부 | Sk | ret ‖ pk | 1000 |
| `kem_dec_api` | 조합 | C | 필수 | 전부 | SkCt | ret ‖ ss (실패면 0) | 1000 |

- 범위: `Full` i16 전체, `GeNegQ` [−q, 32767], `B14` \|x\| ≤ 2¹⁴ (ADR-0016 D-1).
- `verify`, `cmov`(D)는 뺐다. `kem_dec` 시험이 결과를 덮는다.
- 조합 = C 부품으로 만든 API 규칙 (3.1절).

## 산출물

- [x] 이 설계서, `3-test-requirements.md`, ADR-0016
- [x] `verify/ntru-plus-ref/` (C 3개 파라미터 FFI, 조합 함수, KAT DRBG)
- [x] `verify/ntru-plus-tests/` (실행기, `cargo test`. `rust-impl`은 구현 전이라 `compile_error!`)
- [x] `verify/scripts/ntru-plus-c-check.sh` (`gcov-summary.py`에 경로 필터 인자 추가)
- [x] `baseline/ntru-plus/` (KAT, T2~T5, ACC, `SHA256SUMS`, `gen.sh`)

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 시험 T1~T8의 입력·생성·기대 결과 출처·판정이 정해짐 | 예 | 4절 |
| 기대 결과를 C 실행으로 만들고 잠금 | 예 | `baseline/ntru-plus/SHA256SUMS`, `gen.sh` |
| C가 baseline을 다시 만들어 냄 (컴파일러·새니타이저) | 예 | 8절 |
| 공개 자료 조사와 해당 여부 판단 | 예 | 7절 |
| 강도 측정 방법이 정해짐 | 예 | 6절 |
| 결정 사항 기록 | 예 | ADR-0016 |
| Rust 연결 | 아니오 | 구현 전. 9절 |
