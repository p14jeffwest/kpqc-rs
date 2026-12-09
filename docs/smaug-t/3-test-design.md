# SMAUG-T Stage 3: Test Design

- 작성: 2026-12-08 (검증 창)
- 상태: 승인 (ADR-0008, 태그: smaug-t/stage-3). 결정 반영: 2026-12-08
- 입력: `3-test-requirements.md`, `2-conversion-design.md`, `1-analysis-report.md`, `common-design.md`, ADR-0005~0007
- 기준: SMAUG-T v1.2.1 C 참조 코드 (ADR-0005)

## 설명

Rust 구현과 C 참조 코드(v1.2.1)가 "같다"는 것을 확인할 시험 T1~T8을 정하고, 기대 결과를 C를 실행해 만들어 `baseline/smaug-t/`에 잠근다. 구현 전에 끝낸다.

## 1. 결론

- **기대 결과를 모두 만들고 잠갔다.** 4개 모드, 함수 80개(모드별 63~67개), 사례 301,847건. 기대값은 전부 C 실행 결과다 (`baseline/smaug-t/gen.sh`). 파일 586개, 11 MB, `SHA256SUMS`로 잠금.
- **C 자체 검사 통과:** 공식 KAT 4개 모드 재현. baseline 301,847건을 gcc −O0/−O2, clang −O3, ASan+UBSan으로 다시 돌려 모두 차이 0. UB 보고 0건 (8절, 10.1절).
- **Rust 연결은 아직 안 된다.** `crates/smaug-t`가 없어서 `rust-impl` 기능은 컴파일되지 않는다 (요구사항 12절이 허용). 연결 방법은 9절.
- **메인 창 결정 반영 (ADR-0008, 10절):** `11` 패턴은 Rust가 거부(D-1, 실행기 예외 표 `exceptions.rs`에 13건 x 4개 모드), 곱셈 중간값은 지움(D-2), `verify/`는 별도 워크스페이스(D-3), 커버리지 미실행 두 곳은 해당 없음(D-4), 퍼징 도구는 v0.1 전 설치(D-5). baseline은 그대로다.

## 2. "같다"의 정의

방법론 1.8의 "같다"를 이 프로젝트에서는 다음으로 정한다.

1. **함수 단위:** 같은 정규 형식 입력(5.1절)에 대해 출력 바이트가 모두 같다. 반환값(0/−1)도 출력의 일부다.
2. **C가 실패를 돌려주는 경로** (`hwt`, `rej_sample_mod`가 −1, RNG 실패): 반환값만 비교한다. C가 실패 시 출력 버퍼를 쓰지 않거나 일부만 쓰므로, 그 내용은 비교하지 않는다.
3. **누적하는 함수** (`poly_mul_acc`, `vec_vec_mult`, `matrix_vec_mult_*`): C처럼 "기존 값 + 결과"를 비교한다. 기존 값도 입력이다. `compute_c1`, `toom_cook_4way`는 0에서 시작한다 (C의 호출자와 같음).
4. **C에 UB 보고가 있거나 컴파일러마다 결과가 다르면** 그 입력은 기준이 아니다 (요구사항 7절). 10절에 올린다.
5. **Rust의 API가 C보다 엄격해 거부하는 입력** (예: 확장 비밀키 검사)은 메인 창 결정에 따라 기대 결과를 바꾼다. baseline은 C 출력 그대로 두고, 실행기의 예외 표(`verify/smaug-t-tests/src/exceptions.rs`)가 "거부"로 바꾼다. 표는 결정을 따르는 대상(Rust)에만 쓰고 C 시험에는 쓰지 않는다. 표를 바꾸려면 ADR이 있어야 한다 (현재 ADR-0008 D-1 한 항목).
6. 상수 시간과 소거는 "같다"에 넣지 않는다 (ct-study와 T8 검토).

## 3. 구성과 실행

| 경로 | 내용 |
|---|---|
| `verify/smaug-t-ref/` | C 참조 코드를 `cc`로 4개 모드 빌드, FFI. `publish = false`, `unsafe`는 여기만 |
| `verify/smaug-t-ref/csrc/` | shim. 원본 `.c`를 고치지 않고 `#include`해 static 함수까지 함수 표로 낸다 |
| `verify/smaug-t-tests/` | 실행기 `smaugt-verify`(gen, check, diff, catalog)와 `cargo test` |
| `verify/scripts/c-check.sh` | C를 gcc −O0/−O2, clang −O3, ASan+UBSan, gcov로 다시 빌드해 baseline과 비교 |
| `baseline/smaug-t/` | 기대 결과와 `SHA256SUMS`, 생성 스크립트 `gen.sh` |

### 3.1 C 빌드 (smaug-t-ref)

- 모드마다 번역 단위 3개: `shim_mode.c`(원본 13개 `.c`를 한 단위로 포함), `shim_inject_hwt.c`, `shim_inject_s.c`. `-DSMAUGT_CONFIG_MODE`만 다르다. C 심볼은 원본의 `SMAUGT_NAMESPACE`로 `smaugt_<mode>_…`가 되어 한 바이너리에 같이 들어간다.
- 모드 무관: `fips202.c`(원본, 심볼 `smaugt_…`)는 한 번만. `randombytes.c` 대신 주입판(`shim_common.c`).
- KAT DRBG: `KpqClean_ver2/common/{rng.c,aes.c}` (1단계 재현 빌드와 같음). baseline의 KAT 입력을 만들 때만 쓴다.
- 원본 static 함수(`rej_sample_mod`, `round1/2`, `karatsuba_simple`, `toom_cook_4way`, `flipabs`, `poly_add/sub`, `shl16`, `load*`)도 같은 번역 단위에서 감싸 낸다.
- **주입 지점 2개** (원본 코드는 그대로, 매크로만 바꿈):
  - `hwt_stream`: `hwt`의 `shake256_squeeze`를 주입 버퍼로 바꾼다. 난수 소진(−1) 경로를 강제로 탄다.
  - `expand_s_forced`: `key.c`의 `hwt` 호출을 갈고리로 바꿔 다항식별로 정한 횟수만큼 −1을 돌려준다. 재시도(`extseed[33]` 증가) 경로를 탄다.
- 빌드 조건은 환경 변수로 바꾼다: `SMAUGT_REF_CC`, `SMAUGT_REF_CFLAGS`. 링크 옵션(새니타이저, gcov)은 `RUSTFLAGS`로 준다.

### 3.2 실행

```bash
# WSL. target 폴더는 WSL 홈에 둔다
export CARGO_TARGET_DIR=$HOME/kpqc-target/verify
baseline/smaug-t/gen.sh --verify                     # 잠금 확인 (시험 전후)
cd verify && cargo test --release                    # T1, T3~T5 (빠름)
smaugt-verify check --baseline ../baseline/smaug-t --target c|rust [--suite T2] [--mode mode5] [--acc-max 30000]
smaugt-verify diff --a c --b rust --seconds 3600     # T7
scripts/c-check.sh matrix | sanitize | coverage      # C 쪽 T6, 강도
```

## 4. 시험별 설계

### T1 공식 KAT

| 항목 | 내용 |
|---|---|
| 입력 | `kat/PQCkemKAT_smaugt_<mode>.rsp` 각 100건 (v1.2.1 zip에서 복사, 업스트림 `SHA256SUMS.upstream`으로 확인) |
| 생성 | 각 count의 seed(48 B)로 KAT DRBG를 초기화해 d(32), seed(32), μ(MSG_BYTES)를 차례로 뽑아 `kat-inputs-<mode>.txt`에 적는다 (`PQCgenKAT_kem.c`와 같은 호출 순서). 대상 구현은 DRBG가 필요 없다 |
| 기대 결과 출처 | 공식 파일 |
| 비교 | `keypair_internal(d, seed)` = pk ‖ sk, `enc_internal(pk, μ)` = ct ‖ ss, `dec(sk, ct)` = ss |
| 판정 | 4 × 100건 모두 같음 |

### T2 함수 단위 무작위 벡터

| 항목 | 내용 |
|---|---|
| 대상 | 2-conversion-design 4절의 B·C 등급 함수 전부 + 해시 래퍼 확인(D). 목록은 부록 A (80개) |
| 수 | 함수당 1,000건 (`flipabs`는 u16 전체 65,536값을 256건에 나눠 전수). 줄인 함수 없음 |
| 생성 | 시드 = 라벨 `"T2/<mode>/<함수>"`의 FNV-1a 64 → xoshiro256** (5.2절). 사례 i가 짝수면 실제와 비슷한 분포(공개키 계수는 하위 비트 0, 비밀·임시 다항식은 {−1,0,1}, 키·암호문은 올바른 값), 홀수면 u16 전체 균등·임의 바이트 |
| 키·암호문 인자 | 올바른 값은 빌더 구현으로 만든다. 기준 생성 때 빌더는 C. 짝수: 올바른 암호문, 4k+1: 임의 암호문, 4k+3: 올바른 암호문에서 한 비트 뒤집음 |
| 기대 결과 출처 | C 실행 |
| 비교 | 사례마다 출력 SHA-256 앞 8바이트, 파일 전체 입력·출력 SHA-256 |
| 판정 | 모든 사례 같음. 입력 요약이 baseline과 다르면 생성기나 빌더가 바뀐 것으로 실패 |

### T3 경계·극단값

인자 하나를 경계 패턴으로 바꾸고 나머지 인자는 고정 시드의 전형값으로 둔다 (`inputs.rs` `boundary`). 모드별 약 3,300~3,450건.

| 인자 종류 | 패턴 (요구사항 5절) |
|---|---|
| 바이트열 (시드, d, μ, pk, ct, sk) | 모두 00, 모두 FF, 00FF 번갈아, FF00 번갈아, 마지막만 다름(…00 01, …FF FE), 한 바이트만 01: 64 B 이하는 모든 위치, 넘으면 앞뒤 8개와 61 B 간격 |
| 다항식 계수 | 상수 0, 1, 2¹⁵−1, 2¹⁵, 2¹⁶−1, −1, q−1, q, q/2, q/2±1, p−1, p'−1, 그리고 C 내부 표현(상위 비트)으로 올린 (q−1), q/2, (p−1), (p'−1). FFFF·7FFF·8000 번갈아, 한 계수만(0, 1, 7, 8, 63, 64, 127, 128, 255) |
| 3진 계수 | 모두 0, 모두 +1, 모두 −1, 가중치 h_s/k(±1 번갈아), 연속 블록, 양 끝만 |
| 직렬화 | 위 상수 중 최댓값 패턴(2¹⁶−1, (q−1)<<…)이 비트 수 3~11 모두에 걸림. 한 계수만 패턴이 바이트 경계(0, 7, 8)를 지남 |
| 반올림 | 계수 j = j·2^(16−log p) + 2^(15−log p) + {−1, 0, +1} (p, p' 각각). 0이 정확한 동률 |
| D2 | 메시지 모두 00/FF (바이트열 패턴), 계수가 q/4(0x4000), 3q/4(0xC000) ± 8 |
| `rej_sample_mod` 난수 | 모두 0000/FFFF/8000/7FFF, 각 i에서 l = t (채택 경계), l = t−1 (거부 경계), 소진 |
| 해시 길이 | 0, 1, 31~33, 71~73, 135~137, 167~169, 272, 273 (rate 72, 136, 168 경계) |
| 그 밖 | shl16 시프트 0~16, mod 0~16, RNG 실패 호출 −1~3, hwt 실패 횟수 0/1/3/255 |

기대 결과 출처: C 실행. 판정: 모두 같음.

### T4 형식이 틀린 입력

| 묶음 | 입력 | 기대 결과 |
|---|---|---|
| `kem_dec-bad-sk` | 확장 비밀키 변형 18종: s 바이트에 `11` 패턴(첫 바이트, 마지막, 전부, 가운데 한 계수), s 전부 `AA`, 안의 공개키를 다른 키 것으로, 공개키 0, d 0, 전부 0, 전부 FF, s 임의 8개 | C 출력 (C는 검사 없이 계산한다). 단, **s에 `11` 패턴이 있는 13건(`s-byte0=ff`, `s-last=ff`, `s-all=ff`, `s-one11@mid`, `all-ff`, `s-random0~7`)은 "거부"** (ADR-0008 D-1, 예외 표). 공개키 불일치(`pk-other`)는 검사하지 않으므로 C 출력 |
| `kem_dec-bad-ct` | 올바른 sk + 암호문 0, FF, 임의 16개 | C 출력 (암묵적 거부 값) |
| `kem_enc_internal-bad-pk` | 공개키 0, FF, 임의 16개 | C 출력 |
| `unpack_enck/ct/deck-any` | 임의 바이트 32개 + FF | C 출력 |

**공개키·암호문의 범위 검사 판단: 필요 없다.** q, p, p'가 모두 2의 거듭제곱이고 계수마다 정확히 log q(log p, log p') 비트를 쓰므로 모든 비트 패턴이 유효한 원소다. C로 확인했다: 4개 모드에서 임의 pk·ct·PKE sk 200개씩 unpack → pack이 원래 바이트를 그대로 돌려준다 (`target_c.rs` `t4_every_pattern_roundtrips`). ML-KEM(q = 3329)의 모듈러 검사에 해당하는 것이 없다. 단, **PKE 비밀키의 2비트 패턴 `11`은 왕복하지만 계수 −2가 된다** (명세의 {−1, 0, 1} 밖).

**길이가 틀린 입력:** 벡터가 아니라 Rust 쪽 검토로 확인한다 (T8). `hybrid-array` 타입을 받는 함수는 컴파일 단계에서 막히는지, 슬라이스(`TryFrom<&[u8]>`) 경로는 길이마다 `Err`인지 (길이 0, 정상−1, 정상+1, 다른 모드의 길이). 이 시험은 구현 API가 정해진 뒤 `smaug-t-tests`에 추가한다.

### T5 예외 경로와 ML-KEM식 시험

| 묶음 | 입력 | 판정 |
|---|---|---|
| `kem_dec-bitflip` | 올바른 암호문의 모든 비트를 하나씩 (mode1 5,376 / mode3 7,936 / mode5 11,008 / modet 4,864건) | C 출력과 같음. 생성 때 C 출력이 거부 값 G(d, H(c'))[32..64]와 같은지 확인함: **전부 같음** |
| `kem_dec-reenc` | 원래 암호문, 첫·마지막 바이트 전체 반전, 첫 바이트 bit0, 마지막 바이트 bit7, c1 끝·c2 시작 바이트 | C 출력 |
| `hwt_stream-exhaust`, `rej_sample_mod-exhaust` | SHAKE 출력 주입: 모두 0, 모두 FF, 임의 8, 앞 256단어 0 + 임의 8, 거부를 정확히 1/26/51/52/53번 일으키는 난수열 | 반환값(−1/0)과 성공 시 다항식 |
| `expand_s_forced-retry` | 다항식 i 하나만 1번 실패, 전부 0/2/17/255번 실패 | s와 hwt 호출 수 |
| `kem_keypair_rng-fail` | randombytes 실패 없음 / 첫 호출(d) / 둘째 호출(seed) | 반환값, 성공 시 pk ‖ sk |
| `kem_enc_rng-fail` | 실패 없음 / 첫 호출(μ) | 반환값, 성공 시 ct ‖ ss |
| `ACC/<mode>.txt` 누적 벡터 | 고정 시드 난수로 키 생성 → 캡슐화 → 복호화(같은지 확인) → 임의 암호문 복호화를 반복. 출력 pk ‖ sk ‖ ct ‖ ss ‖ ss'을 SHA-256에 흡수 | 100, 1,000, 30,000회의 해시가 같음 |

- HWT 소진은 자연 발생 확률이 무시할 만큼 작아, C도 주입(3.1절)으로만 탄다. Rust도 같은 주입 지점이 필요하다 (10절 H-2).
- RNG 실패는 Rust에서 `TryCryptoRng`가 실패하는 경로다. Rust는 −1 대신 `Err`를 돌려주므로 대응 규칙은 9절.

### T6 메모리 안전과 중단

| 대상 | 방법 | 판정 |
|---|---|---|
| C | T1~T5, ACC 1,000회를 clang −O1 + ASan + UBSan(`-fno-sanitize-recover`)로 실행 (`c-check.sh sanitize`) | 보고 없음. 있으면 원본 버그 후보 |
| C (참고) | 같은 입력을 정수 변환 검사(`implicit-integer-truncation`, `sign-change`, `unsigned-integer-overflow`)로 실행 | 기록만 (정의된 동작). Rust에서 `wrapping_*`가 필요한 곳의 목록이 된다 |
| C | 결과가 컴파일러마다 다른지: gcc −O0, gcc −O2, clang −O3로 baseline 전체 (`c-check.sh matrix`) | 차이 없음 |
| Rust | 같은 입력을 debug(정수 넘침 검사 켬)와 release로 실행. 실행기가 panic을 잡아 센다 (`call_guarded`) | panic 0 |
| Rust 퍼징 | 공개 API(`from_expanded_bytes`, 공개키 불러오기, 캡슐화, 디캡슐레이션)와 직렬화 함수 | T7과 같이 돌린다 |
| 스택 | 모드 5 키 생성 등 비밀 버퍼가 큰 함수의 최대 스택. Rust는 `-Z emit-stack-sizes` 또는 thumbv7em 빌드의 `.stack_sizes`, C는 `-fstack-usage` | 기록만 (5단계) |

### T7 차등 퍼징

- `smaugt-verify diff --a c --b rust --seconds S`: 시간 동안 함수와 모드를 고르고, 새 시드(`"T7/<mode>/<함수>/<seed>"`)로 T2 생성기를 돌려 두 구현을 같은 입력으로 비교한다. 다르면 입력을 `target/smaugt-diff/`에 남긴다. C 대 C로 5초 돌려 17만 건, 차이 0건을 확인했다 (실행기 점검).
- 커버리지 유도 퍼징(cargo-fuzz)은 nightly가 필요하다. WSL에는 stable만 있다. v0.1 전에 nightly와 `cargo-fuzz`를 설치하고, 같은 `Target` 인터페이스로 libFuzzer 대상(공개 API 4개 + 직렬화)을 만든다. 대상 정의는 이 설계서에 따르고 퍼징 시간은 5단계에서 잰다.
- 판정: 차이 0건 (요구사항 11절).

### T8 정적 검사 (5단계 검토 목록)

| 항목 | 확인 방법 |
|---|---|
| `unsafe` 0 | `#![forbid(unsafe_code)]`가 crate 루트에 있음, `grep -r unsafe crates/smaug-t` |
| 비밀값 타입 | `DecapsulationKey`, 시드, 공유키 타입이 `ZeroizeOnDrop`. `Debug` 출력에 비밀 바이트 없음(시험으로 문자열 확인). `size_of`가 바이트 수와 같아 패딩 없음 |
| 첨자 | `[]` 첨자와 `split_at` 등 panic 가능 지점 목록. 모두 상수 범위인지 (clippy `indexing_slicing`을 검토 때만 켜서 목록을 뽑는다) |
| 비밀값 분기·첨자 | 공통설계서 6.1 규칙. 예외 목록(변환설계서 4절: `rej_sample_mod` 거부 루프, `expand_s` 재시도)과 대조 |
| 값 장벽 | v1.2.1의 5곳(`verify`, `cmov`, `flipabs`, `d2_ecd`, `sp_cbd`)이 `ct` 모듈 또는 `ctutils`를 거치는지 |
| 소거 | C의 `smaugt_secure_clear` 호출 지점(10절 D-2 결정 반영)과 Rust의 `zeroize` 지점 대조표 |
| 의존성 | `cargo tree -e normal`이 공통설계서 4절과 같음 |
| 정수 연산 | 8절 정수 변환 보고 목록의 위치가 Rust에서 `wrapping_*`인지 |

## 5. 입력 생성과 형식

### 5.1 정규 형식 (`codec.rs`)

- 다항식: 계수 256개, i16 리틀 엔디언 (512 B). C `poly`와 같은 값 (mod 2¹⁶).
- 벡터: 다항식 k개. 행렬: k·k개, 행 우선 (`A[i].vec[j]`).
- 반환값: i8 1바이트. u16·u32·u64 배열: 리틀 엔디언. 가변 길이 바이트: u16 길이 + 바이트.
- 함수별 인자와 출력: 부록 A, `catalog.rs`.

### 5.2 고정 시드

- 생성기: xoshiro256** (상태는 SplitMix64로 채움). 시드: 라벨 문자열의 FNV-1a 64비트. 라벨은 `T2/<mode>/<함수>`, `T3/<mode>/<함수>/base`, `T4/<mode>`, `T5/<mode>`, `ACC/<mode>`, `T7/<mode>/<함수>/<seed>`.
- 암호용 난수가 아니다. 재현만 목적이다.
- 생성기 코드가 바뀌면 baseline의 `inputs-sha256`이 달라져 바로 드러난다.

### 5.3 baseline 파일

- `baseline/smaug-t/<시험>/<모드>/<묶음>.txt`. 머리말(시험, 모드, 함수, 형식, 사례 수, 입력·출력 SHA-256) + 사례 줄.
- 한 파일의 입력과 출력을 hex로 적어 32 KiB 이하면 **full**(입력·출력 그대로), 넘으면 **digest**(출력 SHA-256 앞 8바이트, 입력은 생성기가 다시 만듦). 전부 full로 적으면 41 MB라 줄였다.
- full 파일은 생성기 없이도 비교할 수 있다. digest 파일은 실패한 사례 번호까지 알려 준다. 실제 출력 값은 C 차등 실행(`diff --func`)으로 본다.

## 6. 강도 측정

| 지표 (요구사항 11절) | 목표 | 측정 방법 | 현재 |
|---|---|---|---|
| 원본 커버리지 줄/분기 | 90% / 80% | `c-check.sh coverage`: gcc −O0 `--coverage`로 T1~T5와 ACC 1,000회 실행, `gcov -b`. 모드별로 같은 원본 줄은 어느 모드에서든 실행되면 실행으로 센다 (`gcov-summary.py`) | 99.0% / 98.8% (8절) |
| 변이 점수 (Rust) | 80% | 5단계. `cargo mutants -p smaug-t --test-tool cargo -- --features hazmat` 에 `smaug-t-tests`의 baseline 시험을 시험 명령으로 준다 (`--test-workspace`). 등가 변이(소거, 값 장벽)는 이유와 함께 제외 목록에 둔다 | 구현 후 |
| 퍼징 시간 | 대상별 CPU 24시간 (v0.1 전 최소 1시간) | T7 `diff --seconds`, cargo-fuzz | 구현 후 |
| 차이 | 0건 | T1~T7 | C 자체 0건 |

## 7. ML-KEM 공개 시험 자료 조사

조사 출처: NIST ACVP ML-KEM 초안(draft-celi-acvp-ml-kem), C2SP CCTV `ML-KEM/`, C2SP Wycheproof `testvectors_v1` (2026-12-08). Wycheproof의 ML-KEM 파일 목록은 이번 조사에서 웹 화면이 잘려 직접 확인하지 못했다. 아래 Wycheproof 항목은 알려진 파일 구성(키 생성 시드, 캡슐화, 비밀키 형식 디캡슐레이션)에 근거한 판단이며, 5단계 전에 파일을 받아 다시 확인한다.

| 자료 | 항목 | 무엇을 시험하나 | SMAUG-T 해당 | 판단과 조치 |
|---|---|---|---|---|
| ACVP | keyGen AFT | (d, z) → (ek, dk) | 예 | T1, T2 `kem_keypair_internal`. 입력은 (d, seed) |
| ACVP | encapsulation AFT | (ek, m) → (c, K) | 예 | T1, T2 `kem_enc_internal` |
| ACVP | decapsulation VAL: 정상, 암호문 변형(암묵적 거부), m' 한 항·한 값·10항 이상 차이, "복호는 되지만 디캡슐레이션 실패"(c2만 바뀜) | 재암호화 비교와 거부 | 예 | T5 `kem_dec-bitflip`(모든 비트), `kem_dec-reenc`(c2 시작 바이트 포함), T2 4k+3 사례. 메시지가 같고 c만 다른 경우는 c2 하위 비트 변형으로 생김 |
| ACVP | encapsulationKeyCheck: 계수 ≥ q | 공개키 모듈러 검사 | **아니오** | q가 2의 거듭제곱이고 비트 수가 꼭 맞아 범위 밖 값이 없다 (T4, C로 확인) |
| ACVP | decapsulationKeyCheck: dk 안의 H(ek) 변형 | 비밀키 무결성 | **아니오 (형식이 다름)** | SMAUG-T 확장 비밀키에는 H(pk)가 없다 (s ‖ d ‖ pk). 비슷한 시험으로 T4 `pk-other`(안의 공개키 교체)와 s의 `11` 패턴을 둔다. 검사할지는 10절 D-1 |
| CCTV | accumulated (10,000회 / 1,000,000회) | 무작위로 닿는 경우를 해시 하나로 | 예 | T5 ACC: 100, 1,000, 30,000회. 1,000,000회는 C로 약 6분(모드 5)이라 필요하면 5단계에서 추가 |
| CCTV | unluckysample (SampleNTT가 575 B 넘게 읽음) | 드문 거부 샘플링 | 예 (다른 위치) | SMAUG-T의 A 생성(expandA)은 거부 샘플링이 없다 (SHAKE128 출력을 그대로 비트 단위로 풂). 드문 경로는 `hwt`의 거부와 `expand_s` 재시도뿐이며, 자연 발생 입력을 찾는 대신 주입으로 시험한다 (T5) |
| CCTV | strcmp (공유키나 비교에 0 바이트) | `strcmp`식 비교 버그 | 예 (일부) | `kem_dec-bitflip`이 모든 위치를 바꾼다. 비교 앞부분에 0 바이트가 있는 암호문을 찾는 벡터는 만들지 않았다: C와 Rust 모두 고정 길이 비교(`verify`, `ctutils`)이고 T8에서 검토한다 |
| CCTV | modulus (q 이상 계수를 모든 위치에) | 공개키 검사 | 아니오 | 위 encapsulationKeyCheck와 같은 이유 |
| CCTV | intermediate | 단계별 중간값 | 예 | T2가 함수 단위로 더 촘촘하다 (expand_a, expand_s, expand_b, expand_r, compute_c1/c2, indcpa_*) |
| Wycheproof | 시드로 키 생성, 캡슐화(잘못된 공개키 포함), 비밀키 형식 디캡슐레이션(잘못된 길이 포함) | 형식 검사와 길이 | 일부 | 키 생성·캡슐화는 T1/T2. 잘못된 길이는 T4 길이 시험(Rust 쪽). 잘못된 공개키는 해당 없음(위) |
| 공통 | 잘못된 길이 | ACVP는 범위 밖이라고 명시 | 예 | T4 (Rust API 시험) |

## 8. C 자체 검사 결과

WSL2, gcc 15, clang 21. 대상은 baseline 전체(T1~T5, 사례 301,847건)와 ACC 1,000회. 기록은 `reference/build/verify/`.

| 검사 | 설정 | 결과 |
|---|---|---|
| 생성 직후 재실행 | 기본 (cc 크레이트 기본 설정) | 통과 301,847, 실패 0 |
| 컴파일러 행렬 | gcc −O0, gcc −O2, clang −O3 | 셋 다 통과 301,847, 실패 0 |
| 메모리·UB | clang −O1 + ASan + UBSan, `-fno-sanitize-recover=undefined` | 통과 301,847. **보고 0건** (부호 있는 정수 넘침, 시프트, 범위 밖 접근 없음) |
| 정수 변환 (참고) | `implicit-integer-truncation`, `sign-change`, `shift`, `signed/unsigned-integer-overflow` | 통과. 고유 위치 약 190곳. 분류는 10.1절 |
| C 대 C 차등 | `diff --seconds 5` | 175,644건, 차이 0 |
| 커버리지 | gcc −O0 `--coverage` | 아래 표 |

커버리지 (모드 합산, 원본 `src/` 파일별):

**줄 99.0% (1,332/1,346), 분기 98.8% (251/254). 목표(90%/80%) 달성.**

| 파일 | 줄 | 분기 |
|---|---|---|
| `indcpa.c` | 65/68 (95.6%) | 15/18 (83.3%) |
| `fips202.c` | 349/360 (96.9%) | 38/38 |
| 나머지 12개 (`cbd`, `ciphertext`, `dg`, `hash`, `hwt`, `kem`, `key`, `pack`, `packring`, `poly`, `toomcook`, `verify`) | 100% | 100% |

실행 안 된 곳 (이유 있음):

- `indcpa.c` 121~124: `indcpa_enc`에 시드 없이(NULL) 부르면 안에서 `randombytes`를 부르는 분기와 그 실패 처리. KEM은 항상 시드를 주므로 KEM 경로에 없다. Rust 공개 API에도 없을 경로라 시험하지 않는다.
- `fips202.c` 496~525: `shake128_init/absorb/finalize` (증분 SHAKE128). SMAUG-T는 쓰지 않는다 (한 번에 부르는 `shake128`만 씀).


## 9. Rust 구현 연결 방법

1. 구현 창이 `crates/smaug-t`에 `hazmat` 기능을 만든 뒤, `verify/smaug-t-tests/Cargo.toml`의 `smaug-t` 의존성 주석을 풀고 `rust-impl = ["dep:smaug-t"]`로 바꾼다 (검증 창이 한다).
2. `src/target_rust.rs`의 `call`에 함수 이름별로 hazmat 함수를 연결한다. 입출력 형식은 `target_c.rs`와 같다. 노출되지 않은 함수는 `Unsupported` → 실행기가 SKIP으로 센다.
3. 실행: `cargo test --release --features rust-impl` (C와 같이), 구현 창은 C 없이 `--no-default-features --features rust-impl`도 가능하다. 이때 올바른 키·암호문은 Rust가 만들어 입력 요약으로 검사된다 (T2 설명).
4. 반환값 대응: C −1 ↔ Rust `Err`/`None`. 실행기 쪽 어댑터가 i8 −1로 바꿔 비교한다. 실패 시 출력 버퍼는 비교하지 않는다 (2절).
   입력 검사에서 거부(`from_expanded_bytes`의 `Err` 등)는 어댑터가 `CallError::Rejected`로 돌려준다. 예외 표에 있는 사례만 통과하고, 표에 없는 사례를 거부하면 실패다.
5. 누적 함수(2절 3항)는 Rust API가 누적하지 않으면 어댑터에서 "기존 값 + 결과"로 맞춘다 (`wrapping_add`).
6. 이 파일들은 검증 창이 관리한다. 구현 창은 읽기만 한다 (ADR-0006).

## 10. 메인 창에 올릴 목록

### 10.1 UB 분류 후보 (요구사항 7절)

**정의되지 않은 동작(UB)은 찾지 못했다** (ASan·UBSan 보고 0, 8절). 남은 것은 아래 두 종류다. Rust에서 debug 빌드가 panic하지 않으려면 표의 위치를 `wrapping_*` 또는 명시적 `as` 변환으로 옮겨야 한다.

| 분류 | 위치 (v1.2.1 `src/`) | 내용 | C 표준상 | Rust 대응 |
|---|---|---|---|---|
| U-1 구현 정의 변환 | `indcpa.c` 180, 183, 193 | `int16_t` 계수를 `<<=`, `+= 0x4000` 한 결과(예 61440)를 `int16_t`에 되담음 | 6.3.1.3p3 구현 정의. gcc·clang은 2의 보수로 자름 | `i16::wrapping_shl`/`wrapping_add` 또는 `u16`로 계산 |
| U-1 | `poly.c` 22, 93, 108 | `poly_add`/`poly_sub`/`flipabs`의 결과가 `int16_t` 범위를 넘음 (예 32832) | 같음 | `wrapping_add`/`wrapping_sub` |
| U-1 | `toomcook.c` 284 | `poly_mul_acc`의 `res += c[i-N] - c[i]` | 같음 | `wrapping_*` |
| U-1 | `ciphertext.c` 86 | `(uint16_t)32768`을 `int16_t`에 담음 | 같음 | `as i16` |
| U-2 정의된 자름 | `toomcook.c` 52~196 (약 130곳) | `int` 중간값을 `uint16_t`에 담음 (mod 2^16 의도) | 정의됨 | `u16` + `wrapping_*` |
| U-2 | `toomcook.c` 233~237 | `uint32_t` 곱셈 넘침 (역원 곱, mod 2^16 의도) | 정의됨 | `wrapping_mul` |
| U-2 | `hwt.c` 56, 62 | `uint32_t` → `uint16_t` 자름 | 정의됨 | `as u16` |
| U-2 | `cbd.c` 47, 49, 136, 138; `poly.c` 49, 73~75; `verify.c` 30, 53 | `0u - x` 마스크, 음수 → 부호 없는 변환 | 정의됨 (상수 시간 마스크) | `wrapping_neg`, `as` |
| U-2 | `fips202.c` 44, 419 | `uint64_t` → `uint8_t` 바이트 추출 | 정의됨 | `to_le_bytes` |

- U-1은 C 컴파일러가 바뀌면 결과가 달라질 수 있는 유일한 곳이다. 지원 컴파일러(gcc, clang, MSVC)는 모두 자르므로 실제 차이는 없다. **결정 요청 아님, 기록만.** Rust는 동작이 정의되므로 baseline과 같으면 된다.
- 전체 목록: `reference/build/verify/ubsan-conv-summary.txt` (`c-check.sh sanitize`가 다시 만든다).

### 10.2 원본 버그·불일치 후보

처리 (ADR-0008): C-1 → BUG-SMAUG-005, C-2 → BUG-SMAUG-004 (주석·코드 불일치는 원본 문서 버그), C-3 → 기록만 (Rust도 C와 같은 동작), C-4 → D-1에 포함 (검사 안 함).

| 번호 | 내용 | 근거 | 영향 |
|---|---|---|---|
| C-1 | **확장 비밀키의 2비트 패턴 `11`을 C가 검사 없이 계수 −2로 받아들인다.** 명세의 s는 {−1, 0, 1}이다. 이런 키로 디캡슐레이션하면 C는 어떤 공유키를 낸다 (보통 암묵적 거부 값) | `unpack_s_poly` (`pack.c`), T4 `kem_dec-bad-sk`, `t4_every_pattern_roundtrips` | 외부에서 받은 비밀키에만 해당. D-1 결정 필요 |
| C-2 | **다항식 곱셈 중간값을 C v1.2.1은 지운다.** `toomcook.c`가 `karatsuba_simple`, `toom_cook_4way`, `poly_mul_acc`의 중간 버퍼(aw1~7, bw1~7, w1~7, d01 등, c)를 `smaugt_secure_clear`로 지운다. 그런데 같은 코드의 `secure_clear.h` 주석은 "곱셈 임시값은 지우지 않는다"고 적었고, 공통설계서 6.3도 "다항식 곱셈 중간값은 C처럼 지우지 않는다"고 적었다 | `toomcook.c` 122~125, 251~271, 288행 | 출력에는 영향 없음. 공통설계서 6.3의 전제가 C와 다르다. D-2 결정 필요. 원본 주석 불일치는 원본 버그(문서) 후보 |
| C-3 | `expand_s`의 재시도 횟수 j가 `extseed[33]`(1바이트)에 들어간다. 256번 연속 실패하면 j가 0으로 돌아가 같은 시드를 다시 쓰며 끝나지 않는다 | `key.c` `expand_s` | 확률은 무시할 만하다 (hwt 실패 자체가 매우 드묾). 기록만. Rust도 같은 동작이면 출력은 같다. T5에서 255번 실패 후 256번째 성공까지 시험함 |
| C-4 | 확장 비밀키 안의 공개키는 s와 일치하는지 확인할 방법이 없다 (H(pk)도, e도 저장하지 않음). C는 안의 pk로 재암호화하므로 다른 키의 pk가 들어 있으면 항상 거부 값이 나온다 | T4 `pk-other` | D-1에 포함 |

### 10.3 결정 요청과 결과

모두 ADR-0008로 결정됨 (2026-12-08).

| 번호 | 결정할 것 | 선택지 | 검증 창의 의견 | 결정 (ADR-0008) |
|---|---|---|---|---|
| D-1 | `from_expanded_bytes`가 거부할 입력 | (a) C처럼 모두 받아들임, (b) s의 `11` 패턴만 거부, (c) (b) + 안의 공개키 형식 검사(모든 패턴이 유효하므로 사실상 없음) | (b). 기대 결과: T4 `kem_dec-bad-sk`의 `s-byte0=ff`, `s-last=ff`, `s-all=ff`, `s-one11@mid`, `s-random*`, `all-ff`는 "거부(Err)"로 바꾸고 나머지는 C 출력 유지. 결정되면 실행기에 기대 결과 예외 표를 넣는다 (baseline은 바꾸지 않음) | **(b)**. 예외 표 반영 완료: `exceptions.rs`, 시험 `d1_exceptions_match_inputs`(표 라벨 = 입력에 `11` 있음, 모든 `kem_dec` 사례), `d1_table_applied`(거부하는 대상 통과, 받아들이는 대상 13건 실패). T7 diff도 입력으로 판단 |
| D-2 | 다항식 곱셈 중간값 소거 | (a) C v1.2.1처럼 지움, (b) 공통설계서대로 지우지 않음 | (a)를 권한다. 기준 코드가 지우고 있고, 중간값이 비밀 s·r을 담는다. 공통설계서 6.3 수정 필요 | **(a)** 지움. 공통설계서 6.3은 메인 창이 고침 |
| D-3 | 워크스페이스 구조 | 지금은 `verify/Cargo.toml`이 별도 워크스페이스다. 최상위 `Cargo.toml`이 생기면 (a) verify를 members에 넣음, (b) `exclude`로 분리 유지 | (b). 검증 크레이트는 C 빌드와 `unsafe`가 있어 공개 크레이트의 `cargo test --workspace`와 분리하는 편이 낫다 | **(b)** `exclude = ["verify"]` |
| D-4 | 강도 기준 예외 | 커버리지는 목표 달성. 실행 안 된 두 곳(시드 없는 `indcpa_enc`, 증분 SHAKE128)은 SMAUG-T KEM이 쓰지 않는 경로 | 예외 불필요. 두 곳을 "해당 없음"으로 기록만 승인 | 두 곳은 "해당 없음"으로 기록. 기준 예외 없음 |
| D-5 | 퍼징 도구 | nightly + cargo-fuzz 설치 (WSL) | v0.1 전에 설치. T7 diff로 우선 1시간 | v0.1 전에 WSL에 설치. T7은 우선 1시간 |

### 10.4 `hazmat` 노출 요청 (H)

T2~T5를 Rust에 적용하려면 다음이 필요하다. 이름은 Rust식으로 바꿔도 되며, 대응표를 9절 어댑터에 적는다.

| 번호 | 요청 | 이유 |
|---|---|---|
| H-1 | 부록 A의 B·C 등급 함수 전부 (샘플러, 다항식 연산, 곱셈, D2, 반올림, 직렬화, expand_*, PKE) | 함수 단위 비교 (요구사항 4절). 내부 구조가 C와 달라 없는 함수(예: `load16_le`, `karatsuba_simple`)는 "해당 없음"으로 표시하면 SKIP 처리하고, 상위 함수 비교로 대신한다 |
| H-2 | `hwt`의 XOF 출력 주입판: `hwt_from_stream(&[u8; 680]) -> Option<Poly>` (앞 616 B는 거부 샘플링 난수, 뒤 64 B는 부호) | 난수 소진 경로 (T5). C는 `hwt_stream` |
| H-3 | `rej_sample_mod(&[u16; 308]) -> Option<[i16; 256]>` 또는 같은 뜻의 함수 | T3·T5 경계 |
| H-4 | `expand_s`의 재시도 시험 지점: 다항식별 실패 횟수를 주입할 수 있는 판 (`expand_s_with(seed, hwt: impl FnMut(&[u8; 34]) -> Option<Poly>)` 등) | `expand_s_forced` (T5) |
| H-5 | `keypair_internal`, `encapsulate_internal`, 확장 형식 `from/to_expanded_bytes`, 디캡슐레이션 | T1, T4, T5, ACC |
| H-6 | 실패하는 `TryCryptoRng`를 받는 키 생성·캡슐화. 바이트를 d, seed 순으로 소비할 것 | `kem_*_rng` (T5) |
| H-7 | 해시 래퍼 `hash::g`, 그리고 SHA3-256/512, SHAKE128/256 호출 지점 | 해시 대체 확인 (요구사항 4절) |

## 부록 A. 함수 목록

`smaugt-verify catalog`의 출력. 입력의 `Poly(Ternary)` 등은 T2 짝수 사례의 분포다 (홀수 사례는 항상 균등).

| 함수 | C 파일 | 등급 | 모드 | 입력 | 출력 | T2 수 |
|---|---|---|---|---|---|---|
| `sha3_256` | fips202.c | D | mode1 | bytes≤600 | 32 B | 1000 |
| `sha3_512` | fips202.c | D | mode1 | bytes≤600 | 64 B | 1000 |
| `shake128` | fips202.c | D | mode1 | outlen≤600, bytes≤600 | outlen B | 1000 |
| `shake256` | fips202.c | D | mode1 | outlen≤600, bytes≤600 | outlen B | 1000 |
| `hash_g` | hash.c | B | 전부 | outlen≤200, bytes≤300, bytes≤300 | outlen B | 1000 |
| `pack_r2_3` | packring.c | C | modet | Poly(Any) | bytes | 1000 |
| `unpack_r2_3` | packring.c | C | modet | bytes[ring] | poly | 1000 |
| `pack_r2_4` | packring.c | C | mode3 | Poly(Any) | bytes | 1000 |
| `unpack_r2_4` | packring.c | C | mode3 | bytes[ring] | poly | 1000 |
| `pack_r2_5` | packring.c | C | mode1 | Poly(Any) | bytes | 1000 |
| `unpack_r2_5` | packring.c | C | mode1 | bytes[ring] | poly | 1000 |
| `pack_r2_7` | packring.c | C | mode5 | Poly(Any) | bytes | 1000 |
| `unpack_r2_7` | packring.c | C | mode5 | bytes[ring] | poly | 1000 |
| `pack_r2_8` | packring.c | C | mode1, modet | Poly(Any) | bytes | 1000 |
| `unpack_r2_8` | packring.c | C | mode1, modet | bytes[ring] | poly | 1000 |
| `pack_r2_9` | packring.c | C | mode3, mode5 | Poly(Any) | bytes | 1000 |
| `unpack_r2_9` | packring.c | C | mode3, mode5 | bytes[ring] | poly | 1000 |
| `pack_r2_10` | packring.c | C | mode1, modet | Poly(Any) | bytes | 1000 |
| `unpack_r2_10` | packring.c | C | mode1, modet | bytes[ring] | poly | 1000 |
| `pack_r2_11` | packring.c | C | mode3, mode5 | Poly(Any) | bytes | 1000 |
| `unpack_r2_11` | packring.c | C | mode3, mode5 | bytes[ring] | poly | 1000 |
| `pack_ring` | pack.c | B | 전부 | Poly(QScaled) | bytes | 1000 |
| `unpack_ring` | pack.c | B | 전부 | bytes[Q] | poly | 1000 |
| `pack_ring_p` | pack.c | B | 전부 | Poly(Any) | bytes | 1000 |
| `unpack_ring_p` | pack.c | B | 전부 | bytes[P] | poly | 1000 |
| `pack_ring_p_prime` | pack.c | B | 전부 | Poly(Any) | bytes | 1000 |
| `unpack_ring_p_prime` | pack.c | B | 전부 | bytes[PPrime] | poly | 1000 |
| `pack_ring_vec` | pack.c | B | 전부 | Vec(QScaled) | bytes | 1000 |
| `unpack_ring_vec` | pack.c | B | 전부 | bytes[QVec] | vec | 1000 |
| `pack_ring_p_vec` | pack.c | B | 전부 | Vec(Any) | bytes | 1000 |
| `unpack_ring_p_vec` | pack.c | B | 전부 | bytes[PVec] | vec | 1000 |
| `pack_ring_mat` | pack.c | B | 전부 | Mat(QScaled) | bytes | 1000 |
| `unpack_ring_mat` | pack.c | B | 전부 | bytes[QMat] | mat | 1000 |
| `pack_s_poly` | pack.c | C | 전부 | Poly(Ternary) | 64 B | 1000 |
| `unpack_s_poly` | pack.c | C | 전부 | bytes[64] | poly | 1000 |
| `pack_deck` | pack.c | C | 전부 | Vec(Ternary) | PKE sk | 1000 |
| `unpack_deck` | pack.c | C | 전부 | PkeSk | vec | 1000 |
| `pack_enck` | pack.c | C | 전부 | bytes[32], Vec(QScaled) | pk | 1000 |
| `unpack_enck` | pack.c | C | 전부 | Pk | seed 32 B ‖ A mat ‖ b vec | 1000 |
| `pack_ct` | pack.c | C | 전부 | Vec(Any), Poly(Any) | ct | 1000 |
| `unpack_ct` | pack.c | C | 전부 | Ct | c1 vec ‖ c2 poly | 1000 |
| `karatsuba_simple` | toomcook.c | B | 전부 | U16s(64), U16s(64) | u16 × 127 | 1000 |
| `toom_cook_4way` | toomcook.c | B | 전부 | U16s(256), U16s(256) | u16 × 512 | 1000 |
| `poly_mul_acc` | toomcook.c | B | 전부 | Poly(Any), Poly(Ternary), Poly(Any) | res + a·b | 1000 |
| `poly_add` | poly.c | B | 전부 | Poly(Any), Poly(Any) | poly | 1000 |
| `poly_sub` | poly.c | B | 전부 | Poly(Any), Poly(Any) | poly | 1000 |
| `shl16` | poly.c | B | 전부 | Shift, Poly(Any) | poly (계수마다 shl16) | 1000 |
| `vec_vec_mult` | poly.c | B | 전부 | Poly(Any), Vec(Any), Vec(Ternary) | r + Σ a·b | 1000 |
| `vec_vec_mult_add` | poly.c | B | 전부 | Poly(Any), Vec(Any), Vec(Ternary), ModShift | poly | 1000 |
| `matrix_vec_mult_add` | poly.c | B | 전부 | Vec(Any), Mat(QScaled), Vec(Ternary) | vec | 1000 |
| `matrix_vec_mult_sub` | poly.c | B | 전부 | Vec(Any), Mat(QScaled), Vec(Ternary) | vec | 1000 |
| `load16_le` | hwt.c | B | 전부 | bytes[616] | u16 × 308 | 1000 |
| `rej_sample_mod` | hwt.c | C | 전부 | U16s(308) | ret i8 ‖ (ret=0이면) si poly | 1000 |
| `hwt` | hwt.c | C | 전부 | bytes[34] | ret i8 ‖ (ret=0이면) poly | 1000 |
| `hwt_stream` | hwt.c | C | 전부 | bytes[680] | ret i8 ‖ (ret=0이면) poly | 1000 |
| `load64_le` | dg.c | B | 전부 | bytes[320] | u64 × 40 | 1000 |
| `d_gaussian_poly` | dg.c | B | 전부 | bytes[33] | poly | 1000 |
| `d_gaussian` | dg.c | B | 전부 | bytes[32] | vec | 1000 |
| `sp_cbd` | cbd.c | C | 전부 | Cbd | poly | 1000 |
| `flipabs` | poly.c | C | modet | U16Block | u16 × 256 | 256 |
| `d2_ecd` | poly.c | C | modet | Msg | poly | 1000 |
| `d2_dcd` | poly.c | C | modet | Poly(Any) | msg | 1000 |
| `round1` | ciphertext.c | B | 전부 | Vec(Any) | vec | 1000 |
| `round2` | ciphertext.c | B | 전부 | Poly(Any) | poly | 1000 |
| `expand_a` | key.c | B | 전부 | bytes[32] | mat | 1000 |
| `expand_s` | key.c | B | 전부 | bytes[32] | vec | 1000 |
| `expand_s_forced` | key.c | B | 전부 | bytes[32], Fails | vec ‖ hwt 호출 수 u32 | 1000 |
| `expand_b` | key.c | B | 전부 | Mat(QScaled), Vec(Ternary), bytes[32] | vec | 1000 |
| `gen_pub_key` | key.c | B | 전부 | bytes[32], Vec(Ternary), bytes[32] | A mat ‖ b vec | 1000 |
| `expand_r` | indcpa.c | B | 전부 | bytes[32] | vec | 1000 |
| `compute_c1` | ciphertext.c | B | 전부 | Mat(QScaled), Vec(Ternary) | vec | 1000 |
| `compute_c2` | ciphertext.c | B | 전부 | Msg, Vec(QScaled), Vec(Ternary) | poly | 1000 |
| `indcpa_keypair` | indcpa.c | C | 전부 | bytes[32] | pk ‖ PKE sk | 1000 |
| `indcpa_enc` | indcpa.c | C | 전부 | Pk, Msg, bytes[32] | ct | 1000 |
| `indcpa_dec` | indcpa.c | C | 전부 | PkeSkCt | msg | 1000 |
| `kem_keypair_internal` | kem.c | C | 전부 | bytes[32], bytes[32] | pk ‖ sk | 1000 |
| `kem_enc_internal` | kem.c | C | 전부 | Pk, Msg | ct ‖ ss | 1000 |
| `kem_dec` | kem.c | C | 전부 | KemSkCt | ss | 1000 |
| `kem_keypair_rng` | kem.c | C | 전부 | FailCall, bytes[64] | ret i8 ‖ (ret=0이면) pk ‖ sk | 1000 |
| `kem_enc_rng` | kem.c | C | 전부 | Pk, FailCall, Msg | ret i8 ‖ (ret=0이면) ct ‖ ss | 1000 |

- 변환설계서 4절의 `sp_cbd1`, `cbd`, `sp_cbd2`는 모드별 `sp_cbd`로, `crypto_kem_dec_internal`은 `kem_dec`로 시험한다 (같은 코드 경로).
- `indcpa_enc`의 `seed == NULL` 경로는 설계에서 없앴으므로 시험하지 않는다 (2-conversion-design 4절).
- `verify`, `cmov`(D)는 함수 단위 비교에서 뺐다. `kem_dec` 시험이 결과를 덮는다.

## 산출물

- [x] 이 설계서
- [x] `verify/smaug-t-ref/` (C 4개 모드 FFI, 주입 지점 2개, KAT DRBG)
- [x] `verify/smaug-t-tests/` (실행기, `cargo test`, Rust 어댑터 초안: 구현 전이라 컴파일 안 됨)
- [x] `verify/scripts/c-check.sh`, `gcov-summary.py`
- [x] `baseline/smaug-t/` (KAT, T2~T5, ACC, `SHA256SUMS`, `gen.sh`)
- [x] 메인 창 결정 반영 (ADR-0008, 10절). D-1 예외 표: `verify/smaug-t-tests/src/exceptions.rs`

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 시험 T1~T8의 입력·생성·기대 결과 출처·판정이 정해짐 | 예 | 4절 |
| 기대 결과를 C 실행으로 만들고 잠금 | 예 | `baseline/smaug-t/SHA256SUMS`, `gen.sh` |
| C가 baseline을 다시 만들어 냄 (컴파일러·새니타이저) | 예 | 8절 |
| 공개 자료 조사와 해당 여부 판단 | 예 | 7절 (Wycheproof 파일은 5단계 전 재확인) |
| 강도 측정 방법이 정해짐 | 예 | 6절 |
| 메인 창 결정 사항이 모임 | 예 | 10절 |
| 결정 반영 (예외 표, 10절) | 예 | ADR-0008, `exceptions.rs`, `cargo test` (d1_*) |
| Rust 연결 | 아니오 | 구현 전. 9절 |
