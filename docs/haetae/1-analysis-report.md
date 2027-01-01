# HAETAE Stage 1: Analysis Report

- 작성: 2026-12-12
- 상태: 승인 (2026-12-12, Jeff "권장대로"). 기준 버전 ADR-0019 승인. 결정은 11절

## 설명

HAETAE(KpqC 전자서명)의 기준 참조 코드와 명세를 정하고, 변환 환경에서 다시 빌드해 공식 KAT를 재현한다. 대상 코드의 규모와 구조, 위험 구문, 상수 시간 관점의 의심 지점, 원본 버그, 다른 구현을 파악한다. 구현은 2026-12-26에 다시 시작했다 (ADR-0021). 이 문서는 1단계만 다루고 2단계 설계는 하지 않는다.

**요약**

- 기준은 **1.2.1 패키지와 명세 261204**(2026-12-04)다. 명세 표지 해시로 서로 묶여 있다 (ADR-0019 승인).
- 공식 KAT를 WSL에서 재현했다. 판 3개(1.2.1, 1.2.0, 1.1.2)와 KpqClean_ver2, 빌드 조건 5가지, 모드 3개를 돌려 51건 모두 일치했다. UB는 나오지 않았다.
- 1.2.1 코드에는 **실행 중 부동소수 연산이 없다.** FFT는 16비트 고정소수 정수 연산이고, 가우시안·역제곱근은 96비트(48+48) 고정소수다. 따라서 ADR-0002의 "부동소수 FFT" 전제는 1.2.1에는 맞지 않는다.
- rANS는 공개값(서명)에만 쓰인다. 상수 시간의 어려운 곳은 rANS가 아니라 하이퍼볼 샘플러다. 이 샘플러는 128비트 곱셈, 거부 표본 추출, 가변 인덱스 쓰기를 쓴다.
- 결함 후보는 3건이다. 001: 결정적 서명의 정의가 명세와 코드에서 다르다. 002: 명세 그림과 본문의 노름 부등호가 다르다. 003: 1.2.0 이전 판의 결함인데, KpqClean_ver2·한성대·crates.io `kpqc`가 아직 그 판을 따른다.
- 2026-12-09에 GitHub에 순수 Rust 1.2.1 구현 **`f-hc/kpqc-haetae`**가 올라왔다. crates.io에는 아직 없지만 이름 `kpqc-haetae`를 쓴다 (9절).

## 1. 기준 버전 (ADR-0019)

| 항목 | 값 |
|---|---|
| 기준 코드 | `HAETAE-1.2.1.zip` (SHA-256 `337dc782…b83d29`)의 `reference_implementation/` |
| 명세 | "HAETAE: Shorter Lattice-Based Fiat-Shamir Signatures", **Version 261204 (v1.2.1, 2026-12-04)**, 54쪽. 표지 Integrity Hash = 위 zip |
| 기준 KAT | zip의 `kat/PQCsignKAT_haetae_mode{2,3,5}.{req,rsp}` (`kat/SHA256SUMS`와 일치) |
| 보조 | KS 표준 초안 "디지털 서명 알고리즘 HAETAE" (1.2.0 Preview, 2026-08-31, docx). 코드 주석의 `@[Algorithm NN]` 번호가 이 문서를 가리킨다 |
| 교차 확인 | 1.2.0, 1.1.2 패키지, KpqClean_ver2 `c20b422` |
| 대상 파라미터 | HAETAE-2, HAETAE-3, HAETAE-5 (코드의 mode2/3/5) |

받은 파일의 출처와 해시는 `docs/project/references.md` HAETAE 절에 있다.

### 1.1 출처

| 출처 | 내용 |
|---|---|
| kpqc.cryptolab.co.kr/haetae | 공식 사이트 (구글 사이트). "Please use the reference implementation of version 1.2.1"이라고 쓴다. 명세 4판과 코드 3판(구글 드라이브), 이전 KpqC 제출본 v0.9~v3.0 링크, KS 표준 초안 링크가 있다 |
| github.com/CryptoLabInc/HAETAE | 커밋 2개뿐이다 (`18a469e` 2026-02-04 "HAETAE-1.1.2", `743c31d` 2026-02-05). `HAETAE.zip`(= 1.1.2) 하나만 있다. 태그, 릴리스, 다른 브랜치는 없다. **1.2.0 이후 판은 GitHub에 없다** |
| 개발 저장소 | 공개되어 있지 않다. 1.2.1 `kat.sh`는 `.github/workflows/kat.yml`과 `optimized_implementation/`(AVX2, AVX-512, AES, SIMD128)을 언급한다. 배포 zip에는 `reference_implementation/`만 들어 있다 |
| kpqc.or.kr | 라운드 1 제출본(v0.9)만 있다. 최종 선정 뒤 패키지는 위 사이트로 옮겨졌다 |

### 1.2 버전 이력 (명세 부록 D, 표 5)

| 판 | 날짜 | 명세 | KAT (mode2 rsp) | 요약 |
|---|---|---|---|---|
| 3.0 | 2024-07-04 | KpqC 마지막 제출본 | — | 이번에는 빌드하지 않음 |
| 1.1.2 | 2026-02-04 | 260204 (표지 해시 = 1.1.2 zip) | `8414c29d…` | KpqC 홈페이지 발표판. 3.0과 같은 방식. 이름 HAETAE-2/3/5 |
| 1.2.0 | 2026-08-25 | 260825, 260904 (감사의 글만 추가) | `508e9664…` | 가우시안 샘플러 개정 (CDT 16비트·64항 → 83비트·166항, exp 근사 10차 다항식, 후보마다 26바이트). 키는 같고 서명이 다르다 |
| **1.2.1** | **2026-12-04** | **261204** | **`62911d37…`** | 챌린지 해시에 μ 64바이트 전부, b/b′ 스트림 카운터, 샘플러 정밀도, 둘째 거부 검사를 닫힌 공으로, 키 거부(포화, 최솟값 하나만 가중치, ν=160), 검증 키 범위 검사. 출력과 무관한 변경: 소거, 상수 시간 챌린지·키 거부, 값 장벽, 서명 디코딩 길이 검사, 잘못된 sk의 무한 루프 제거 |

- 세 판 KAT의 `pk`, `sk` 300개(모드당 100개)는 바이트까지 같다. 서명만 다르다. 1.2.1 명세는 "드물게 키 거부 변경에 걸리는 후보에서 키가 달라진다"고 쓰지만, KAT 100개에는 그런 경우가 없다.
- `.req`는 세 판 세 모드가 모두 같다 (`d0880518…`).
- 1.2.1 명세 부록 D.3은 1.2.0 코드의 결함을 스스로 적는다. 근거는 [6] Choe·Devevey "Rounding the security in HAETAE's hyperball sampler"(2026, 원고), "external report", 자체 검토다. [6]은 공개된 원문을 찾지 못했다.
- 1.2.0 개정의 계기는 Jipeng Zhang(NUS)의 질문이다 (명세 감사의 글).

### 1.3 명세·코드·KAT·구현 대응표

| 명세 | C 코드 | 서명 KAT | 이 판을 따르는 것 |
|---|---|---|---|
| 260204 (1.1.2) | `HAETAE-1.1.2.zip` = GitHub `743c31d` | `8414c29d…` / `7417b971…` / `f5e882ce…` | KpqClean_ver2 `c20b422` (`crypto_sign/HAETAE{2,3,5}/clean`, fips202 연결만 바꿈), **한성대 `kpqc-haetae-native`** (KAT 파일 해시가 같음) |
| 260825/260904 (1.2.0) | `HAETAE-1.2.0.zip` | `508e9664…` / `bb388a12…` / `3923b6a8…` | crates.io `kpqc` 0.2.1 `vendor/HAETAE` (NOTICE는 `743c31d`라고 쓰지만 코드와 서명 KAT는 1.2.0이다. VLA 제거 등 작은 수정이 있다), pqm4 `m4fstack`, `haetae_lowstack` (TCHES 2026 산출물) |
| **261204 (1.2.1)** | **`HAETAE-1.2.1.zip`** | **`62911d37…` / `90a55478…` / `a2f468ae…`** | **이 구현 (ADR-0019)**, GitHub `f-hc/kpqc-haetae` (2026-12-09) |

### 1.4 고른 이유와 주의점

- 원저자가 1.2.1을 쓰라고 한다. 1.1.2와 1.2.0에는 보안 수준을 낮추는 결함이 있다 (BUG-HAETAE-003 a, b).
- SMAUG-T(ADR-0005)처럼 "명세와 해시로 묶인 최신 짝"이다. NTRU+(ADR-0014)와 달리 명세보다 앞선 개발 브랜치는 공개되어 있지 않다. 그래서 고를 수 있는 것이 이 짝뿐이다.
- 결정적 서명은 명세 그림과 코드가 다르다. 코드와 KS 초안(`rnd = 0^32`)을 따른다 (BUG-HAETAE-001).
- 한성대 구현이 1.1.2를 따르므로, NTRU+처럼 같은 입력으로 C와 출력을 비교할 수는 없다.

## 2. 라이선스

| 대상 | 라이선스 | 근거 |
|---|---|---|
| HAETAE 1.2.1 코드 | MIT, "Copyright (c) 2026 Team HAETAE" | zip의 `LICENSE`. 파일마다 `SPDX-License-Identifier: MIT` |
| 명세 PDF | README: "The codes and the specifications are under the MIT license" | 그래도 PDF는 `reference/`에만 둔다 |
| KAT 생성기 `kat/PQCgenKAT_sign.c`, `kat_api.h` | NIST 고지 (자유 사용, 수정 사실 표시) | 파일 머리말 |
| KS 표준 초안 docx | 표기 없음 | 재배포하지 않는다 |
| KpqClean_ver2 | MIT | `LICENSE` |

→ MIT OR Apache-2.0으로 배포해도 충돌이 없다. KAT 파일은 MIT 범위 안에서 재배포할 수 있다.

## 3. 재현 빌드

- 환경: WSL2 Ubuntu, gcc 15.2.0, clang 21.1.8
- 스크립트: `tools/ref-build/haetae-kat.sh [CC] [OPT] [SRC]`, 여러 조건을 한 번에 도는 `haetae-matrix.sh [SRC]`. SRC는 `1.2.1`(기준), `1.2.0`, `1.1.2`, `kpqclean`
- 공식 빌드(CMake, `kat.sh`)와 다른 점은 하나다. KAT용 AES-256-CTR-DRBG를 OpenSSL 대신 KpqClean_ver2 `common/{rng.c,aes.c}`로 바꿨다. WSL에 OpenSSL 헤더와 CMake가 없어서다. SMAUG-T와 같은 방식이다.
- 소스 목록은 CMake와 같다. 1.2.1은 라이브러리의 `randombytes`가 `haetae_randombytes`로 이름이 바뀌어 있어 `randombytes.c`도 링크한다 (KAT 경로에서는 불리지 않음).

결과 (`.req`와 `.rsp` 모두 공식 파일과 `cmp`로 같음):

| 컴파일러, 옵션 | 1.2.1 mode2/3/5 | 1.2.0 | 1.1.2 |
|---|---|---|---|
| gcc -O0 | 통과 | 통과 | 통과 |
| gcc -O2 | 통과 | 통과 | 통과 |
| clang -O3 | 통과 | 통과 | 통과 |
| gcc -O1 + ASan + UBSan | 통과 | 통과 | 통과 |
| clang -O1 + ASan + UBSan | 통과 | 통과 | 통과 |
| KpqClean_ver2, gcc -O2 / clang -O3 | | | 통과 (1.1.2 KAT) |

- 정의되지 않은 동작은 보고되지 않았다.
- 1.2.1 라이브러리 코드의 경고는 0건이다. 경고는 KAT 도구(`PQCgenKAT_sign.c`의 쓰지 않는 변수)와 KpqClean `rng.c`에서만 나왔다. KpqClean 판에는 쓰지 않는 함수 `minmaxmask`, `cnt` 경고가 더 있다.
- 공식 KAT는 **무작위 서명**이다 (`rnd`를 DRBG에서 뽑음). 결정적 서명 KAT는 없다.
- 정수 탐침 결과는 6.1절에 있다.

## 4. 규모와 구조

기준 1.2.1: 라이브러리 C 약 6,000줄 (헤더 포함, `fips202.c`와 `randombytes.c` 제외). 이 가운데 상당 부분은 rANS 표(`encoding.c` 709줄)와 CDT 표(`sampler.c`)다. 파라미터는 `params.h`의 `#if HAETAE_MODE` 하나로 나뉜다. 파일은 모드끼리 공유한다 (NTRU+처럼 폴더를 복제하지 않음). `fips202`와 `randombytes`는 변환하지 않는다. RustCrypto `sha3`와 호출자가 주는 난수로 대체한다.

| 파라미터 | (k, ℓ) | τ | d (vk 절단) | α_h | vk | sk | 서명 |
|---|---|---|---|---|---|---|---|
| HAETAE-2 | (2, 4) | 58 | 1 | 512 | 992 | 1,408 | 1,474 |
| HAETAE-3 | (3, 6) | 80 | 1 | 512 | 1,472 | 2,112 | 2,349 |
| HAETAE-5 | (4, 7) | 128 | 0 | 256 | 2,080 | 2,752 | 2,948 |

공통: n = 256, q = 64513, η = 1, 고정소수 N = 2^13 (`HAETAE_LN`). 서명은 고정 길이이고 남는 자리는 0으로 채운다. HAETAE-5는 vk에 NTT(−2b)를 그대로 담는다.

### 4.1 함수 목록과 등급 후보

등급 기준은 SMAUG-T, NTRU+와 같다 (ADR-0009). C는 상수 시간 핵심으로 사람이 검토한다. B는 AI가 쓰고 도구로 검증한다. A는 단순한 것이다. 확정은 2단계에서 한다.

| 파일 | 함수 | 역할 | 비밀 입력 | 등급 후보 |
|---|---|---|---|---|
| `sign.c` | `crypto_sign_keypair_internal` | 키 생성, 키 거부 루프 | 예 | B |
| | `crypto_sign_signature_internal` | 서명, 거부 루프, 논스 한도 | 예 | **C** (거부 조건 조합, 부호 b) |
| | `crypto_sign_verify_internal` | 검증 | 아니오 | B |
| | `crypto_sign`, `crypto_sign_open`, 문맥 처리 | 외부 API | | A |
| `sampler.c` | `sample_gauss83` (64비트형과 32비트형) | 83비트 CDT 표본 | 예 | **C** |
| | `approx_exp`, `sample_gauss_sigma76` | exp 근사 거부, 0 후보 처리 | 예 | **C** |
| | `sample_gauss`, `sample_gauss_N` | 스트림에서 후보 소비 | 예 | B |
| | `rej_uniform`, `rej_eta` | 균등, η 표본 | rej_eta는 예 | B |
| `fixpoint.c`, `fixpoint.h` | `mul64`, `sq64`, `smulh48`, `fixpoint_mul`, `fixpoint_square(_rnd)`, `fixpoint_newton_invsqrt_scaled`, `fixpoint_mul_rnd13` | 96비트 고정소수 산술 (반올림과 절삭이 출력에 영향) | 예 | **C** (`mul_rnd13`의 부호) / B |
| `polyfix.c` | `polyfixveclk_sample_hyperball` | 하이퍼볼 표본, b·b′ | 예 | B (반복 구조) |
| | `polyfix*_round`, `*_add`, `*_sub`, `*_double`, `polyfixveclk_sqnorm2` | 고정소수 다항식 | 예 | B |
| `polyvec.c` | `polyvecmk_sk_singular_value`, `minmax`, `sqabs64` | 키 거부 함수 N̂ (FFT, 상위 m+1개 선택) | 예 | **C** |
| | `polyvecl_cneg`, `polyveck_cneg` | 비밀 비트 b로 부호 반전 (`*= 1 - 2*b`) | 예 | **C** |
| | 나머지 벡터 연산 | | 예 | B |
| `fft.c` | `fft_init_and_bitrev`, `fft` | 16비트 고정소수 복소 FFT | 예 | B |
| `poly.c` | `poly_challenge` | 챌린지 (mode2/3 마스크형, mode5 해밍 무게) | 예 (거부된 시도) | **C** |
| | `poly_uniform(_eta)`, `poly_fromcrt`, `poly_lsb`, 분해 | | 일부 | B |
| `ntt.c`, `reduce.c` | `ntt`, `invntt_tomont`, `montgomery_reduce`, `freeze*`, `caddq` | Dilithium형 NTT | 예 | B |
| `decompose.c` | `decompose_z1`, `decompose_hint`, `decompose_vk` | 상위·하위 비트 | 예 | B |
| `packing.c` | `pack/unpack_vk`(범위 검사), `pack/unpack_sk`, `pack/unpack_sig`(패딩, 길이) | 직렬화 | sk는 예 | B |
| `encoding.c`, `rans_byte.h` | `encode_h`, `decode_h`, `encode_hb_z1`, `decode_hb_z1`, rANS | 서명 압축 | 아니오 | B (정규성 검사가 핵심) |
| `ct.h`, `secure_clear.h` | 값 장벽, 소거 | | | A (`zeroize`, 공통 장벽) |
| `symmetric-shake.c` | SHAKE128/256 스트림 | | | A |

### 4.2 SMAUG-T, NTRU+와 공통으로 쓸 부분

SHAKE(`sha3`), 소거(`zeroize`), 값 장벽(공통 설계 6.2절)은 그대로 쓴다. 서명 트레이트 연결은 새로 만든다 (KEM만 있었음). NTT와 Montgomery 축소는 NTRU+와 모양이 비슷하다. 그러나 q = 64513, n = 256 Dilithium형이라 코드를 함께 쓰기는 어렵다. 고정소수·FFT·rANS·가우시안은 모두 새로 쓴다.

## 5. 구현에 걸리는 점

### 5.1 부동소수와 고정소수

- **실행 중 부동소수 연산은 없다** (`grep double|float` 결과, 주석과 상수식만 나옴).
- `params.h`의 B0, B1, B2, γ, √(nm)는 `double` 상수다. 이 값으로 만든 `B0SQ = (uint64_t)(B0*B0)`, `HAETAE_SV_BOUND`, 반지름 상수 `(uint64_t)(B0*LN + SQNM/2) << …`는 C에서 컴파일 시간 상수가 된다. Rust에서는 `const`에서 `f64` 연산이 가능하다(1.82+). 하지만 반올림이 같다는 보장을 테스트로 고정한다. 정수 리터럴로 적는 쪽이 안전하다 (BUG-HAETAE-002).
- 1.1.2의 키 거부는 비밀 정수를 `double` 상수와 비교했다. 1.2.1은 정수 비교로 바꿨다 (BUG-HAETAE-003 e). 한성대 Rust도 정수 상수(`GAMMA_SQUARED_TIMES_N`)를 쓴다.
- FFT는 `int32` 고정소수(16비트 소수부)다. 반올림 곱셈 `_mulrnd16`의 결과가 키 거부 판정에 들어간다. 그래서 비트까지 같게 옮겨야 키가 같아진다.
- 고정소수 `fp96_76`은 48비트 두 개(소수 76비트)다. `fixpoint_square`(절삭)와 `fixpoint_square_rnd`(반올림)는 일부러 다르다. 주석에 "rounding here would change the outputs"라고 적혀 있다. 등급 C로 둔 이유다.

### 5.2 하이퍼볼 표본 추출

- 구조: (k+ℓ)개 스트림에서 가우시안 표본을 뽑는다. 첫 두 스트림은 n+1개를 뽑아 하나씩 버린다. 제곱합 s를 구하고, Newton 7회로 1/√s를 근사한다. 각 표본에 ⌊BN + √(nm)/2⌋/√s를 곱해 13비트 고정소수로 반올림한다. 노름이 (BN)²를 넘으면 처음부터 다시 한다.
- 가우시안: 후보 하나에 26바이트를 쓴다 (83비트 CDT 난수, 48비트 거부 난수, 72비트 소수 잡음). 83비트 CDT는 64비트 상한·하한 비교로 처리한다. 32비트 대상에는 28/28/27비트 limb형이 따로 있다 (`#if UINTPTR_MAX <= UINT32_MAX`). 이유는 gcc가 32비트 x86에서 64비트 비교를 분기로 만들기 때문이라고 주석이 쓴다.
- 128비트 곱셈: `smulh48`, `mul64`, `sq64`는 `__int128`이 있으면 그것을 쓰고, 없으면 32비트 쪼갬형을 쓴다. 두 형은 출력이 같다 (`smulh48`의 이중 올림이 한 번 올림과 같음을 손으로 확인). Rust는 `u128`/`i128`을 어디서나 쓸 수 있다. 하지만 32비트 대상에서는 컴파일러 내장 함수(`__multi3`)로 바뀐다. 이 함수의 상수 시간 여부와, Cortex-M3처럼 `UMULL`이 일찍 끝나는 코어 문제는 ct-study L3 검사 대상이다.
- 스택: `samples[n(k+ℓ)]`가 `fp96_76`(16바이트)이라 모드5에서 45 KB다 (5.5절).

### 5.3 rANS 엔트로피 부호화

- Giesen의 rANS 바이트형이다. 상태는 32비트, L = 2^23, 빈도 정밀도는 2^10. 부호화 대상은 HB(z1)과 h이고, 둘 다 **서명에 공개되는 값**이다. 그래서 부호화의 가변 시간은 문제가 아니다.
  - 예외가 하나 있다. 크기 초과로 `pack_sig`가 실패하면 그 시도는 버려진다. 하지만 이 z는 이미 거부 검사를 통과했으므로 분포가 비밀과 무관하다 (서명과 같이 모사 가능). 그래서 공개로 본다.
- 정규성(강한 위조 불가능성): 명세 5.4절은 다섯 가지를 요구한다. 0 패딩, 정확한 기호 수, 정확한 바이트 수, 초기 상태 ∈ [L, 2^8 L), 끝 상태 = L. 1.2.1 `unpack_sig`/`decode_*`는 다섯 가지를 모두 검사한다. 하위 비트 LB(z1)은 `int8` 그대로라 [−128, 128)과 일대일이다. 그래서 서명 인코딩은 하나로 정해진다고 본다. 3단계에서 비정규 변형 벡터(초기 상태 범위 밖, 패딩 비0, 길이 바이트 조작)로 확인한다.
- 1.0의 rANS 비트 뒤집기 공격(HUFU 팀)과 버퍼 넘침(Saarinen)은 2.0에서 고쳐졌다 (v3.0 명세 8절). 1.2.1은 버퍼 끝 검사(`RansDecAdvance`의 `end`)를 유지한다.
- C의 `encode_h`, `encode_hb_z1`은 VLA(`uint8_t encoding[size_h]`)를 쓴다. Rust에서는 고정 배열로 쓴다.

### 5.4 결정적 서명과 무작위 서명

- 내부 서명은 항상 32바이트 `rnd`를 받는다. `seed_ybb = SHAKE256(K ‖ rnd ‖ μ)`다.
- 무작위 서명(외부 API, KAT)은 `rnd`를 RNG에서 뽑는다. 결정적 서명은 KS 초안대로 `rnd = 0^32`다. 명세 1.2.1 그림의 `H_gen(K, μ)`와는 다르다 (BUG-HAETAE-001).
- 문맥 문자열은 255바이트까지다. μ = SHAKE256(vk ‖ |ctx| ‖ ctx ‖ m) (64바이트). 빈 문맥도 길이 바이트 0을 넣는다.
- 서명은 실패할 수 있다. 1.2.1은 논스 2^16개를 다 쓰면 `-1`을 돌려준다. 정상 키에서는 무시할 만한 확률이다.

### 5.5 크기와 스택

키와 서명 크기는 4절 표에 있다. 스택은 gcc -O2 `-fstack-usage`로 잰 함수별 프레임을 호출 사슬로 더해 어림했다 (인라인 포함, 대략값):

| 연산 | HAETAE-2 | HAETAE-3 | HAETAE-5 | 큰 항목 |
|---|---|---|---|---|
| 키 생성 | 약 26 KB | 약 44 KB | 약 55 KB | `keypair_internal` 프레임 + `sk_singular_value` 5 KB |
| 서명 | 약 98 KB | 약 147 KB | 약 185 KB | `signature_internal` 66/103/132 KB + 하이퍼볼 25/37/46 KB + `sample_gauss_N` 7 KB |
| 검증 | 약 37 KB | 약 60 KB | 약 75 KB | `verify_internal` + `unpack_vk` |

- 데스크톱 기본 스택(주 스레드 8 MiB, 생성 스레드 2 MiB)에서는 문제가 없다. 임베디드 `no_std`에는 너무 크다. 참고로 `haetae_lowstack`(TCHES 2026)은 HAETAE-5 서명을 Cortex-M4에서 약 12 KB로 줄였다. 다만 1.2.0 기반이고 출력은 1.2.0과 같다고 쓴다.
- NTRU+ 4단계에서 키 생성 스택을 줄인 경험이 있다 (d27383f). HAETAE는 그보다 훨씬 크다. 2단계에서 목표 스택을 정해야 한다 (12절).

### 5.6 no_std와 상수 시간에서 어려운 곳

| 곳 | 어려움 |
|---|---|
| 서명 스택 (최대 약 185 KB) | `no_std` 대상에서 넘친다. 힙(`alloc`)을 허용할지, 스트리밍으로 줄일지 정해야 한다 |
| 32비트 대상의 CDT 형 선택 | C는 `UINTPTR_MAX`로 고른다. Rust는 `cfg(target_pointer_width)`로 고르거나 limb형 하나만 쓴다. 두 형의 출력이 같은지 테스트한다 |
| `u128`/`i128` 곱셈 | 32비트 대상에서 내장 함수 호출. ct-study L3 |
| 비밀 비트 b의 부호 반전 | `*= 1 - 2*b`에 값 장벽이 없다. 컴파일러가 분기로 만들 수 있는지 본다 |
| 거부 조건 조합 `reject1 \| reject2` | 명세 그림 14는 "constant time"을 요구한다. 산술로 만들었지만 장벽이 없다 |
| 거부 표본 추출 반복 | 키 거부, 하이퍼볼, 가우시안 후보, rej_eta, 서명 반복. 모두 "버린 후보에만 의존"하는 공개 반복 (근거는 설계서 3.2절) |
| 가우시안 수락 위치 | `r[coefcnt]`에 쓰는 주소가 수락 개수에 따라 달라진다 (L2). 수락 여부는 버린 후보에만 의존한다 |

### 5.7 RustCrypto `signature` 트레이트

현재 판은 `signature` 3.0.0이다 (2026-05-02, MSRV 1.85). 맞출 때 생길 문제는 이렇다.

1. **문맥 문자열:** `Signer::try_sign(&self, msg)`에는 문맥 인자가 없다. ML-DSA 크레이트처럼 트레이트는 빈 문맥으로 하고, 문맥은 고유 메서드로 줄지 정해야 한다.
2. **결정적 서명과 무작위 서명:** `Signer`(결정적, `rnd = 0^32`)와 `RandomizedSigner`(`rand_core` `TryCryptoRng`)를 둘 다 줄지 정한다. KAT는 무작위 쪽이므로, 정해진 `rnd`를 넣는 hazmat 경로도 필요하다.
3. **서명 실패:** 서명이 `-1`을 낼 수 있으므로 `try_sign`의 `Error`로 돌려준다.
4. **서명 타입:** 고정 길이 바이트열(`SignatureEncoding`, `Repr = [u8; N]`)로 둘지, 파싱(rANS 복호)까지 하는 타입으로 둘지 정한다. 파싱을 `TryFrom`에서 하면 잘못된 서명을 일찍 거른다. 하지만 C는 검증 안에서 거부하므로 3단계 비교 방식이 달라진다.
5. **검증 키 범위 검사:** C 1.2.1은 `verify`에서 범위를 거부한다. Rust에서 `VerifyingKey::try_from`에서 거부하면 같은 결과지만 단계가 다르다. NTRU+의 정규 인코딩 검사 결정(ADR-0015)과 맞춘다.
6. **서명 키 검사:** C는 sk를 검사하지 않는다 ("trusted input"). Rust에서 `SigningKey::try_from`이 η 범위와 내장 vk를 검사할지 정한다.
7. **메시지 스트리밍:** μ는 SHAKE로 vk‖ctx‖m을 흡수하므로 나눠 넣을 수 있다. `signature` 3.0의 다중 조각 트레이트(`MultipartSigner` 계열)에 맞출 수 있는지는 2단계에서 API 문서로 확인한다.
8. **`Keypair`:** sk가 vk를 품고 있으므로 `Keypair` 구현은 쉽다.

## 6. 위험한 구문 (방법론 1.8의 구문 색)

| 색 | 위치 | Rust에서 다룰 방법 |
|---|---|---|
| 노랑: `#if HAETAE_MODE` 분기 | `params.h`, `sign.c`(d=1과 d=0 키 생성), `poly_challenge`(mode2/3과 mode5 알고리즘이 다름), `packing.c`(15/16비트), `fixpoint.c`(시작값) | 파라미터 트레이트. 모드5의 다른 알고리즘은 별도 함수 |
| 노랑: `goto reject` 루프 | `sign.c` 키 생성과 서명 | `loop` |
| 노랑: VLA | `encoding.c` `uint8_t encoding[size_h]` | 고정 배열 |
| 노랑: `__int128` 확장 | `fixpoint.h` (`__extension__ typedef`) | `i128`/`u128` |
| 노랑: `volatile` 장벽과 소거 | `ct.h`, `secure_clear.h` (volatile 함수 포인터 `memset`) | 공통 설계 6.2절 장벽, `zeroize` |
| 노랑: 컴파일 시간 `double` 상수식 | `params.h` (`B0SQ`, `SV_BOUND`, 반지름) | 정수 상수 + 테스트 (BUG-HAETAE-002) |
| 구현 정의: 음수의 오른쪽 시프트 | `fix_round`, `decompose_*`, `caddDQ2ALPHA`, `smulh48` 쪼갬형 | Rust `>>`는 산술 시프트라 같다 |
| 의도한 감김 | `reject1 = (B1SQ·LN² − sqnorm) >> 63`, `cdt_lt`의 부호 없는 뺄셈, `__cneg` | `wrapping_*` |
| 경고: 절삭과 반올림이 섞임 | `fixpoint_square` 절삭, `_rnd` 반올림, `fixpoint_mul` 반올림 | 함수 이름으로 구분. 단위 테스트로 C와 비트까지 비교 |

빨강 구문(스레드, 인라인 어셈블리, 포인터와 정수 변환, 힙)은 기준 코드에 없다.

### 6.1 정수 탐침 결과 (1.2.1)

`tools/ref-build/haetae-intprobe.sh`로 clang `-fsanitize=undefined,unsigned-integer-overflow,implicit-conversion`을 켜고 1.2.1 KAT 100개를 세 모드 모두 돌렸다. KAT 도구, KpqClean DRBG, fips202는 뺐다. 결과 로그는 `reference/build/haetae-1.2.1/intprobe/`에 있다.

- **정의되지 않은 동작은 없다.** 부호 있는 넘침과 시프트 오류는 0건이다. 아래는 모두 C가 감김이나 잘림에 일부러 기대는 곳이다.
- 서로 다른 위치: 모드 2와 3은 39곳, 모드 5는 36곳이다. 모드 5에만 `poly.c` 361–366(챌린지 τ=128 경로), `polyfix.c:294`, `packing.c:358`이 나오고, 모드 2와 3에만 `poly.c` 267–332, `packing.c` 500–501이 나온다.

| 묶음 | 위치 | 내용 | Rust에서 |
|---|---|---|---|
| 상수 시간 마스크 | `poly.c` 267, 274, 321–332, 361–366, `polyvec.c` 560–565, `sampler.c` 328–339, 463, 511–512, `encoding.c` 696 | `0u - x`, `-(uint64_t)b`, 빌린 비트를 `>> 63`으로 꺼냄 | `wrapping_sub`, `wrapping_neg`. 마스크 함수로 모은다 |
| 노름 차이 | `sign.c` 312, 326 | 거부 검사의 `상한 − 노름`이 음수가 되면 감기고, 그 최상위 비트가 거부 비트다 | `wrapping_sub` 뒤 `>> 63`. 의미를 주석으로 남긴다 |
| 음수 제곱 | `polyvec.c` 320, 383 | `int32`를 `uint64`로 바꿔 제곱한다. 2^64를 법으로 보면 값이 같다 | `i64` 제곱이나 `unsigned_abs()`로 바꿔 감김을 없앤다 |
| 고정소수 | `fixpoint.c` 10, 11, 59, `fixpoint.h` 71, 85 | `__int128` 곱의 하위 64비트를 취한다. 48비트 limb 올림에서 감긴다 | `u128` 뒤 `as u64`, `wrapping_add` |
| 몽고메리 | `reduce.c:24` | `int64`를 `int32`로 잘라 하위 32비트를 취한다 | `as i32` (Rust에서도 잘림이 정의되어 있다) |
| 바이트 묶기 | `packing.c` 358, 500, 501, `polyfix.c:294`, `poly.c:385`, `symmetric-shake.c` 13, 25, `decompose.c:30`, `sampler.c:118` | 하위 바이트만 쓰는 저장. nonce는 `t[0] = nonce; t[1] = nonce >> 8`이라 값이 그대로 보존된다 | `as u8`, `as u32` 명시 |

이 표는 2단계에서 "C가 감김에 기대는 곳" 목록으로 쓴다. 디버그 빌드의 넘침 panic을 피하려면 모두 명시적 `wrapping_*`이나 캐스트가 필요하다.

### 난이도 판정

| 기준 | 판정 | 근거 |
|---|---|---|
| 구문 | L2 | 노랑이 많고 빨강은 없음 |
| 환경 | L1 | 입력만 받아 출력을 냄. 난수는 호출자가 줌 |
| 규모 | L2 | 약 6,000줄 (표 포함). NTRU+의 약 5배 |
| **종합** | **L2** (규모와 고정소수 정밀도 때문에 NTRU+보다 무겁다) | |

## 7. 상수 시간 관점

### 7.1 원본이 한 일 (1.2.1)

- `ct.h`: volatile 0과 XOR하는 값 장벽(`ct_value_barrier_u64/i32`). mlkem-native와 같은 방식이다. 쓴 곳은 CDT 32비트형, 가우시안 수락 마스크, 키 거부 포화·`minmax`·최솟값 선택, 챌린지 수락 마스크다. 주석마다 "clang -O1/-Os x86-64" 또는 "-march=i386"에서 분기가 생겼다고 근거를 적었다.
- `secure_clear.h`: volatile 함수 포인터로 `memset`. 키 생성과 서명의 비밀 버퍼, XOF 상태, 가우시안 표본을 지운다. 다항식 연산의 임시값은 지우지 않는다 (mlkem-native 방침).
- 명세 5.1절: 키 거부의 상위 m+1개 선택과 가중치를 분기 없이 한다. 5.3절: 거부 검사는 정확한 정수 비교다.
- 공식 사이트의 1.2.1 설명은 "constant-time code on 32-bit targets and clearing of secret values"를 든다.
- SUPERCOP `declassify` 표시(NTRU+ `main`에 있던 것)는 **없다**. 공개로 볼 지점은 ct-study가 직접 정해야 한다.

### 7.2 의심 지점 (1.2.1)

| 위치 | 내용 | 1차 판단 |
|---|---|---|
| `sign.c:99`, `112` 키 거부 `goto reject` | N̂(s) > 경계면 다시 뽑음 | 버린 키에만 의존. 반복 횟수는 공개 |
| `poly.c:244` `rej_eta` (expandS) | 비밀 시드 스트림의 바이트 < 243 판정과 소비량 | Dilithium과 같은 유형. 버린 바이트에만 의존 |
| `polyfix.c:283` 하이퍼볼 `do-while` | y의 노름 거부 | 버린 y에만 의존 |
| `sampler.c` `sample_gauss` `coefcnt += accepted`, `r[coefcnt]`, `dont_write_last` 분기 | 수락 개수에 따라 쓰는 주소와 분기 | 수락 여부는 버린 후보에만 의존. L2 도구는 표시할 것이다 |
| `sampler.c` `sample_gauss83` 64비트형 | `CDT83_LO[i] > rand_lo` 비교 | 64비트 대상에서 `setcc`이면 안전. 32비트에서는 limb형. Rust에서 어느 형을 쓸지가 2단계 결정 |
| `sampler.c` `approx_exp` / `smulh48` | `i128` 곱셈 10회 | ct-study L3 (32비트 내장 함수, M3 `SMULL`) |
| `polyvec.c` `polyvecl_cneg`, `polyveck_cneg` | 비밀 b로 `*= 1 - 2*b`, 장벽 없음 | **ct-study 1순위 후보.** 곱셈이면 안전, 분기나 `cmov`면 확인 |
| `fixpoint.c` `fixpoint_mul_rnd13` | `(1 - 2*sign) * res`, sign은 가우시안 부호(비밀) | 위와 같다 |
| `fixpoint.c` `fixpoint_unsigned_signed_mul` | 부호 비트로 `__copy_cneg` 두 번 | 마스크 산술. 확인 대상 |
| `sign.c:312-334` `reject1 \| reject2`, `b & 2` | 거부 판정. 결과(재시도)는 공개, 두 조건 중 어느 것인지는 비밀 | 명세가 상수 시간을 요구한다. 단락 평가가 생기는지 본다 |
| `poly.c:341` 챌린지 `while (i < N)` | 둘째 블록이 필요한지만 샌다 (원저자 주석: 모드3에서 확률 약 2^−35) | 원저자가 받아들임. 거부된 시도의 c만 관련 |
| `packing.c` `pack_sig` 실패 → 재시도 | 서명 크기 초과 | 공개 (5.3절) |
| 검증 전체 | 입력 공개 | 해당 없음 |

### 7.3 알려진 공격과 문제

- 1.0 버퍼 넘침(Saarinen 2023), rANS 비트 뒤집기(HUFU 팀 2023), 하이퍼볼 제곱합 초기화 누락(원저자, 7차 워크숍)은 2.0에서 고쳐졌다 (v3.0 명세 8절).
- 6차 KpqC 워크숍에서 Lee 외가 1.0 비마스킹 구현의 부채널 취약점을 발표했다 (v3.0 명세 8절). 원저자는 마스킹으로 답했다 (v3.0 부록 B). 원문은 찾지 않았다. 전력 분석이라 이 프로젝트의 범위(시간 경로) 밖이다.
- 정밀도: Jipeng Zhang의 질문에서 1.2.0 샘플러 개정이 나왔다. [6] Choe·Devevey(2026, 원고)에서 1.2.1 개정이 나왔다.
- 시간 경로(캐시, 분기) 부채널 논문은 찾지 못했다. 2단계 전에 ePrint를 더 찾을지는 Jeff가 정한다 (11절).
- `haetae_lowstack` 패치 노트(2026-10-26): 그 저장소의 M0+/AVR 포팅에서 HAETAE-5 서명에 보안 관련 결함이 있었다 (Deakin대 보고). 참조 코드와는 무관하다.

## 8. 다른 구현

| 구현 | 따르는 판 | 비고 |
|---|---|---|
| 한성대 `kpqc-haetae-native` (yulim4hyoung/kpqc-rust `3748ed7`, 2026-09-30) | **1.1.2** | 포함된 KAT 파일 3개가 1.1.2 공식 KAT와 해시까지 같다. 설명: "Targets KpqClean_ver2 HAETAE2/3/5 KAT". 약 7,700줄. `forbid(unsafe_code)`, `zeroize` 일부, `libcrux-sha3` 4중 SHAKE. 값 장벽(`black_box`)과 `no_std`는 없다. μ 앞 32바이트만 쓰는 것, b 스트림 재사용 등 BUG-HAETAE-003 a–c를 1.1.2 KAT 재현을 위해 그대로 옮겼다. `polyvec.rs:500`에 `f64::sqrt`가 있는데 호출되지 않는 보조 함수다. 이 창에서는 빌드하지 않았다 (NTRU+와 같은 이유) |
| KpqClean_ver2 `c20b422` (2026-06-24, "Update 2026-01-30 version") | **1.1.2** | 1.1.2와 다른 점은 fips202 API 연결(`symmetric-shake.c`, `symmetric.h`), `api.h`의 NIST 5인자 래퍼, `sign.c`의 `#undef`뿐이다. KAT 재현 확인 (3절) |
| crates.io `kpqc` 0.2.1 (2026-10-09) | **1.2.0** | C를 `cc`로 빌드하는 래퍼다. `THIRD_PARTY_NOTICES.md`는 GitHub `743c31d`(1.1.2)라고 쓰지만, 코드는 1.2.0 샘플러이고 시험 KAT 서명도 1.2.0과 같다 (1.1.2와는 다름). 정적 확인만 했다 |
| **GitHub `f-hc/kpqc-haetae`** (`7b3b4c3`, 2026-12-09, Apache-2.0 / MIT) | **1.2.1** | 순수 Rust, `Cargo.toml` 이름 `kpqc-haetae` 1.0.0, edition 2024, MSRV 1.100. 1.2.1 공식 KAT 300개 재현을 주장한다 (시험 데이터 해시가 공식 KAT와 같음). `deny(unsafe_code)`이지만 SIMD 모듈에 `unsafe`가 있다 (AVX2, NEON). `no_std`가 아니다 (`Vec`). `signature` 트레이트도 쓰지 않는다. 값 장벽은 `core::hint::black_box`. 커밋 두 개, 별 0개. **crates.io에는 아직 없다** (2026-12-12 확인) |
| `smallhaetae/haetae_lowstack` (TCHES 2026 산출물) | 1.2.0 | C, Cortex-M4/M0+/AVR/MSP430 저스택 구현. pqm4 `m4fstack`에 들어감. 스택 비교 자료 |
| pqm4, mupq, SUPERCOP | pqm4 `m4fstack`은 1.2.0 (`haetae_lowstack` README 기준). 나머지는 확인하지 않음 | GitHub 코드 검색 결과에 나옴. 이번에는 받지 않았다 |

**비교할 때 주의할 점:** 한성대 HAETAE는 1.1.2이고 C 기준은 1.2.1이다. 그래서 같은 입력으로 출력을 비교하는 방식은 쓸 수 없다 (키는 같고 서명은 다름). 단, BUG-HAETAE-003 e(비밀값의 double 비교)는 한성대 구현에는 없다 (정수 상수).

## 9. 크레이트 이름

| 후보 | crates.io (2026-12-12) | 판단 |
|---|---|---|
| `haetae` | 사용 중 (로봇 보안 스택, 0.0.1) | 불가 |
| `kpqc-haetae` | 비어 있음. 하지만 **GitHub `f-hc/kpqc-haetae`가 이 이름의 1.0.0을 준비 중** | 비권장. 먼저 올라오면 충돌하고, 올라오지 않아도 혼동된다 |
| `haetae-sig` | 비어 있음 | **권장.** 기존 두 크레이트(`smaug-t`, `ntru-plus`)처럼 알고리즘 이름을 앞에 둔다. `-sig`는 서명임을 밝힌다 |
| `haetae-dsa` | 비어 있음 | 대안. ML-DSA, SLH-DSA와 같은 접미사. KS 초안 제목이 "디지털 서명 알고리즘"이라 뜻은 맞다 |
| `haetae-pq`, `pqc-haetae`, `haetae-kpqc`, `haetae_sig` | 비어 있음 | 이점이 없다 |

이름 선점(빈 0.0.0 게시)은 하지 않는다. 기존 두 크레이트도 실제 릴리스 때 이름을 썼다.

**결정 (2026-12-12, Jeff):** `haetae-sig`. 선점하지 않는다. 릴리스 직전에 다시 비어 있는지 확인한다.

## 10. 원본 버그

| 번호 | 대상 | 요약 | 상태 |
|---|---|---|---|
| BUG-HAETAE-001 | 명세 261204 그림 8, 14 vs 코드·KS 초안 | 결정적 서명이 명세에서는 `H_gen(K, μ)`, 코드와 KS 초안에서는 `rnd = 0^32`다. 출력이 다르다 | 기록. 원저자 알림 초안 작성 (`upstream-notice-draft.md` 1) |
| BUG-HAETAE-002 | 명세 261204 그림 14, 15 vs 5.3절·코드 | 노름 경계를 그림은 `< B`(실수)로, 본문과 코드는 `≤ ⌊B²⌋`(정수)로 적는다 | 기록. 001과 같은 이슈로 알림 초안 작성 |
| BUG-HAETAE-003 | 1.1.2, 1.2.0 코드 (KpqClean_ver2, 한성대, `kpqc` 0.2.1) | μ 절단, b 스트림 재사용, vk 범위 미검사, 키 거부, 비밀 double 비교 등 9건 | 원본 1.2.1에서 수정됨 (명세 부록 D.3). 따로 알리지 않음 (11절 3b) |
| BUG-HAETAE-004 | 코드 1.2.1 `sign.c` 논스 한도 경로 | 한도에 걸려 빠질 때 마지막 거부 시도의 NTT(⌊y1⌉)가 지워지지 않는다. 잘못된 서명 키에서만 생김 (14.1절) | 기록. 알리지 않음 (Jeff 2026-12-26) |
| BUG-HAETAE-005 | KS 초안 1.2.0 Preview vs 코드 | D.3에 없는 여덟 곳 (NTT 첫 영, 챌린지 입력, UnpackSK, LowBits 부호, 검증의 mod, PackSIG 실패, 가우시안 마지막 원소, b′ 한 비트) (14.1절) | 원본에 알림 (2026-12-26, https://github.com/CryptoLabInc/HAETAE/issues/2) |

기준 코드(1.2.1)의 동작 결함은 이번 1단계 범위(대조, 산탄 검사, KAT 행렬, 정수 탐침)에서 찾지 못했다. 1.2.1 줄 단위 전수 대조는 구현을 다시 시작할 때 한다 (11절 4).

## 11. Jeff 결정 (2026-12-12)

아래 다섯 가지를 모두 권장대로 정했다 (Jeff "네, 권장대로", 메인 창 전달). 3b는 2026-12-13에 바꿨다 (Jeff "네, 수정안으로").

| 번호 | 결정 |
|---|---|
| 1 | ADR-0019 승인. 기준은 1.2.1과 명세 261204 |
| 2 | 크레이트 이름 `haetae-sig`. 선점하지 않는다 |
| 3a | BUG-HAETAE-001, 002를 원저자에게 알린다. `CryptoLabInc/HAETAE` GitHub 이슈 초안을 쓰고, 게시는 Jeff가 한다 (`upstream-notice-draft.md` 1) |
| 3b | (2026-12-13 변경) BUG-HAETAE-003은 따로 알리지 않는다. 원저자가 1.2.1에서 고치고 부록 D.3에 공개했으므로 옛 판 구현에 알릴 의무는 없다 (NTRU+와 같은 방침). 한성대 kpqc-rust에는 판 정보를 나중에 따로 알린다. crates.io `kpqc`와 KpqClean_ver2에는 알리지 않는다. 12-12 결정(세 곳에 짧게 알림)은 이것으로 바뀌었다 |
| 4 | 보강은 정수 탐침만 지금 한다 (6.1절). 줄 단위 전수 대조와 부채널 ePrint 검색은 구현을 다시 시작할 때 한다 |
| 5 | `f-hc/kpqc-haetae`가 있어도 구현은 계획대로 뒤로 미룬다. 그때까지 관찰하고, 구현을 다시 시작할 때 진행 여부를 다시 판단한다  **(2026-12-26 바뀜: ADR-0021로 지금 구현을 다시 시작한다. Jeff는 `f-hc/kpqc-haetae`가 있어도 진행하기로 확인했다)** |

아래는 결정 전에 올린 질문이다 (기록용).


1. **ADR-0019 승인:** 기준을 1.2.1과 명세 261204로 할지.
2. **크레이트 이름:** `haetae-sig`(권장) / `haetae-dsa` / `kpqc-haetae`.
3. **알림:** 아래 어느 것도 아직 하지 않았다.
   - BUG-HAETAE-001, 002를 원저자(명세 표지의 연락처)에게 알릴지. 001은 결정적 모드의 상호 운용에 영향이 있다.
   - BUG-HAETAE-003 a–c(보안 관련)를 KpqClean_ver2, 한성대 팀, crates.io `kpqc` 관리자에게 알릴지. NTRU+ 때는 "판이 늦은 것은 결함이 아니다"라고 정했다. 하지만 이번에는 늦은 판에 원저자가 인정한 보안 결함이 있다.
4. **1단계 보강 범위:** 2단계 전에 할지 정한다. (a) 정수 탐침(`haetae-intprobe.sh`), (b) 1.2.1 명세·코드 줄 단위 전수 대조, (c) HAETAE 부채널 ePrint 검색(원문은 Jeff가 받아 줌). 권장은 (a)만 지금 하고, (b)와 (c)는 구현을 다시 시작할 때 하는 것이다.
5. **f-hc/kpqc-haetae와의 관계:** 같은 판을 따르는 순수 Rust 구현이 이미 있다. 이 프로젝트의 차별점은 `no_std`, `signature` 트레이트, 상수 시간 검증 기록, 방법론 문서다. 그래도 진행할지, 관찰만 할지 정한다.

## 12. 2단계로 넘기는 결정 사항

1. 서명 스택 목표와 `no_std` 범위: 힙 허용(`alloc` 기능), 스트리밍 하이퍼볼, 또는 데스크톱 전용.
2. `signature` 트레이트 연결: 문맥, 결정적과 무작위, 서명 타입의 파싱 시점, vk·sk 검사 위치 (5.7절).
3. 32비트 대상의 CDT 형 선택과 `u128` 곱셈 처리.
4. 값 장벽 범위: C에 장벽이 있는 곳에 더해, `cneg`, `mul_rnd13`, 거부 조건 조합에도 넣을지.
5. 고정소수 상수(`B²`, 반지름, `SV_BOUND`)를 정수 리터럴로 고정하고 C 값과 비교 테스트.
6. 모드5의 다른 챌린지 알고리즘과 d = 0 키 생성을 파라미터 트레이트로 표현하는 방법.
7. 계산기 API 의견(`dev/calc` 브랜치 `docs/calc/API-feedback.md`) 반영.

## 13. 산출물

- [x] 이 보고서
- [x] `docs/project/references.md` HAETAE 절 (받은 파일의 출처와 해시)
- [x] `tools/ref-build/haetae-kat.sh`, `haetae-matrix.sh` (재현 빌드와 KAT 비교)
- [x] `bugs/BUG-HAETAE-001.md`, `002.md`, `003.md`
- [x] ADR-0019 기준 버전 (제안)
- [x] `tools/ref-build/haetae-intprobe.sh` (6.1절)
- [x] `upstream-notice-draft.md` (BUG-HAETAE-001·002 원저자용. 003은 보내지 않음)
- [x] 1단계 보강 (14절, 2026-12-26): 줄 단위 대조, 부채널 문헌, 다른 구현과 원본 재확인. BUG-HAETAE-004, 005

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 범위와 목표가 합의됨 | 예 | ADR-0001, 0002, 0021 |
| 원본이 변환 환경에서 재현됨 | 예 | 3절. 판 3개 + KpqClean_ver2, 빌드 조건 5가지, 모드 3개, 51건 일치 |
| 대상 코드 전체가 파악됨 | 예 | 4~7절, 정수 탐침 6.1절. 줄 단위 전수 대조는 구현 재개 때 하기로 정함 (11절 4) |
| 원본 버그가 기록되고 처리 방침이 정해짐 | 예 | 10절, `bugs/`, 알림 초안 (게시는 Jeff) |
| 라이선스가 확인됨 | 예 | 2절 |
| 기존 구현과 비교됨 | 예 | 8절 (모두 정적 확인. 빌드하지 않음) |
| 기준 버전이 승인됨 | 예 | ADR-0019 승인 (2026-12-12) |

## 14. 1단계 보강 (2026-12-26)

11절 결정 4에서 "구현을 다시 시작할 때 한다"고 남긴 두 가지와, 다른 구현 재확인이다. ADR-0021로 구현을 다시 시작해서 했다.

### 14.1 줄 단위 대조 (1.2.1 코드 vs 명세 261204, KS 초안)

키 생성·검증·부호화·해시(1부)와 서명·표본기·고정소수·거부 검사(2부)로 나눠 대조했다. 대조 표: `reference/build/haetae-1.2.1/compare/compare-part{1,2}.md` (공개하지 않음). 계산으로 확인한 것: rANS 빈도 표 합(세 모드 모두 1024), `rej_eta`와 KS RejEta (차이 0), c·s의 NTT 계산이 정확한 중심화 곱(307,200계수, 차이 0), Newton 시작값과 정수 경계 ⌊B²⌋, ⌊B′²⌋, 반지름 상수가 정확한 값과 같음 (세 모드).

| 분류 | 1부 | 2부 | 내용 |
|---|---|---|---|
| 일치 | 12 | 14 | 크기(표 1~3), vk 범위 검사(d = 1, 0), 서명 복호의 정규성 다섯 가지, 문맥 255 B, 스트림 도메인 분리, 거부 검사 경계 등 |
| 표기만 다름 | 7 | 4 | 그림 8의 노름 부등호 (BUG-HAETAE-002에 추가) 등 |
| 명세가 정하지 않음 | 10 | 6 | 아래 표 |
| 출력이 달라짐 | 5 | 3 | **모두 KS 초안 쪽** (BUG-HAETAE-005). 명세 261204와 C 사이에는 없다 |
| 코드 결함 | 0 | 1 | BUG-HAETAE-004 (경미) |
| KS 초안이 옛 판 | 3 | 6 | 모두 명세 부록 D.3에 있는 변경 |

**결론: 1.2.1 코드는 명세 261204와 출력이 다른 곳이 없다.** 이미 알려진 BUG-HAETAE-001, 002 말고는. 다만 명세만으로는 구현할 수 없는 세부가 많다. 그 세부는 KS 초안이 주는 경우가 있지만 KS 초안에는 별도 오류가 있다 (BUG-HAETAE-005). 그래서 Rust 구현은 C를 정답지로 삼는다 (공통 설계 1절 원칙 1, 2).

명세가 정하지 않아 코드가 정하는 것 (2단계와 3단계 입력):

| 곳 | 코드가 정한 것 | 중요도 |
|---|---|---|
| ⌊·⌉ 반올림의 동률 | 절반은 올림 (`polyfix.c:47` `fix_round`). 계수의 약 2^−13에서 동률이고, 시도의 17~29%가 동률을 하나 이상 포함한다. 규칙이 다르면 w, c, 서명이 바뀐다 | **높음.** 함수 단위 비교 대상 |
| 1/√s Newton 반복의 반올림 단계 | `fixpoint.c`만 정한다 (KS 부록 E.6은 1.2.0 반복). `fixpoint_mul`, `square_rnd` 안의 두 번 반올림 포함 | 높음 |
| 키 거부 N̂의 고정소수 단계 | FFT 곱 반올림 `_mulrnd16`, 제곱마다 반올림, `>>10`, 끝의 `/2^6` | 높음 |
| 가우시안 스트림 배치 | 처음 32바이트에서 부호, 후보 26바이트, 49블록, 남는 바이트 이월. 후보 안 바이트 순서, 48비트 거부값의 0번 비트가 0 후보 판정, exp 비교는 47비트 | 중간 (KS 알고리즘 14, 16과 코드가 같음) |
| 챌린지 해시에 넣는 w′1, w′의 바이트 부호화, 챌린지의 j 표본과 비트 순서 | 코드 (`packing.c:552`) | 중간 |
| NTT 정의 | 모드 5 vk의 NTT(−2b), NTT 영역 Â 표본이 NTT 정의에 기댄다 | 중간 |
| 시드 길이, 행렬 논스, `rej_uniform`·`rej_eta` | KS에만 있음 | 낮음 (KS와 코드가 같음) |
| 하위 비트 바이트의 부호 | `int8` | 중간 (KS는 반대로 읽힘, BUG-HAETAE-005 d) |
| 서명 논스 한도와 −1, 카운터 감김 | `sign.c:250-260` | 낮음 |
| 키 생성 16비트 카운터 한도 없음 | 감기면 끝없는 루프. 확률 약 2^−996 | 정보 |
| 마지막 반올림에서 부호를 적용하는 곳과 동률 | 크기를 반올림한 뒤 부호 (KS E.3과 같음). 동률 확률 약 2^−63 | 낮음 |

가우시안·하이퍼볼 거부 결과의 공개 여부도 명세가 정하지 않는다. 그림 14 17행 "Check this condition in constant time"은 서명 거부 검사에만 쓰였다. KS 알고리즘 15는 "if accept = 1"에 상수 시간 표시를 붙여 수락 비트를 비밀로 보는 듯하지만, KS 자신의 반복 구조도 C처럼 수락 개수를 드러낸다. 설계서 3.2절과 ADR-0022 결정 5에서 다룬다.

### 14.2 부채널·결함 주입 문헌

ePrint 페이지는 자동 접근이 막혀(HTTP 403) 검색 결과의 초록, IACR 소식, dblp로만 확인했다. 인용하기 전에 원문을 읽는다. PDF는 받지 않았다. Jeff가 받을 목록:

| 순위 | 제목 (요약) | 출처 | HAETAE와의 관계 | 이 구현에 |
|---|---|---|---|---|
| 1 | Correct Sampling Is a Proof Hypothesis: Passive Key Recovery from HAETAE | ePrint 2026/3100 | HAETAE 표본기. 표본기 결함이 있으면 공개 서명만으로 숨은 부호 b의 통계가 샌다. 서명 약 2^40개(레벨 2) | **높음.** 1.2.1 정밀도 개선(D.3)이 대책인지 확인 (설계서 9절 결정 5) |
| 2 | Public Coefficient Matters: A Practical DFA on ML-DSA and HAETAE | ePrint 2026/1344 | HAETAE 챌린지 표본의 결함 주입. 서명 하나로 키 복구 | 높음 (결함 대책 범위 판단) |
| 3 | Optimizing HAETAE and SMAUG-T on Cortex-M4 | ePrint 2026/2066 | N(s) 평가 버그 2개 수정, dudect | 중간 (키 거부 버그가 1.2.1 D.3와 같은지) |
| 4 | Low-Stack HAETAE for Memory-Constrained MCUs | ePrint 2026/635 (TCHES 2026) | 서명 스택 약 6 KB, 부채널 대책은 다루지 않음 | 중간 (설계서 2.6절 안 C) |
| 5 | Memory-Efficient SMAUG-T and HAETAE | ePrint 2026/442 | 분기 없는 M4 구현 | 낮음~중간 |
| 6 | One Bit Is All It Takes (BLISS 부호 비트 타이밍) | ePrint 2019/898 | 관련 방식. 부호 반전이 상수 시간이 아니면 서명마다 1비트 | 높음 (설계서 3.1절 b 장벽의 근거) |
| 7 | Side-Channel Attacks on BLISS | ePrint 2017/505 | 관련 방식, 거부 계산 누설 | 높음 |
| 8 | GALACTICS | ePrint 2019/511 | 고정소수 exp와 가우시안의 상수 시간 설계 (HAETAE의 `approx_exp` 출처) | 높음 |
| 9 | Rejected Signatures' Challenges Pose New Challenges | TCHES 2025(4) | Dilithium 거부 시도의 c, z 전력 누설 | 높음 (거부된 시도 값의 소거·보호) |
| 10 | Rejection Matters: non-profiled SCA on ML-DSA | ePrint 2026/056 | 거부 시도 포함 CPA | 높음 |
| 11 | Flush, Gauss, and Reload | ePrint 2016/300 | CDT 캐시 공격 | 높음 (CDT 전체 훑기 근거) |

이 밖에 Dilithium 누설 민감도(TCHES 2023(4)), 루프 중단 결함(SAC 2016, TCHES 2023), GLP 마스킹(EUROCRYPT 2018), GALACTICS 전력 분석(arXiv 2109.09461), FSwA 분석(CRYPTO 2023)은 관련도 중간이다. KpqC 워크숍의 HAETAE v1.0 부채널 발표는 인용으로만 보았다 (확인 못함).

빈 곳: 마스킹된 HAETAE 구현이나 TVLA 평가, 하이퍼볼 표본기(가우시안 → 노름 → 고정소수 √)의 전력·EM·캐시 연구, HAETAE의 거부 시도 누설 분석, 챌린지 밖의 결함 주입, 고급 언어 구현(Rust)의 컴파일러 분기 검증은 찾지 못했다. **HAETAE에서 거부 횟수나 순서의 누설을 잰 논문은 없다.**

### 14.3 다른 구현과 원본 재확인 (2026-12-26)

| 대상 | 확인한 것 |
|---|---|
| 원본 (kpqc.cryptolab.co.kr/haetae) | 여전히 "Please use the reference implementation of version 1.2.1". 1.2.1보다 새 판 없음. GitHub `CryptoLabInc/HAETAE` 마지막 푸시 2026-02-05. 이슈 #1 회신 없음 |
| `f-hc/kpqc-haetae` `main` | 바뀌지 않음 (`7b3b4c3`, 2026-12-09). MIT OR Apache-2.0 |
| `f-hc/kpqc-haetae` `develop` (`cf5f9ec`, 2026-12-21) | 판 1.2.1, 크레이트 판 1.0.0, MSRV 1.100. `signature` 3 트레이트 구현 (`Signer`, `Verifier`, 다중 조각, `DigestSigner`/`DigestVerifier`(Shake256), `RandomizedSigner`, `Keypair`, `SignatureEncoding`). `no_std` 아님 (README: "not yet supported"). **라이선스를 "MITNC-1.0 OR Apache-2.0-NC"로 바꿨다.** MIT·Apache에 "NO CLAUDE" 조항을 붙인 것으로, Anthropic과 그 대리인을 허락 대상에서 뺀다 |
| crates.io | `kpqc-haetae` 없음. `haetae-sig` 비어 있음. `kpqc` 0.3.0 (2026-12-12): C 래퍼가 아니라 네 알고리즘의 **순수 Rust 구현**으로 바뀌었다. `std`를 쓰고 `signature` 트레이트가 없다. HAETAE는 1.2.0이다 (모드 2, 3, 5의 시험 KAT 서명 앞부분을 공식 KAT와 대조). 그래서 1.2.1과 서명이 호환되지 않는다. 저장소 링크 `KpqC/kpqc-rust`는 404 |

`develop`의 라이선스 때문에, 이 프로젝트는 그 코드를 읽거나 참고하지 않는다 (ADR-0021). 이번 확인에서 본 것은 `Cargo.toml`, README의 기능·라이선스 줄, `lib.rs` 속성 줄, 트레이트 구현 줄 목록, 라이선스 머리말뿐이다. 로컬 사본(`reference/haetae/others/kpqc-haetae`)은 지웠다 (Jeff 2026-12-26).
