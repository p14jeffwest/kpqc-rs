# SMAUG-T Stage 1: Analysis Report

- 작성: 2026-12-07 (같은 날 v1.2.1 기준으로 고쳐 씀)
- 상태: 완료 (승인: ADR-0005, 태그: smaug-t/stage-1)

## 설명

SMAUG-T의 기준 참조 코드와 명세를 정하고, 변환 환경에서 다시 빌드해 공식 KAT를 재현한다. 대상 코드의 규모와 구조, 위험한 구문, 상수 시간 관점의 의심 지점, 원본 버그를 파악한다.

## 1. 기준 버전 (제안: ADR-0005)

| 항목 | 값 |
|---|---|
| 기준 코드 | SMAUG-T **v1.2.1** 참조 구현 `SMAUG-T-1.2.1-dist.zip` (kpqc.cryptolab.co.kr/smaug-t에서 받음) |
| zip SHA-256 | `3fc6b6bbf85d9f0bd9b96567bab339f781acd63642f93f2b2090caaced5b0fc9` |
| 명세 | "SMAUG-T: the Key Exchange Algorithm based on Module-LWE and Module-LWR", **2026-12-04**, 42쪽 (`SMAUG-T-specification-261204.pdf`) |
| 명세와 코드의 연결 | 명세 표지의 "Reference Code: SMAUG-T Version 1.2.1, Integrity Hash"가 위 zip의 SHA-256과 **일치** |
| 기준 KAT | zip 안 `kat/PQCkemKAT_smaugt_mode{1,3,5,t}.{req,rsp}`, `kat/SHA256SUMS` |
| 대상 파라미터 | SMAUG-T Mode 1, 3, 5, TiMER (mode1, mode3, mode5, modet) |
| 교차 확인용 | KpqClean_ver2 커밋 `c20b422` (v1.2.0 코드, T1/T3/T5만) |

받은 파일의 출처와 해시는 `docs/project/references.md`에 있다.

### 버전 이력 (명세 부록 A와 코드 비교로 확인)

| 버전 | 날짜 | 코드 출처 | KAT | 요약 |
|---|---|---|---|---|
| 1.1.1 | 2026-02-04 | GitHub `main`, 태그 v1.1.1 | 다름 | 이산 가우시안 적재 오류 (BUG-SMAUG-002), memset 크기 오류 (BUG-SMAUG-003) |
| 1.2.0 | 2026-04-30 | GitHub 태그 v1.2.0 | 1.2.1과 같음 | 위 버그 수정 → KAT 재생성 (명세 A.2) |
| **1.2.1** | 2026-12-04 | 공식 사이트 (GitHub에는 아직 없음) | 기준 | 출력은 그대로, 상수 시간 코드·비밀값 소거·RNG 오류 반환 추가. 명세 본문을 구현에 맞게 수정 (명세 A.3) |

### 고른 이유와 주의점

- v1.2.1은 명세와 코드가 해시로 묶인 유일한 최신 짝이다.
- 명세 A.3에 따르면 **이전 명세 본문을 따라 구현하면 참조 구현의 출력을 재현할 수 없다.** (행렬 A의 도출, 시드 확장, HWT의 부호, spCBD 식, 반올림, D2 인코딩, KEM의 시드 순서 등). 그래서 2026-12-04 명세만 쓴다. 2026-02-04 명세는 쓰지 않는다.
- KAT는 v1.2.0과 같다. 따라서 v1.2.0을 기준으로 한 한성대 구현, KpqClean_ver2와 출력을 직접 비교할 수 있다.
- GitHub 공식 저장소의 `main`은 아직 v1.1.1이다. v1.2.0은 태그로만 있고, v1.2.1은 공식 사이트에만 있다.
- KpqClean_ver2 README는 SMAUG-T를 "v1.2.0 `bbc463c`"로 적었지만 `bbc463c`는 v1.1.1 태그다. 실제 코드는 v1.2.0이다 (수정 3건 확인). README의 표기 오류로 본다.

## 2. 라이선스

| 대상 | 라이선스 | 근거 |
|---|---|---|
| SMAUG-T v1.2.1 코드와 명세 | MIT ("The codes and the specifications are under the MIT license") | zip의 `LICENSE`, `README.md` |
| KpqClean_ver2 | MIT. 포함 알고리즘은 각 업스트림 라이선스 | `LICENSE` |
| KpqClean `common/rng.c`, `aes.c` | 기준 빌드 도구로만 쓰고 배포하지 않음 | |

→ 이 크레이트는 MIT OR Apache-2.0으로 배포해도 충돌이 없다. KAT 파일은 MIT 범위 안에서 재배포할 수 있다.

## 3. 재현 빌드

- 환경: WSL2 Ubuntu, gcc 15.2.0, clang 21.1.8, valgrind 3.26.0
- 스크립트: `tools/ref-build/smaug-t-kat.sh [CC] [OPT] [VERSION]`, 여러 조건을 한 번에 돌리는 `tools/ref-build/smaug-t-matrix.sh [VERSION]`
- 공식 빌드(CMake, `kat.sh`)와 다른 점: KAT 생성기의 AES-CTR-DRBG를 OpenSSL 대신 KpqClean의 `common/rng.c`, `aes.c`로 바꿨다. WSL에 OpenSSL 헤더가 없고 설치에 sudo가 필요하기 때문이다. 결과 KAT가 공식 파일과 바이트 단위로 같으므로 이 대체는 결과에 영향이 없다.

v1.2.1 결과:

| 컴파일러, 옵션 | mode1 | mode3 | mode5 | modet |
|---|---|---|---|---|
| gcc -O0 | 통과 | 통과 | 통과 | 통과 |
| gcc -O2 | 통과 | 통과 | 통과 | 통과 |
| clang -O3 | 통과 | 통과 | 통과 | 통과 |
| gcc -O1 + ASan + UBSan | 통과 | 통과 | 통과 | 통과 |

- "통과"는 생성한 `.rsp`가 공식 파일과 `cmp`로 같다는 뜻이다.
- 배포본의 `kat/SHA256SUMS` 검사도 통과했다.
- ASan, UBSan 모두 아무것도 보고하지 않았다. v1.2.0에서 보고된 정의되지 않은 동작(BUG-SMAUG-001)은 v1.2.1에서 고쳐졌다.

## 4. 규모와 구조

C 코드 4,055줄 (헤더 포함). `fips202.c`와 `randombytes.c`(합계 839줄)는 변환하지 않고 RustCrypto `sha3`와 호출자가 주는 난수(`rand_core`)로 대체한다. 실제 변환 대상은 약 2,500줄이다.

| 파일 | 역할 | v1.2.0 대비 변경 |
|---|---|---|
| `kem.c` | KEM keypair / enc / dec (FO 변환, 암묵적 거부) | RNG 실패 시 -1 반환, 비밀값 소거 |
| `indcpa.c` | PKE keypair / enc / dec, `expand_r` | 비밀값 소거 |
| `key.c` | `expand_s`, `genPubkey`, `expand_A`, `expand_b` | 소거 |
| `hwt.c` | 고정 해밍 가중치 샘플러 (비밀키 생성) | 소거만. 거부 루프는 그대로 |
| `dg.c` | 이산 가우시안 샘플러 (비트 슬라이스 불리언 식) | UB 시프트 → 곱셈, 소거 |
| `cbd.c` | 희소 CBD 샘플러 `sp_cbd` (암호화의 r) | 곱셈 → 값 장벽을 거친 마스크 |
| `poly.c` | 다항식 곱셈 구동, 반올림, D2 인코딩 | `flipabs`·`d2_ecd`에 값 장벽, UB 시프트 → `shl16`, 소거 |
| `toomcook.c` | Toom-Cook 다항식 곱셈 | 변경 있음 (2단계에서 확인) |
| `ciphertext.c` | c1, c2 계산 | 없음 |
| `pack.c`, `packring.c` | 직렬화 | 거의 없음 |
| `verify.c` | `verify`, `cmov` | 값 장벽 추가 |
| `hash.c` | `hash_h`, `hash_g` | 소거 |
| `include/ct.h` (신규) | 값 장벽: volatile 0과 XOR | |
| `include/secure_clear.h` (신규) | volatile 함수 포인터로 부른 `memset` | |

파라미터는 `SMAUGT_CONFIG_MODE` 매크로 하나로 정해지고 모드마다 따로 컴파일된다. Rust에서는 파라미터를 타입으로 표현해 한 크레이트 안에 4개 모드를 둔다 (2단계 설계).

## 5. 위험한 구문 (방법론 1.8의 구문 색)

| 색 | 위치 | Rust에서 다룰 방법 |
|---|---|---|
| 노랑: 이름을 만드는 매크로 | `packring.h`의 `PACK_RING(q)` / `UNPACK_RING(q)`, `SMAUGT_NAMESPACE` | 제네릭이나 const 매개변수 |
| 노랑: 모드별 조건부 컴파일 | `params.h`, `config.h` | 파라미터 트레이트 |
| 노랑: volatile로 만든 값 장벽과 소거 | `ct.h`, `secure_clear.h` | 값 장벽은 Rust에서 대응물을 정해야 함 (`core::hint::black_box`, `subtle`의 방식, 인라인 asm 장벽 등). **2단계의 핵심 설계 결정이자 ct-study의 비교 대상.** 소거는 `zeroize` |
| 구현 정의 동작: 음수의 오른쪽 시프트 | `hwt.c`의 `(si[i] - c0) >> 15`, `poly.c`의 `r >> 15` | Rust의 부호 있는 `>>`는 산술 시프트로 정의되어 있어 같은 결과 |
| 경고: 배열 매개변수 선언 불일치 | `packring.h`/`packring.c` (`-Warray-parameter`) | 무관 |

빨강 구문(스레드, 인라인 어셈블리, 포인터와 정수 변환 등)은 없다.

### 난이도 판정

| 기준 | 판정 | 근거 |
|---|---|---|
| 구문 | L2 | 노랑이 있고 빨강은 없음 |
| 환경 | L1 | 입력만 받아 출력을 냄. 난수는 호출자가 줌 |
| 규모 | L1 | 5천 줄 이하 |
| **종합** | **L2** | |

## 6. 상수 시간 관점

### 6.1 v1.2.1이 이미 한 일

v1.2.1의 주석과 명세 A.3, 7.1절에 따르면 SMAUG-T 팀은 **C 컴파일 결과의 상수 시간 성질을 이미 검토했다.**

- 마스크로 짠 코드가 컴파일 뒤 조건 분기나 조건 이동으로 바뀌는 곳을 찾았다. 조건 이동 명령이 없는 대상(x86 `-march=i386`, SPARC v8, 32비트 PowerPC)에서 clang이 그렇게 만든다고 적었다.
- 그런 곳에 값 장벽(`ct.h`, mlkem-native 방식)을 넣었다: `verify`, `cmov`, `flipabs`, `d2_ecd`, `sp_cbd`.
- 소거(`secure_clear.h`)를 OpenSSL, Mbed TLS와 같은 방식으로 넣었다.

**논문에 미치는 영향:** "C 참조 코드를 컴파일한 결과에 상수 시간 문제가 있다"는 것은 이미 원저자가 다룬 내용이다. ct-study는 다음에 초점을 맞춰야 한다.

1. **Rust 구현**에서 같은 문제가 생기는가? 같은 LLVM 백엔드를 쓰지만 Rust에는 C의 volatile 값 장벽과 똑같은 관용구가 없다. 장벽의 Rust 대응물(`black_box`, `subtle`, asm 장벽)이 실제로 효과가 있는지 확인한다.
2. **한성대 Rust 구현은 v1.2.0을 기준으로 했다** (NOTICE). v1.2.1에서 장벽을 넣은 지점(`verify`, `cmov`, `flipabs`, `d2_ecd`, `sp_cbd`)이 한성대 코드를 컴파일한 결과에서는 어떻게 되는지 확인한다. 가장 먼저 세울 가설이다.
3. v1.2.0과 v1.2.1 C 코드를 같은 실험 행렬로 비교하면, 팀이 넣은 장벽이 효과가 있는지 독립적으로 확인할 수 있다.

### 6.2 남은 의심 지점

| 위치 | 내용 | 1차 판단 |
|---|---|---|
| `hwt.c` `rej_sample_mod` | `while (l < t)` 거부 루프. 반복 횟수가 시드에 따라 달라진다. 명세 7.1은 키 생성의 고정 가중치 샘플러를 "constant-time"이라고 쓴다 | 비밀키 생성에서만 쓰인다. 2024/548의 방식으로, 거부 여부가 채택된 값과 독립이므로 누출 위험은 낮다고 본다. **동적 도구는 이곳을 누출로 표시할 것으로 예상된다.** ct-study에서 오탐(false positive) 처리 기준을 정해야 한다 |
| `hwt.c` | `65536 % s` 나눗셈 | `s = N - i`로 공개값. 문제없음 |
| `key.c` `expand_s` | `hwt` 실패 시 다시 시도하는 `do-while` | 실패 확률이 무시할 만큼 작다. 기록만 한다 |
| `indcpa.c` | `if (seed == NULL)` | 공개 조건. 문제없음 |
| `toomcook.c` | 비밀 다항식 곱셈 | 고정된 Toom-Cook/Karatsuba. 반복 횟수와 접근 순서가 비밀과 무관하다. 2단계에서 변경 내용 확인 |

### 6.3 이전 버전에 대한 공격과의 관계

- **희소 곱셈 SPA (유성환 외, 정보보호학회논문지 2025):** KpqC 2라운드 코드(v3.0.2)는 비밀키를 0이 아닌 계수의 차수 목록으로 저장하고, 그 목록만 돌며 더하고 뺐다. 그래서 반복 횟수와 전력 모양으로 다항식별 1, 0, -1의 개수가 드러났다. **v1.2.1은 비밀키를 다항식 전체로 저장하고 고정된 Toom-Cook으로 곱하므로 이 공격은 그대로 적용되지 않는다.** 2단계 설계 제약: 희소 곱셈과 차수 목록 형식의 비밀키를 쓰지 않는다. 자세한 내용은 기법 카드 `docs/project/techniques/Yu2025-SMAUG-T-multiplication-SPA.md`에 있다.
- **샘플러 타이밍 공격 (1라운드 SMAUG, 2024 Bernstein 시연):** 무엇을 노렸고 어떻게 고쳐졌는지는 기법 카드로 따로 정리한다.

## 7. 원본 버그

| 번호 | 버전 | 요약 | 상태 |
|---|---|---|---|
| BUG-SMAUG-001 | v1.2.0 | 음수의 왼쪽 시프트 (정의되지 않은 동작) 4곳 | v1.2.1에서 수정됨 |
| BUG-SMAUG-002 | v1.1.1 | 이산 가우시안 적재 오류로 오차 계수 256개 중 192개가 항상 0 | v1.2.0에서 수정됨, 명세 A.2에 명시. 하류 패키지 확인 필요 |
| BUG-SMAUG-003 | v1.1.1 | `memset` 크기 오류 2건 | v1.2.0에서 수정됨 |
| BUG-SMAUG-004 | v1.2.1 | 곱셈 중간값 소거: 주석과 코드 불일치 (3단계 발견) | 원본에 남음. 코드를 따름 |
| BUG-SMAUG-005 | v1.2.1 | 확장 비밀키 s 패턴 `11` 미검사 (3단계 발견) | 원본에 남음. Rust는 거부 |

v1.2.1에서 새로 찾은 원본 버그는 없다.

## 8. 산출물

- [x] 이 보고서
- [x] `docs/project/references.md` (받은 파일의 출처와 해시)
- [x] `tools/ref-build/smaug-t-kat.sh`, `smaug-t-matrix.sh` (재현 빌드와 KAT 비교)
- [x] `tools/ref-build/probe-dg.c`, `probe-dg.sh` (BUG-SMAUG-002 재현, 1.1.1/1.2.0/1.2.1 비교)
- [x] `bugs/BUG-SMAUG-001.md` ~ `003.md`
- [x] ADR-0005 기준 버전 (제안)

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 범위와 목표가 합의됨 | 예 | 착수 기술서, ADR-0001~0004 |
| 원본이 변환 환경에서 재현됨 | 예 | 3절. 4개 모드, 4가지 빌드 조건에서 KAT 일치 |
| 대상 코드 전체가 파악됨 | 예 | 4~6절 |
| 원본 버그가 기록되고 처리 방침이 정해짐 | 예 | 7절 |
| 라이선스가 확인됨 | 예 | 2절 |
| 기준 버전이 승인됨 | 예 | ADR-0005 (2026-12-08 승인) |
