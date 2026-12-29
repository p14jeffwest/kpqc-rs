# Common Design

- 작성: 2026-12-08
- 상태: 승인 (ADR-0007, 2026-12-08)
- 적용: 모든 알고리즘 크레이트. 알고리즘별 설계는 `docs/<알고리즘>/2-conversion-design.md`

## 1. 원칙

1. **명세를 보고 Rust답게 설계한다. C 참조 코드는 정답지로 쓴다.** 구조는 C를 따르지 않지만, 출력 바이트는 C와 같아야 한다.
2. **출력은 C 참조 코드가 기준이다.** 명세와 C가 다르면 C의 출력을 따르고, 다른 점을 변환 설계서에 기록한다.
3. **비밀값에 따라 실행 흐름이나 메모리 접근이 달라지지 않는다.** 소스에서 지키는 것만으로는 부족하다. 컴파일 결과를 ct-study로 확인한다.
4. **`unsafe`는 쓰지 않는다** (`#![forbid(unsafe_code)]`). 공개 크레이트는 방법론 1.8의 `unsafe` 목표 0%를 지킨다.

## 2. 저장소 구조

```
Cargo.toml                 # workspace
crates/
  smaug-t/                 # 공개 크레이트 (구현 창이 씀)
  ntru-plus/               # 이후
  …
verify/                    # 검증 전용, publish = false (검증 창이 씀, 3단계에서 정함)
  smaug-t-ref/             #   C 참조 코드를 cc로 빌드해 FFI로 부르는 크레이트 (unsafe는 여기만)
  smaug-t-tests/           #   KAT, 함수 단위 비교, 퍼징 대상
baseline/                  # 잠긴 기준 결과 (검증 창이 씀)
tools/                     # 빌드·재현 스크립트
docs/
```

- 공통 크레이트(예: `kpqc-ct`)는 처음에는 만들지 않는다. 상수 시간 도우미는 알고리즘 크레이트 안의 모듈로 둔다. NTRU+에서 같은 코드가 필요해지면 그때 분리를 결정한다.
- 검증 코드(`verify/`)는 구현 크레이트와 다른 창이 쓰며, 공개하지 않는다 (ADR-0006).

## 3. 언어와 도구 기준

| 항목 | 값 | 이유 |
|---|---|---|
| edition | 2024 | RustCrypto 최신 크레이트와 같음 |
| MSRV | 1.87 | `ctutils`, `ml-kem` 0.3과 같음 |
| `no_std` | 예. `alloc`도 쓰지 않음 | 임베디드(thumbv7em) 지원 |
| `unsafe` | `#![forbid(unsafe_code)]` | |
| 라이선스 | MIT OR Apache-2.0 | SMAUG-T 업스트림 MIT와 호환 (1-analysis-report 2절) |
| 개발 도구 | Windows: rustc 1.98.1, WSL: rustc 1.100.0 | thumbv7em, wasm32 대상 설치됨 |
| 실행 시간 | C 참조 코드(gcc -O3) 대비 +10% 이내 | 방법론 1.8 (ADR-0010) |
| 스택 | 연산마다 2 × max(C, 16 KiB) 이내. 예외: AIMer는 C가 힙을 쓰므로 절대 상한 (서명·검증 48 / 80 / 144 KiB, 키 생성·비밀키 읽기 16 / 16 / 24 KiB, λ = 128 / 192 / 256, 직접 호출 기준) | 임베디드 대상 (ADR-0010, AIMer는 ADR-0025) |

빌드 확인 대상 (CI): `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `thumbv7em-none-eabihf`(no_std 빌드만), `wasm32-unknown-unknown`(빌드만).

## 4. 의존성

| 크레이트 | 버전 | 쓰는 곳 | 비고 |
|---|---|---|---|
| `kem` | 0.3 | 공개 API 트레이트 | RustCrypto. `ml-kem` 0.3과 같은 방식 |
| `hybrid-array` | 0.4 | 키·암호문 바이트 배열, 파라미터별 크기 | `kem`이 씀 |
| `rand_core` | 0.10 | `CryptoRng` | |
| `sha3` | 0.12 | SHA3-256, SHA3-512 | C의 `fips202.c` 대체 |
| `shake` | 0.1 | SHAKE128/256 | `sha3` 0.12에서 분리됨 |
| `zeroize` | 1.9 | 비밀값 소거 | **필수 의존성** (선택 기능으로 두지 않음) |
| `ctutils` | 0.4 | 상수 시간 비교와 선택 (`verify`, `cmov`) | RustCrypto. x86_64·aarch64·thumbv7em에서 `cmov` asm, BINSEC으로 CI 검사 |

- 그 밖의 의존성은 결정 기록 없이 추가하지 않는다.
- 개발 의존성(테스트, 벤치마크)은 `verify/`에 둔다.

## 5. 공개 API 원칙

- RustCrypto `kem` 0.3의 트레이트를 구현한다: `Kem`(타입 묶음), `Encapsulate`, `Decapsulate`/`TryDecapsulate`, `Generate`, `KeyInit`/`KeyExport`.
- 파라미터 세트는 **타입**으로 나타낸다 (예: `SmaugT1`). 키, 암호문의 바이트 크기는 `hybrid-array`의 타입 수준 크기로 표현한다.
- 비밀키 타입은 `ZeroizeOnDrop`을 구현하고, `Debug` 출력에 비밀값을 넣지 않는다.
- 결정적(deterministic) 내부 함수(시드를 직접 받는 keygen, encaps)와 함수 단위 비교에 필요한 내부 함수는 **`hazmat` 기능**으로만 노출한다 (`ml-kem`과 같은 이름). `#[doc(hidden)]`이 아니라 문서에 "semver 보장 없음"을 적는다.
- 오류: RNG 실패는 `kem` 트레이트의 방식(`TryCryptoRng` 등)을 따른다. 그 밖의 오류는 `Result`로 돌려주고 `panic`하지 않는다. 디캡슐레이션의 재암호화 실패는 오류가 아니다 (암묵적 거부).

**서명** (ADR-0022, HAETAE에서 정함. AIMer도 따른다)

- RustCrypto `signature` 3.0 트레이트를 구현한다. 공통 크레이트나 공통 트레이트를 따로 만들지 않는다.
- 타입 이름: `SigningKey<P>`, `VerifyingKey<P>`, `Signature<P>`. C 형식 비밀키가 따로 있으면 `ExpandedSigningKey<P>` (`from_expanded_bytes`, `to_expanded_bytes`, 오류 `InvalidKey`).
- 키 생성은 고유 메서드 `from_seed`, `generate`, `to_seed`. 알고리즘에 키 생성 시드가 없으면 `from_seed`, `to_seed`를 두지 않고 `from_bytes`, `to_bytes`를 둔다 (AIMer, ADR-0025). RNG 호출 순서와 크기는 C와 같고 semver로 지킨다.
- 트레이트 묶음: `Signer`, `RandomizedSigner`, `MultipartSigner`, `RandomizedMultipartSigner`, `Verifier`, `MultipartVerifier`, `Keypair`, `SignatureEncoding`. 알고리즘에 결정적 모드가 없으면 `Signer`는 구현하지 않는다.
- 문맥 문자열이 있는 알고리즘만 `*_with_context` 고유 메서드를 둔다.
- 검증 키 형식 검사는 `TryFrom`에서, 서명 형식 검사는 `verify` 안에서 한다.
- `hazmat`의 결정적 진입점 이름: `keypair_internal`, `sign_internal`, `verify_internal`.
- 계산기 어댑터는 `signature` 트레이트 위에 제네릭 하나로 만든다.

## 6. 상수 시간 설계

### 6.1 규칙

1. 비밀값으로 분기(`if`, `match`, `?`, 단락 평가 `&&`/`||`)하지 않는다.
2. 비밀값으로 배열 첨자나 반복 횟수를 정하지 않는다. 희소 곱셈, 차수 목록 형식의 비밀키는 쓰지 않는다 (기법 카드 `Yu2025-SMAUG-T-multiplication-SPA.md`).
3. 비밀값으로 나눗셈, 나머지 연산을 하지 않는다 (상수로 나누는 것은 허용하되, 컴파일 결과를 확인한다).
4. 마스크(0 또는 전부 1)로 고르는 코드는 **값 장벽**을 거친다 (6.2).
5. 비교와 선택은 `ctutils`를 쓴다.
6. 예외: 명세가 정한 거부 샘플링 루프처럼 반복 횟수가 난수에 따라 달라지지만 출력과 독립인 곳. 이런 곳은 변환 설계서에 하나씩 적고 이유를 남긴다.

### 6.2 값 장벽

C v1.2.1은 `volatile` 0과 XOR하는 값 장벽(`ct.h`)을 쓴다. Rust에는 똑같은 관용구가 없다.

| 방법 | 장점 | 단점 |
|---|---|---|
| `core::hint::black_box` | 안전한 코드, 표준 라이브러리 | 문서상 "최선 노력"이며 보장하지 않는다 |
| 빈 인라인 asm (`asm!("", inout(reg) x)`) | 실제로 최적화를 막는다 | `unsafe`가 필요해 1절 원칙 4와 충돌 |
| `read_volatile`로 0 읽기 | C와 같은 방식 | `unsafe` |
| `ctutils`/`subtle`의 `Choice` 연산 | 검증된 라이브러리 | 산술 마스크(`flipabs` 등)에 그대로 쓰기 어렵다 |

**결정안:** 값 장벽은 크레이트 안의 `ct` 모듈 한 곳에만 둔다 (`value_barrier_u16/u32/i16/i32/u64`). 기본 구현은 `core::hint::black_box`로 한다. 비교와 선택은 `ctutils`를 쓴다. ct-study에서 장벽 구현(`black_box`, 장벽 없음, asm)을 바꿔 가며 같은 실험을 돌리고, 결과에 따라 기본 구현을 다시 정한다. asm이 필요하다는 결론이 나오면 `unsafe` 예외를 결정 기록으로 다룬다.

### 6.3 비밀값 소거

- 비밀키, 시드, 메시지, 파생 키, 재암호화 결과, 샘플러 버퍼, 비밀을 흡수한 해시 상태는 함수가 끝나기 전에 `zeroize`로 지운다. 기준은 C v1.2.1의 `smaugt_secure_clear` 호출 지점이다.
- 다항식 곱셈 중간값은 C v1.2.1 코드처럼 지운다 (ADR-0008 D-2. 원본 주석은 지우지 않는다고 적었지만 코드는 지운다: BUG-SMAUG-004). 직렬화 버퍼는 C처럼 지우지 않는다.
- 레지스터와 스택에 남는 복사본은 지울 수 없다. 이 한계를 README에 적는다.

## 7. 코드 규칙

- 함수마다 문서 주석에 다음을 적는다: 명세의 위치(예: "명세 2026-12-04 Figure 3"), 대응하는 C 함수 이름(예: "C: `hwt.c` `hwt`"). C 주석의 "KS X 123456, Algorithm N"은 우리에게 없는 문서이므로 쓰지 않는다.
- 정수 연산은 C의 `uint16_t` 넘침(mod 2¹⁶)을 `wrapping_*`로 명시한다. 넘침 검사(debug의 `panic`)가 출력에 영향을 주지 않게 한다.
- 크기가 정해진 버퍼는 슬라이스가 아니라 배열 타입으로 받는다.
- `clippy::pedantic`의 경고를 검토한다. `indexing_slicing`, `arithmetic_side_effects` 같은 lint는 쓰지 않는다 (암호 코드는 첨자 연산이 많아 소음이 크다).

## 8. 열린 문제

- [ ] `kem` 0.3 트레이트 중 `FromSeed`(시드로 키 쌍 생성)를 지원할지: SMAUG-T의 키 생성 입력은 d(32바이트)와 seed(32바이트)다. 알고리즘별 설계서에서 정한다.
- [ ] PKCS#8, PEM 인코딩: v0.1 범위 밖으로 둔다 (OID가 없음).
- [x] 공통 크레이트 분리 시점: NTRU+는 `ct` 모듈을 복사하고, HAETAE 착수 때 다시 판단한다 (ADR-0015 결정 4). HAETAE도 복사하고 동기 검사 스크립트를 둔다 (ADR-0022 결정 2). 장벽 구현을 바꿔야 하면 다시 판단한다
