# Library API Feedback from the Calculator

- 작성: 2026-12-10 (계산기 창, CLI 1차)
- 대상: `smaug-t` 0.1.0 (0.2 검토용), NTRU+ API 설계
- 갱신: 2026-12-28 `ntru-plus` 0.1.1 연결 결과 (4절), `haetae-sig` (5절), 2026-12-30 `aimer-sig` (6절)
- 규칙: 계산기 창은 `crates/`를 고치지 않는다. 판단과 반영은 메인 창이 한다 (ADR-0011)

## 1. 결론

- **제네릭 어댑터 하나로 `smaug-t` 4개 모드와 `ml-kem` 3개를 모두 붙였다.** `kem` 0.3 trait(`Kem`, `FromSeed`, `Generate`, `Encapsulate`, `TryDecapsulate`, `TryKeyInit`, `KeyExport`)만으로 키 생성, 캡슐화, 디캡슐화, 공개키 복원이 된다. `smaug-t` 전용 코드는 seed 내보내기(F-1)와 확장 비밀키 형식(F-3)뿐이다.
- **KAT 재현이 trait 경로로 된다.** NIST CTR_DRBG를 RNG로 넘기면 `Generate`와 `encapsulate_with_rng`가 C와 같은 순서로 난수를 뽑아서, `.rsp` 400건이 모두 일치했다. 이 성질은 지켜야 할 약속이다 (F-4).
- **0.2에서 고칠 것을 추천하는 것은 F-1, F-2 두 가지다.** 둘 다 호환을 깨지 않는 추가다.

| 번호 | 내용 | 심각도 | 추천 |
|---|---|---|---|
| F-1 | `DecapsulationKey`에 `KeyExport`(seed)가 없다 | 중 | 0.2에 추가. NTRU+도 처음부터 구현. **반영: `smaug-t` 0.2.0, (나)안 (ADR-0009 추가 결정)** |
| F-2 | `getrandom` 기능이 없다 | 중 | 0.2에 `getrandom = ["kem/getrandom"]` 추가. **반영: `smaug-t` 0.2.0** |
| F-3 | 확장 비밀키 형식이 trait 밖에 있다 | 하 | 지금 이름 유지. NTRU+도 같은 이름 |
| F-4 | RNG 호출 순서가 KAT 재현의 전제다 | 하 (문서) | 문서에 "semver로 지키는 동작"이라고 적기. **반영: `smaug-t` 0.2.0** |
| F-5 | `ParameterSet::NAME`이 C의 KAT 이름이다 | 하 | 그대로 둠. 사람이 읽는 이름은 계산기가 정함 |
| F-6 | Rust NIST CTR_DRBG가 저장소에 없었다 | 하 | 계산기 것을 시험 공용으로 쓸지 판단 |

## 2. 항목

### F-1 `DecapsulationKey`에 `KeyExport`가 없다

- **현상:** `ml-kem` 0.3은 `DecapsulationKey`에 `KeyExport`(64바이트 seed)를 구현한다. `smaug-t`는 고유 메서드 `to_seed() -> Option<…>`만 있다. 그래서 제네릭 코드가 비밀키를 바이트로 내보낼 수 없고, 계산기는 알고리즘별 훅(`KemSpec::export_seed`)을 두었다.
- **이유 추정:** `from_expanded_bytes`로 읽은 키에는 seed가 없어서 무조건 성공하는 `to_bytes`를 줄 수 없다.
- **참고:** `ml-kem`은 같은 문제를 `KeyExport::to_bytes`에서 `expect("should be initialized from a seed")`로 처리한다 (확장 형식으로 읽은 키는 panic).
- **추천:** 0.2에서 `KeyExport`를 구현한다. 선택지는 두 가지다.
  - (가) `ml-kem`처럼 seed가 없으면 panic. 생태계와 같고 간단하다. 문서에 panic 조건을 적는다. **추천.**
  - (나) 확장 형식 키를 별도 타입으로 분리. 안전하지만 API가 커진다.
- **NTRU+:** 처음부터 seed 기반 `KeyInit` + `KeyExport`로 설계한다.

### F-2 `getrandom` 기능이 없다

- **현상:** `ml-kem`은 `getrandom = ["kem/getrandom"]` 기능으로 `MlKem768::generate_keypair()`, `ek.encapsulate()`를 준다. `smaug-t`에는 이 기능이 없어서 사용자가 RNG를 직접 구해 넘겨야 한다.
- **계산기 영향:** 없음. 계산기는 자체 RNG 다리(`CalcRng` → `rand_core` 0.10)를 쓴다. 결정적 실행과 KAT 재현에 필요하기 때문이다.
- **추천:** 0.2에 `getrandom` 기능을 더한다 (`no_std` 기본값은 유지, 기능은 선택). README 예제도 `generate_keypair()`로 줄일 수 있다. NTRU+도 같게 한다.

### F-3 확장 비밀키 형식이 trait 밖에 있다

- **현상:** C·KAT 형식(`s || d || pk`)은 `smaug-t`의 고유 메서드 `from_expanded_bytes`, `to_expanded_bytes`로만 다룬다. `ml-kem`은 같은 일을 deprecated trait `ExpandedKeyEncoding`으로 한다. 공통 trait이 없다.
- **계산기 영향:** 훅 `KemSpec::{expanded_len, to_expanded, from_expanded}`로 처리했다. KAT의 `sk` 비교와 `.rsp`의 `sk`로 디캡슐화하는 데 쓴다.
- **추천:** 이름은 지금대로 둔다. NTRU+도 C·KAT 형식이 있으면 같은 이름(`from_expanded_bytes`, `to_expanded_bytes`)과 같은 오류 규칙(`InvalidKey`)을 쓴다. 그러면 훅을 매크로 하나로 만들 수 있다.

### F-4 RNG 호출 순서는 KAT 재현의 전제다

- **현상:** `Generate`는 `d`(32), seed(32)를 **두 번** 뽑고, `encapsulate_with_rng`는 `mu`를 한 번 뽑는다. NIST CTR_DRBG는 호출마다 상태를 갱신하므로, 64바이트를 한 번에 뽑으면 결과가 달라진다. 계산기의 `kpqc-calc kat`과 `--seed` 결정적 실행이 이 순서에 기댄다.
- **추천:** `Generate`와 `Encapsulate` 문서에 "난수를 뽑는 순서와 크기는 C와 같고, semver로 지킨다"라고 적는다. 지금은 `Generate` 구현 주석에만 있다. NTRU+도 같은 약속을 둔다.

### F-5 `ParameterSet::NAME`

- **현상:** 값이 `smaugt_mode1`처럼 C의 KAT 파일 이름이다. 계산기 이름(`smaug-t-1`)과 다르다.
- **추천:** 그대로 둔다. 디버그 출력과 KAT 파일 이름 찾기에 쓸모가 있다. 사람이 읽는 이름은 계산기(통일 API 계층)가 정한다.

### F-6 Rust NIST CTR_DRBG

- **현상:** 라이브러리 KAT 시험은 C DRBG가 뽑은 `d`, `seed`, `mu`를 미리 적은 `kat-inputs-*.txt`를 쓴다. Rust DRBG가 없었기 때문이다.
- **계산기:** `calc_core::rng::CtrDrbg`(AES-256, 파생 함수 없음, `rng.c`와 같음)를 만들었다. 시험 `drbg_matches_c_inputs`에서 `kat-inputs`와 일치를 확인했다.
- **추천:** NTRU+는 `.rsp`의 seed만으로 KAT를 돌릴 수 있도록 이 DRBG를 시험용(dev-dependency) 코드로 쓸지 판단한다. 라이브러리 크레이트 안으로 넣지는 않는다.

## 3. 잘 된 점 (유지할 것)

- `KeyInit`으로 받는 64바이트 seed 형식이 `ml-kem`(`d || z`)과 같은 모양이라 계산기의 비밀키 형식을 하나로 정할 수 있었다.
- `TryKeyInit` 공개키, `Ciphertext`, `SharedKey`의 크기가 모두 `typenum`으로 나와서 길이 검사를 제네릭으로 했다.
- `Decapsulate`가 실패하지 않는다(암묵적 거부). 계산기 쪽 오류 처리가 단순하다.
- `Debug`가 비밀을 보여 주지 않는다.

## 4. `ntru-plus` 0.1.1을 붙여 본 결과 (2026-12-28)

**결론:** 세 파라미터 셋이 어댑터로 붙었고 공식 KAT 300건이 `kpqc-calc kat`으로 모두 일치한다. 앞의 의견은 대부분 반영되어 있었다. 고쳐야 할 결함은 없다.

| 번호 | `ntru-plus` 0.1.1에서 | 결과 |
|---|---|---|
| F-1 seed 내보내기 | `DecapsulationKey`가 `KeyInit` + `KeyExport`를 구현 | 해결. 훅이 `KeyExport::to_bytes` 한 줄이 되었다 |
| F-2 `getrandom` 기능 | 있음 | 해결 |
| F-3 확장 비밀키 이름 | 같은 이름, 같은 오류 규칙 | 해결. 대신 타입이 다르다 (N-1) |
| F-4 RNG 순서 | CTR_DRBG로 KAT가 재현된다 | 해결 |

새로 본 것:

| 번호 | 내용 | 심각도 | 추천 |
|---|---|---|---|
| N-1 | 확장 비밀키가 별도 타입 `ExpandedDecapsulationKey`다. `smaug-t`는 같은 타입이다 | 하 | 그대로 둠. F-1의 (나)안이고 panic이 없어 더 안전하다. 어댑터는 연관 타입 `KemSpec::Expanded`로 둘 다 받는다. `smaug-t` 0.2에서 같은 모양으로 맞출지 검토 |
| N-2 | 디캡슐화가 실패할 수 있다 (명시적 거부). `Decapsulate`가 아니라 `TryDecapsulate`만 된다 | 하 | 알고리즘 성질이므로 그대로 둠. 이름으로 고르는 계층은 호출자에게 알려야 해서 `DynKem::explicit_rejection()`을 두었다 |
| N-3 | 캡슐화가 뽑는 난수 길이(`MSG_BYTES`)가 KEM마다 다르다 (16~144 B) | 하 | `ParameterSet::MSG_BYTES`가 공개라서 충분했다. 세 크레이트가 이 이름을 유지하면 좋다 |

## 5. `haetae-sig` 0.1.0을 붙여 본 결과 (2026-12-28)

**결론:** 세 모드가 `DynSig`로 붙었고 공식 KAT 300건이 모두 일치한다. 고쳐야 할 결함은 없다. 아래는 쓰면서 느낀 점이다.

| 번호 | 내용 | 심각도 | 추천 |
|---|---|---|---|
| H-1 | `SigningKey::to_seed`가 `[u8; 32]`를 그대로 돌려준다. `to_expanded_bytes`는 `Zeroizing`이다 | 하 | 0.2에서 `Zeroizing<[u8; 32]>`로 맞추면 호출자가 지우는 일을 잊지 않는다 (호환을 깨는 변경) |
| H-2 | 문맥이 255 B를 넘은 오류와 검증 실패가 같은 `signature::Error`다. 최대 길이 상수도 공개되어 있지 않다 | 하 | `MAX_CONTEXT`를 공개하면 충분하다. 계산기는 255를 직접 적었다. `aimer-sig`도 같다 |
| H-3 | `signature` trait에 문맥이 없어서 문맥을 쓰는 제네릭 코드는 크레이트마다 연결해야 한다 | 하 | 그대로 둠. `haetae-sig`와 `aimer-sig`의 메서드 이름(`*_with_context`, `try_sign_with_context_rng`)이 같으므로 이 약속을 유지한다 |
| H-4 | 최적화하지 않은 빌드의 스택 사용량이 README에 숫자로 없다 | 하 (문서) | 키 생성, 서명, 검증을 한 번씩 돌려 성공한 가장 작은 스택(x86_64 Windows): 디버그 모드 2 384 KiB, 모드 3 512 KiB, 모드 5 640 KiB. 릴리스 96~160 KiB. Windows 주 스레드(1 MiB)에서 디버그 빌드는 여유가 적다. 계산기는 8 MiB 스레드에서 돌린다 |

## 6. `aimer-sig` 0.1.0을 붙여 본 결과 (2026-12-30)

**결론:** 여섯 세트가 `DynSig`로 붙었고 공식 KAT 600건이 모두 일치한다. 고쳐야 할 결함은 없다. 메서드 이름이 `haetae-sig`와 같아서 서명과 검증 코드는 타입 이름만 바꿔 그대로 썼다. `to_bytes`가 `Zeroizing`이고 H-1 같은 불편이 없다.

| 번호 | 내용 | 심각도 | 추천 |
|---|---|---|---|
| A-1 | 문맥 최대 길이(255)와 서명 난수 길이가 공개 상수가 아니다. 난수 길이는 `SECURITY_BITS / 8`로 계산했다 | 하 | H-2와 같다. 0.2에서 `MAX_CONTEXT`를 두 서명 크레이트에 함께 공개한다 |
| A-2 | `InvalidKey` 하나가 길이 오류와 "세 부분이 맞지 않음"을 함께 뜻한다 | 하 | 그대로 둠. 길이는 호출자가 먼저 볼 수 있고, 계산기도 그렇게 했다 |
| A-3 | 같은 수준의 `f`와 `s`는 키 형식과 값이 같아서 한쪽 키가 다른 쪽에서 그대로 읽힌다 | 하 (문서) | README의 "Keys"에 한 줄 적으면 좋다. 계산기는 PEM 라벨로 구분한다 |
| A-4 | 최적화하지 않은 빌드의 스택 사용량이 README에 숫자로 없다 | 하 (문서) | 아래 실측을 참고한다 |

`Box<dyn DynSig>`를 거쳐 키 생성, 서명, 검증을 한 번씩 돌려 성공한 가장 작은 스택 (x86_64 Windows, KiB, 재 본 크기는 64, 96, 128, 160, 192, 224, 256, 320, 384 …):

| | `128f` | `128s` | `192f` | `192s` | `256f` | `256s` |
|---|---|---|---|---|---|---|
| 릴리스 | 64 | 96 | 96 | 96 | 160 | 160 |
| debug | 96 | 96 | 160 | 160 | 384 | 224 |

계산기의 작업 스레드는 8 MiB다. 시험 `large_stack_has_room`은 모든 서명 알고리즘을 2 MiB에서 돌려 여유를 확인한다.
