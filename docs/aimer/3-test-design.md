# AIMer Stage 3: Test Design

- 작성: 2026-12-27 (검증 창)
- 상태: 완료 (승인: ADR-0026). 2026-12-27
- 입력: `2-conversion-design.md`(2절 공개 API, 5.1절, 7절 `hazmat`, 8절 등급), `1-analysis-report.md`, `comments/`, ADR-0024, ADR-0025
- 기준: AIMer v3.0 참조 구현, 커밋 `1453a7c` (`AIMer.zip`, ADR-0024)
- 본보기: `docs/haetae/3-test-design.md`

## 설명

Rust 구현과 C 참조 코드가 "같다"는 것을 확인할 시험을 정하고, 기대 결과를 C를 실행해 만들어 `baseline/aimer/`에 잠근다. 구조는 HAETAE와 같다. 여기에는 AIMer에서 다른 점을 자세히 적는다. 가장 큰 차이는 두 가지다. 서명이 결정적 내부 함수 몇 개(해시, 트리, MPC)로 나뉘어 있어서 C의 중간값을 해시 훅으로 꺼내 비교한다. 그리고 여섯 파라미터 셋의 C를 한 바이너리에 넣는다.

## 1. 결론

- **기대 결과를 모두 만들고 잠갔다.** 여섯 셋, 함수 36개(`hazmat` 27개, 공개 API 규칙 8개, 상수 1개), 사례 148,992건(T2~T5S)과 공식 KAT 600건. 기대값은 전부 C 실행 결과다. 파일 555개, `baseline/aimer/SHA256SUMS`.
- **공식 KAT 600건 재현.** 생성 과정에서 C가 공식 `.rsp`의 키와 서명을 바이트까지 다시 만드는 것을 확인하고, count마다 9가지를 비교한다.
- **설계서 7절의 함수가 모두 시험과 기대값을 가진다.** 서명을 해시 단계별로 나눈 `phase1`, `phase2`, `sign_mu`는 원본 서명 코드를 그대로 돌리면서 해시 출력만 바꿔 넣어 만든다.
- **설계서 7절 "KAT가 덮지 않는 것"이 모두 벡터로 있다.** 0 입력 S-box 키(입력 S-box ℓ개 각각), 여는 위치 0, N/2−1, N/2, N−1, RNG 실패, 문맥 경계, 조각 메시지, 체와 행렬의 경계.
- **마지막 S-box의 0 입력은 만들 수 없다** (4절 T5). 비선형이라 약 2^−λ의 탐색이 필요하다. T8 검토 항목으로 넘긴다.
- **C 자체 검사 통과.** gcc −O0, gcc −O2, clang −O3, ASan+UBSan(누수 검사 포함)에서 차이 0, 새니타이저 보고 0건. 값이 바뀌는 정수 변환도 0건이다.
- **커버리지:** `fips202.c`를 빼면 줄 97.4%, 분기 92.0% (목표 90% / 80%). 안 지난 곳은 할당 실패 경로와 마지막 S-box의 0 입력뿐이다. `fips202.c`를 넣으면 줄 85.0%, 분기 73.9%다 (AIMer가 쓰지 않는 SHA3 등).
- **원본에 대해 새로 기록할 것은 없다.** 기존 AIMER-COMMENT-001~007만 해당한다.
- **실행기 자체 검사에서 shim 버그 둘을 잡고 고쳤다** (C 원본 문제가 아님, 8절). H0 접두사가 셋마다 다른 것(0x00~0x50)을 훅이 놓쳤고, ASan 빌드에서 훅의 문맥 표가 넘쳤다. 둘 다 `selfcheck`가 잡았다.
- **`hazmat` 시그니처는 바꿀 필요가 없다.** 다만 설계서가 정하지 않은 출력 형식 몇 가지를 10.1절에 정했다.
- Rust 연결은 아직 안 된다. `rust-impl` 기능은 알아볼 수 있는 메시지로 빌드가 멈춘다 (9절).

## 2. "같다"의 정의

1. **함수 단위:** 같은 입력 바이트에 출력 바이트가 모두 같다. 반환값(0 성공, 1 실패)도 출력이다.
2. **실패:** C가 실패를 돌려주면 반환값 1만 비교한다. 남은 버퍼 내용은 비교하지 않는다.
3. **API 규칙:** Rust API가 C보다 엄격한 곳(서명 키의 `ct` 재계산과 0 입력 검사, 길이 검사, 문맥 255바이트, RNG 실패)은 C 부품을 조합한 규칙 함수(`sk_from_bytes`, `vk_from_bytes`, `api_*`)로 기준값을 만든다. 기대 결과 예외 표는 없다.
4. **C의 정의되지 않은 값:** 검증이 초기화하지 않은 노드를 해시하는 부분(AIMER-COMMENT-005)은 결과에 영향이 없다. `reconstruct_leaves`는 노드를 0으로 채운 뒤 C를 부르고, 숨긴 잎을 0으로 낸다.
5. 상수 시간과 소거는 "같다"에 넣지 않는다.

## 3. 구성과 실행

| 경로 | 내용 |
|---|---|
| `verify/aimer-ref/` | C 참조 코드를 `cc`로 빌드해 FFI로 부른다. `publish = false`, `unsafe`는 여기만 |
| `verify/aimer-ref/csrc/shim_param.c` | 원본 `.c`를 고치지 않고 `#include`해서 static 함수까지 이름으로 부른다. 해시 훅, 주입 난수, 규칙 함수 |
| `verify/aimer-ref/csrc/rename.h` | 여섯 셋을 한 바이너리에 넣기 위한 이름 바꾸기 (`fips202`, `randombytes`) |
| `verify/aimer-tests/` | 실행기 `aimer-verify`(gen, check, diff, faults, selfcheck, catalog)와 `cargo test` |
| `verify/scripts/aimer-c-check.sh` | C 자체 검사 (8절) |
| `baseline/aimer/` | 기대 결과, `SHA256SUMS`, 생성 스크립트 `gen.sh` |

### 3.1 C 빌드

- C 원본은 저장소에 넣지 않는다. 메인 체크아웃의 `reference/build/aimer-v3/zip/Reference_Implementation`(gitignore, 커밋 `1453a7c`와 같음)을 쓴다. 다른 곳이면 `AIMER_REF_DIR`.
- 여섯 셋을 각각 **두 형**으로 빌드한다. `c`는 기본 컴파일러(cc 크레이트, gcc −O3)이고 `c-alt`는 다른 컴파일러(기본 clang −O1)다. baseline은 `c`로 만들고 `c-alt`가 같은 결과를 내는지 전부 비교한다.
- 이름 충돌: shim이 `AIMER_NAMESPACE`를 `aimer_shim_<셋>_`으로 바꾸고, 원본이 이름공간에 넣지 않은 `fips202`와 `randombytes`는 `rename.h`로 바꾼다. 진입점은 `aimer_ref_call_<셋>`, `aimer_ref_call_alt_<셋>`이다.
- 난수는 주입 버퍼에서 읽는다. 버퍼가 모자라면 0으로 채우고 실패를 기록한다 (원본은 `randombytes`의 반환값을 보지 않는다. AIMER-COMMENT-007).
- **해시 훅.** `sign.c`를 포함할 때 `hash_init`, `hash_init_prefix`, `hash_squeeze`, `hash_ctx_release`를 훅으로 바꾼다. 훅은 문맥 주소와 접두사로 어느 해시인지 알아내서 μ(H0), salt와 루트 시드(H3), h1(H1), h2(H2), ε(ExpandH1), 여는 위치(ExpandH2)를 기록한다. 주입 모드에서는 μ, salt, 루트 시드, h1을 주어진 값으로 바꿔 넣는다. 그래서 `sign_mu`, `phase1`, `phase2`는 원본 서명 코드가 그대로 만든 결과다.
- **자체 대조 (`SELF`).** C에 같은 계산이 두 벌 있는 곳은 shim이 매번 둘을 비교하고, 다르면 실행기가 실패로 센다: `gf_mul`과 `gf_mul_add`, `gf_sqr`과 `gf_mul(a, a)`, `gf_mat_vec_mul`과 `_rowpar`와 두 `_add`, `aim3_generate_linear_public`과 `_secret`(전치), 서명자와 검증자 행렬로 돌린 `aim3_mpc`, `sbox`와 `aim3_sbox_outputs`, `api_generate`와 `crypto_sign_keypair`, `api_sign_rng`와 `crypto_sign_signature`.

### 3.2 실행

```bash
# WSL. target 폴더는 WSL 홈에 둔다. 다른 창과 나눠 쓰지 않는다
export CARGO_TARGET_DIR=$HOME/kpqc-target/verify-aimer AIMER_THREADS=2
baseline/aimer/gen.sh --verify                        # 잠금 확인 (시험 전후)
cd verify && cargo test --release -p aimer-tests -- --test-threads=1   # T1, T3~T5S, ACC 100회 (c와 c-alt)
aimer-verify check --baseline ../baseline/aimer --target c|c-alt [--suite T2] [--param 192s] [--func mpc]
aimer-verify diff --a c --b c-alt --seconds 60        # 새 무작위 입력으로 비교 (T7)
aimer-verify faults                                   # 출력을 망가뜨린 대상을 모든 묶음이 잡는가
aimer-verify selfcheck                                # 훅 대 조합 함수, crypto_sign/open
scripts/aimer-c-check.sh matrix | sanitize | coverage
```

환경 변수: `AIMER_REF_DIR`, `AIMER_REF_CC`, `AIMER_REF_CFLAGS`, `AIMER_REF_ALT_CC`, `AIMER_REF_ALT_CFLAGS`(C 빌드), `AIMER_THREADS`(기본 2), `AIMER_PROGRESS`, `AIMER_TRACE`(중단된 입력 찾기).

## 4. 시험별 설계

### T1 공식 KAT

| 항목 | 내용 |
|---|---|
| 입력 | 공식 `KAT/aimer-*/PQCsignKAT_{48,72,96}.{req,rsp}`, 셋마다 100건. 해시는 `docs/project/references.md`와 같고 `gen.sh`에 고정했다. 문맥은 비어 있다 |
| 저장 | `.req`는 여섯 셋이 같아서 한 번(`kat/PQCsignKAT.req`)만 넣었다. `.rsp`(22 MB)는 짧은 형태 `kat/aimer-<셋>.txt`로 줄였다: count마다 KAT 생성기가 DRBG에서 뽑는 바이트(pt, iv, 거부되면 다시, ρ), 서명의 SHA-256, pk, sk. 생성할 때 C가 `.rsp`의 키와 서명 전체를 다시 만드는지 확인한다. MIT 라이선스 파일도 넣었다 |
| 비교 (count마다 9가지) | `keypair_internal`, `api_generate`, `sign_internal`, `mu`→`sign_mu`, `api_sign_rng`, `verify_internal`, `api_verify`, `sk_from_bytes`, `vk_from_bytes` |
| 판정 | 600건 모두 같음 |

`api_generate`와 `api_sign_rng`가 Rust `generate`와 `RandomizedSigner`의 RNG 경로다. 뽑은 바이트 수까지 비교한다. 대상 구현은 DRBG가 필요 없다.

### T2 함수 단위 무작위 벡터

- 대상은 부록 A의 함수다. 함수당 1,000건, 서명이 드는 함수는 f 셋 100건, s 셋 25건이다.
- 짝수 사례는 실제 서명에 나오는 것과 비슷한 값(풀의 키, KAT식 서명, 생성한 행렬), 홀수 사례는 희소한 값과 아무 바이트다.
- 체 함수는 사례 하나에 16개, `mul64`는 64개 값을 묶는다.
- 파라미터와 무관한 `mul64`, `parity64`는 128f에만 있다.

### T3 경계·극단값

| 인자 | 값 |
|---|---|
| 체 원소 | 0, 1, 최상위 비트, 모두 1, 워드 경계 비트(63, 64, 127, 128, ...), 0x55, 0xAA, 축약 다항식의 아래 항, 최상위+1. `gf_mul`은 모든 짝 |
| `mul64` | 0, 1, 2, 2⁶³, 2⁶⁴−1, 2³², 2³²−1, 0x55…, 2⁶³+1의 모든 짝 |
| 행렬 | 0, 모두 1, 단위, 위 삼각, 한 비트(네 모서리, 워드 경계 63/64) × 위의 벡터 |
| `parity64` | 0, 모두 1, 대각, 홀수 행, 행 번호, 아래 j비트, 첫 행, 끝 행, 0x55 |
| `sbox` | j = 0..ℓ 각각에 위의 체 원소 |
| 해시·메시지 길이 | μ의 흡수 길이가 SHAKE 블록(168, 136바이트) 경계의 앞뒤가 되는 문맥·메시지 길이 |
| 트리·테이프 | 반복 0, 1, τ−1, 참가자 0, 1, N−2, N−1, 시드 0과 모두 1 |
| 키 | pt, iv가 0 또는 모두 1, 서명 키가 0 또는 모두 1 |

### T4 형식이 틀린 입력

| 묶음 | 입력 |
|---|---|
| `sk_from_bytes-bad`, `api_sign_det-bad-sk`, `api_sign_rng-bad-sk` | 풀의 키 네 개마다 pt, iv, ct의 첫 비트와 끝 비트, 아무 비트, 다른 키의 ct. 틀린 길이(0, 1, 3B−1, 3B+1), 검증 키를 준 것 |
| `vk_from_bytes-bad`, `api_verify-bad-vk`, `verify_internal-bad-vk` | 틀린 길이, 서명 키를 준 것. iv와 ct의 비트를 바꾼 키(가져오기는 되고 검증은 실패) |
| `verify_internal-bad-sig`, `api_verify-bad-sig` | 서명의 각 칸(salt, h1, h2, 반복마다 reveal_path, missing_commitment, delta_pt, delta_ys, delta_c, missing_alpha)의 첫·끝 비트, 다른 메시지의 서명, 틀린 길이 |
| `*-ctx` | 문맥 0, 1, 254, 255, 256, 257, 511, 512, 1,000바이트. 길이를 256으로 나눈 나머지로 처리하면 통과하는 서명도 넣었다 |
| `api_generate-rng` | RNG가 0, 1, B−1, B, B+1, 1.5B, 2B−1, 2B바이트만 주는 경우: pt만 주고 실패, iv 중간에 실패 |
| `api_sign_rng-rng` | ρ가 0, 1, B−1, B, B+1바이트 |

깨진 서명은 여섯 셋 모두 하나도 검증을 통과하지 않는다. 문맥은 255바이트까지만 된다.

### T5 드문 경로

`T5/`는 바로 만들 수 있는 것, `T5S/`는 C로 찾아낸 것이다. 찾아낸 입력은 그대로 저장하므로 시험할 때 다시 찾지 않는다.

| 묶음 | 내용 |
|---|---|
| `api_sign_det-kat` | KAT 메시지 100개의 결정적 서명 (ρ = 0) |
| `verify_internal-bitflip` | 서명의 임의 비트 300개(s 셋 60개), 메시지와 문맥의 비트 |
| `sign_internal-lengths` | 문맥과 메시지 길이 조합 |
| `api_sign_parts-split`, `api_verify_parts-split` | 같은 메시지를 여러 조각으로: 통째로, 빈 조각 앞뒤, 한 바이트씩, 빈 조각 여럿, 블록 경계에서 자름. 조각을 바꾸거나 한 바이트를 뺀 것은 거부 |
| `keypair_internal-zero` | **S-box 입력이 0이 되는 키** (입력 S-box ℓ개 각각, iv 둘씩). `pt·M_j = b_j`를 GF(2)에서 풀어 만든다. 키 생성은 거부한다. pt의 한 비트를 바꾼 이웃은 받아들인다 |
| `sk_from_bytes-zero`, `api_sign_det-zero-key` | 같은 키를 서명 키 바이트로 (ct는 0과 아무 값). 거부 |
| `sign_internal-zero-key` | 같은 키를 검사 없이 서명. C는 서명을 만든다 (AIMER-COMMENT-003. Rust `sign_internal`도 검사하지 않는다) |
| `sbox_values-zero` | 같은 키의 S-box 입력과 출력. 해당 입력이 0이다 |
| `api_generate-retry` | RNG의 첫 (pt, iv)가 0 입력 키여서 키 생성이 다시 뽑는 경우. 다시 뽑을 바이트가 모자라면 실패 |
| `T5S/sign_internal-index` | **여는 위치가 0, N/2−1, N/2, N−1인 반복이 있는 서명.** ρ를 바꿔 가며 찾았다 (f 셋 2개, s 셋 10~20개 서명) |
| `T5S/verify_internal-index` | 같은 서명의 검증, 그리고 그 반복의 reveal_path, missing_commitment, missing_alpha를 바꾼 것(거부) |
| `ACC` | 키 생성 → 서명 → 검증을 해시로 이어서 100회, 4줄기. 10회, 100회에서 해시를 적었다 |

**만들 수 없는 것 (빠뜨린 것이 아님):**

- **마지막 S-box의 입력이 0인 키.** 마지막 S-box의 입력은 `x_ℓ = Σ M_{ℓ+j}·y_j + b_ℓ`이고 `y_j`가 pt의 비선형 함수라서 선형 방정식으로 풀리지 않는다. 확률은 키마다 약 2^−λ다. C의 `aim3_nozeroinpsb`도 이 경우를 검사하지만 시험으로 닿을 수 없다. **5단계에 코드로 검토한다** (7절 T8).
- 메모리 할당 실패 경로(`malloc`이 NULL). Rust에 해당하는 코드가 없다.
- `fips202.c`의 SHA3 함수. AIMer가 쓰지 않는다.

## 5. 입력 생성과 형식

### 5.1 정규 형식 (`codec.rs`)

- 체 원소: λ/8바이트(원본의 바이트 순서, `gf_to_bytes`와 같음). `gf_from_bytes`의 출력만 u64 워드 W개, 리틀 엔디언이다.
- 행렬: λ개 행, 행마다 체 원소 하나. 행 i가 `M`의 i번째 행이고 `v·M = (v의 비트 i가 1인 행들의 XOR)`. 전치하지 않은 형이다 (설계서 7절).
- 가변 길이 바이트: u32 길이(리틀 엔디언) + 바이트. 조각 메시지: u32 조각 수 + 가변 길이 조각들.
- 반환값: 1바이트 (0 성공, 1 실패). 그 밖의 정수: u8(반복, 참가자, j), u32, u64는 리틀 엔디언.
- 함수마다 입력과 출력은 부록 B에 있다.

### 5.2 고정 시드와 파일

- xoshiro256**, 시드는 라벨(예: `T2/192s/mpc`)의 FNV-1a 64비트. 암호용이 아니고 재현만 목적이다. 풀(키 4개, 서명 4개)도 라벨로 만든다.
- `<시험>/<셋>/<묶음>.txt`. 32 KiB 이하면 입력과 출력을 모두 적고, 넘으면 출력 해시(8바이트)와 전체 입출력의 SHA-256을 적는다. `T5S`는 항상 모두 적는다.

## 6. 강도 측정

| 지표 | 목표 | 현재 |
|---|---|---|
| C 원본 커버리지 줄/분기 | 90% / 80% | `fips202.c` 제외 줄 97.4%, 분기 92.0%. 포함하면 85.0% / 73.9% (8절) |
| 실행기의 검출력 | 모든 묶음 | `faults`: 함수마다 출력 한 비트를 망가뜨린 대상을 그 함수의 모든 묶음, KAT, ACC가 잡는다 (8절) |
| 변이 점수 (Rust) | 80% | 5단계 |
| 퍼징 시간 | 대상별 CPU 24시간 (v0.1 전 최소 1시간) | 5단계 |
| 차이 | 0건 | C 대 C 0건 |

## 7. T6~T8

- **T6:** C는 8절의 ASan·UBSan. Rust는 5단계에 debug 빌드(넘침 검사)와 Miri로 같은 baseline을 돌린다.
- **T7:** `aimer-verify diff`가 T2와 같은 생성기로 새 입력을 만들어 두 대상을 비교한다. 5단계에 Rust와 C를 비교하고 cargo-fuzz 대상을 더한다.
- **T8 (5단계 검토 항목):** 마지막 S-box의 0 입력 검사(4절), 여는 경로와 숨긴 노드(설계서 8절의 시드 트리, AIMER-COMMENT-005), 소거(AIMER-COMMENT-006), RNG 실패 처리(AIMER-COMMENT-007), H3 입력 순서가 C와 같은지(AIMER-COMMENT-001. KAT와 `h3`가 잡지만 주석과 문서도 본다), 슬라이스 길이 검사, `Debug` 출력에 비밀이 없는지.

## 8. C 자체 검사 결과

WSL2, gcc 15.2, clang 21.1. 기록은 메인 체크아웃 `reference/build/verify-aimer/` (gitignore).

| 검사 | 설정 | 결과 |
|---|---|---|
| 컴파일러 | gcc −O0, gcc −O2, clang −O3. 두 형 모두 같은 컴파일러, ACC 100회 | 세 번 모두 148,992건과 KAT 600건 통과, 차이 0 |
| 메모리·UB | clang −O1, ASan + UBSan + 누수 검사, 첫 보고에서 중단 | 통과. **보고 0건** |
| 정수 변환 | clang −O1, 값이 바뀌는 변환과 부호 없는 넘침만 기록. f 셋 세 개 (s 셋은 N, τ만 다르고 같은 줄을 지난다. 이 빌드는 몇 배 느리다) | 77,143건 통과. 8.1절 |
| C에만 있는 API | `selfcheck`: 훅이 기록한 μ, salt, 루트 시드, h1, ε, h2, 여는 위치를 조합 함수와 대조, 마지막 S-box의 앞먹임(`sbox(x_ℓ) = pt + ct`), `crypto_sign`과 `crypto_sign_open`, 바뀐 바이트 거부, 문맥 256바이트. 여섯 셋, 두 형 | 통과 (ASan 빌드 포함) |
| C 대 C 차등 | `diff --a c --b c-alt`, 새 입력 | 60초, 2,008건, 차이 0 |
| `cargo test` | T1, T3~T5S, ACC 100회, 크기 (`c`와 `c-alt`) | 7개 통과 |
| 재생성 | `gen.sh`를 두 번 | 554개 파일이 바이트까지 같음 |
| 실행기의 검출력 | `faults`: 함수 하나의 출력 한 비트(입력으로 고름)를 망가뜨린 대상. 여섯 셋의 T2~T5S 모든 묶음, 그리고 KAT 첫 3건과 ACC 10회를 쓰는 함수마다 | 616곳 모두 실패로 잡음. 묶음이 없는 함수 0 |
| 실행기 자체 | baseline 사본의 출력 하나, KAT 서명 해시 한 글자, 파일 하나 지움, 파일 하나 더함 | 모두 실패로 잡음 |
| 기능 조합 | `--no-default-features` / `--features rust-impl` | 경고 없이 빌드됨 / 메시지와 함께 멈춤 (의도대로) |

**shim 수정 두 가지 (C 원본 문제가 아님).** (1) 훅이 μ를 접두사 0으로만 알아봐서 128f 밖에서 μ를 기록하지도 바꿔 넣지도 못했다. `selfcheck`가 잡았고 baseline을 만들기 전에 고쳤다. (2) ASan의 가짜 스택은 해시 문맥 주소를 매번 새로 준다. 주소표가 넘쳐 살아 있는 문맥을 잊었고, ASan 빌드의 `selfcheck`가 잡았다. 문맥을 해제할 때 표에서 빼도록 고쳤다. 일반 빌드의 출력은 바뀌지 않는다 (훅을 쓰는 `sign_mu`, `phase1`, `phase2`의 T2를 두 형으로 다시 확인).

커버리지 (gcc −O0, f 셋 세 개를 합침. s 셋은 N, τ만 다르다): **`fips202.c`를 빼면 줄 97.4% (1,007/1,034), 분기 92.0% (219/238)**. `fips202.c`를 넣으면 줄 85.0% (1,302/1,531), 분기 73.9% (241/326)이다. AIMer는 증분 SHAKE만 쓰고(`hash.c`), `fips202.c`의 나머지(비증분 SHAKE, 문맥 복제, SHA3)는 부르지 않는다.

| 파일 | 줄 | 분기 |
|---|---|---|
| `field128.c`, `field192.c`, `field256.c`, `field_common.c`, `field_internal.h`, `hash.c`, `tree.c` | 100% | 100% |
| `aim3.c` | 119/122 | 56/58 |
| `sign.c` | 297/321 | 91/108 |
| `common/fips202.c` | 295/497 | 22/88 |

실행되지 않은 곳:

| 위치 | 이유 |
|---|---|
| `aim3.c` 173-176 | **마지막 S-box의 입력이 0인 경우** (4절 T5). 만들 수 없다. 5단계에 코드로 검토한다 |
| `aim3.c` 132, `sign.c` 94, 278, 319-324, 335-340, 427, 513, 565-570 | 메모리 할당 실패와 그 전파. Rust에 해당하는 코드가 없다 |
| `sign.c` 259 | `crypto_sign_keypair`에 NULL 포인터 |
| `sign.c` 438 | `crypto_sign`의 서명 실패 (할당 실패로만 생긴다) |
| `common/fips202.c` 202줄 | AIMer가 쓰지 않는 함수 |

### 8.1 정수 변환 (정의된 동작)

값이 바뀌는 형 변환(잘림, 부호 바뀜)은 **0건**이다. 부호 없는 시프트로 비트가 밀려나는 곳과 부호 없는 뺄셈 넘침만 있고, 모두 의도된 동작이다. Rust에서도 panic하지 않는다 (`<<`는 시프트 양이 64보다 작으면 밀려난 비트를 버린다). 마스크는 `0u64.wrapping_sub(bit)`나 `bit.wrapping_neg()`로 옮긴다.

| 위치 | 내용 |
|---|---|
| `common/fips202.c` (58곳) | Keccak 회전 |
| `field128.c:13-20`, `field192.c:13-25`, `field256.c:13-30` | `gf_mod`의 축약 시프트 |
| `field128.c:62-90`, `field192.c:85-100`, `field256.c:116-134` | 곱셈 표의 마스크 `0U - (index & 1)` |
| `field_internal.h:24-60, 157-183` | `poly64_mul`과 전치의 시프트 |
| `field_common.c:170` | `parity_merge`의 시프트 |
| `aim3.c:27` | 행렬 생성의 마스크 `(uint64_t)-1 << (row % 64)` |

## 9. Rust 구현 연결 방법

1. 구현 창이 `crates/aimer-sig`에 `hazmat` 기능을 만들고 함수 이름 대응을 `docs/aimer/`에 적는다.
2. 검증 창이 `verify/aimer-tests/src/target_rust.rs`를 쓰고, `Cargo.toml`에 의존성을 더하고, `lib.rs`의 `compile_error!`를 지운다. 지금 `--features rust-impl`은 "crates/aimer-sig와 hazmat이 필요하다"는 메시지로 빌드가 멈춘다.
3. `Target::call(param, 함수 이름, 입력 바이트) -> Result<출력 바이트, CallError>` 하나를 구현한다. 입력과 출력은 부록 B 형식이다. 파라미터는 `match`로 여섯 타입 중 하나를 골라 `::<P>`로 부른다.
4. 대응 규칙:
   - Rust의 `Err`와 `None`은 반환값 1로 옮긴다.
   - `api_generate` = `SigningKey::<P>::generate`(입력 바이트를 차례로 돌려주고 모자라면 실패하는 RNG) → 반환값, vk, sk, 뽑은 바이트 수
   - `api_sign_rng` = `SigningKey::from_bytes` → `try_sign_with_context_rng`. `api_sign_det` = `from_bytes` → 결정적 서명. `api_sign_parts` = 조각 서명 API
   - `api_verify` = `VerifyingKey::try_from` → `Signature::try_from` → `verify_with_context`. `api_verify_parts` = 조각 검증 API
   - `sk_from_bytes`의 출력은 반환값과 vk(성공 때), `vk_from_bytes`는 반환값과 vk 바이트
   - `params`는 선택 함수다. 없으면 `Unsupported`.
5. C 없이도 돈다: `--no-default-features --features rust-impl`. 올바른 키와 서명을 Rust가 만들고, 입력 전체의 SHA-256이 baseline과 다르면 실패한다.
6. 이 파일들은 검증 창이 관리한다. 구현 창은 읽기만 한다 (ADR-0006).

## 10. 구현 창과 메인 창에 전할 것

### 10.1 `hazmat` 형식 (시그니처는 설계서 7절 그대로)

설계서 7절의 27개를 모두 시험한다. 시그니처를 바꿀 필요는 없다. 설계서가 정하지 않은 부분은 이렇게 정했다. 이것과 다르게 만들면 대응 코드에서 바꿔야 한다.

| 함수 | 정한 것 |
|---|---|
| `keypair_internal` | 출력은 ct. `None`(0 입력)은 반환값 1 |
| `sign_mu` | 반환값이 없다 (μ와 서명 키를 검사하지 않음). 출력은 서명 바이트 |
| `mu` | 문맥이 255바이트를 넘으면 `None` |
| `h3` | 출력은 salt(B바이트) 다음 루트 시드 τ개 |
| `expand_h1` | 반복 `rep`의 ε (ℓ+1개). 같은 h1에서 반복 0부터 차례로 뽑은 것의 `rep`번째 |
| `expand_h2` | τ개 여는 위치. 각각 `& (N−1)`을 한 값 |
| `commit_and_expand_tape` | 출력은 커밋(2B) 다음 테이프 `pt, y[ℓ], a[ℓ+1], c`. 테이프는 해시에서 나온 바이트 그대로 |
| `mul64` | `(hi, lo)` 순서 |
| `generate_linear` | 행렬 2ℓ개(전치하지 않은 형, 5.1절), 벡터 ℓ+1개 |
| `mat_vec_mul` | `v·M` (5.1절의 행 XOR) |
| `transpose` | C `gf_mat_rowpar_layout`과 같은 바이트 |
| `parity64` | 결과의 비트 j = `s[j]`의 패리티 (T3의 `row=j`, `diagonal`로 확인) |
| `sbox` | j = 0..ℓ. 입력 S-box(j < ℓ)와 마지막 S-box(j = ℓ) 모두. 0의 역원은 0 |
| `sbox_values` | 입력 x[0..ℓ], 출력 y[0..ℓ]. 아무 서명 키 바이트에도 정의된다 (검사 없음) |
| `mpc` | 출력은 x 몫 ℓ+1개, z 몫 ℓ+1개, b 몫 ℓ+1개. 참가자 N−1은 Δ를 더한 몫 |
| `open_path` | 경로 순서는 C `reveal_all_but`과 같다 (잎의 형제부터 뿌리 쪽으로). 둘째 출력은 숨긴 잎의 시드 |
| `reconstruct_leaves` | N개 잎, 숨긴 자리는 0 |
| `phase1` | 출력 h1 다음 반복마다 deltas = (delta_pt, delta_ys[ℓ], delta_c), 서명에 들어가는 바이트 그대로 |
| `phase2` | 입력 deltas가 sk, salt, 루트 시드에서 나오는 값과 다르면 정의 밖이다 (실행기가 그런 입력을 주지 않는다) |

### 10.2 4단계에 전할 것

- H0 접두사는 셋마다 다르다 (`0x00, 0x10, …, 0x50`). H1~H5는 1~5로 같다. 검증 창이 이것을 놓쳐 shim 버그를 냈다. Rust도 상수를 셋별로 둔다.
- `sign_internal`은 0 입력 키로도 서명을 만든다 (C와 같음, AIMER-COMMENT-003). 공개 API는 `from_bytes`가 막는다.
- 여는 위치가 N−1인 반복도 baseline에 있다. 그 참가자의 몫에 Δ를 더하는 코드를 직접 시험한다.

### 10.3 원본에 대한 새 기록 후보

C 자체 검사(8절)에서 **새 후보는 없다.** 시험이 기존 후보를 다시 확인한 것:

| 후보 | 시험에서 본 것 |
|---|---|
| AIMER-COMMENT-001 (H3 입력 순서) | KAT와 `h3`가 C의 순서(pt ‖ μ ‖ ρ)로 기대값을 고정한다 |
| AIMER-COMMENT-003 (0 입력 S-box) | `sign_internal-zero-key`: C는 0 입력 키로도 서명한다. 공개 API 규칙(`sk_from_bytes-zero`)은 거부한다 |
| AIMER-COMMENT-005 (초기화하지 않은 노드) | ASan·UBSan에서 보고 없음 (힙 값을 해시할 뿐 범위 밖 접근은 아니다). `reconstruct_leaves`는 0으로 채운 노드로 정의했다 |
| AIMER-COMMENT-007 (RNG 실패 무시) | `api_generate-rng`, `api_sign_rng-rng`가 Rust 규칙(실패를 돌려줌)으로 기대값을 만든다 |

### 10.4 결정

ADR-0026으로 승인했다 (2026-12-27).

## 부록 A. 함수 목록

`aimer-verify catalog`의 출력이다. "128f (common)"은 파라미터와 무관해서 128f에만 있는 함수다.

| Function | C | Kind | Sets | Output | T2 (f / s) |
|---|---|---|---|---|---|
| `params` | params-aimer-*.h, aim3.h | optional | all | u32 x (9 + l + 1) | 1 / 1 |
| `keypair_internal` | crypto_sign_keypair_internal (aim3_nozeroinpsb) | hazmat | all | ret, ct | 1000 / 1000 |
| `sign_internal` | crypto_sign_signature_internal | hazmat | all | ret, sig | 100 / 25 |
| `sign_mu` | crypto_sign_signature_internal, mu replaced | hazmat | all | sig | 100 / 25 |
| `verify_internal` | crypto_sign_verify_internal | hazmat | all | ret | 100 / 25 |
| `mu` | H0 in run_phase_1 (composite) | hazmat | all | ret, mu | 1000 / 1000 |
| `h3` | H3 in run_phase_1 (composite) | hazmat | all | salt, root seeds (t) | 1000 / 1000 |
| `expand_h1` | epsilons in run_phase_2_and_3 (composite) | hazmat | all | gf x (l+1) | 1000 / 1000 |
| `expand_h2` | indices in phase 4 (composite) | hazmat | all | u8 x t | 1000 / 1000 |
| `commit_and_expand_tape` | commit_and_expand_tape | hazmat | all | commit, tape | 1000 / 1000 |
| `gf_mul` | gf_mul, gf_mul_add | hazmat | all | gf x 16 | 1000 / 1000 |
| `gf_sqr` | gf_sqr | hazmat | all | gf x 16 | 1000 / 1000 |
| `gf_inv` | gf_inv | hazmat | all | gf x 16 | 1000 / 1000 |
| `gf_from_bytes` | gf_from_bytes | hazmat | all | u64 words x 16 | 1000 / 1000 |
| `gf_to_bytes` | gf_to_bytes | hazmat | all | gf bytes x 16 | 1000 / 1000 |
| `mul64` | poly64_mul | hazmat | 128f (common) | (hi, lo) u64 x 64 | 1000 / 1000 |
| `generate_linear` | aim3_generate_linear_public (= _secret transposed) | hazmat | all | 2l matrices, l+1 vectors | 1000 / 1000 |
| `mat_vec_mul` | gf_mat_vec_mul = gf_mat_vec_mul_rowpar (and _add) | hazmat | all | gf | 1000 / 1000 |
| `transpose` | gf_mat_rowpar_layout | hazmat | all | matrix | 1000 / 1000 |
| `parity64` | parity_64x64 | hazmat | 128f (common) | u64 | 1000 / 1000 |
| `sbox` | inside aim3_sbox_outputs, aim3_nozeroinpsb (composite, checked) | hazmat | all | gf x 16 | 1000 / 1000 |
| `sbox_values` | aim3_sbox_outputs + inputs (composite) | hazmat | all | x (l+1), y (l+1) | 1000 / 1000 |
| `mpc` | aim3_mpc (both matrix forms) | hazmat | all | x, z, b shares (l+1 each) | 1000 / 1000 |
| `expand_leaves` | expand_tree | hazmat | all | N seeds | 1000 / 1000 |
| `open_path` | expand_tree + reveal_all_but | hazmat | all | log N seeds, hidden seed | 1000 / 1000 |
| `reconstruct_leaves` | reconstruct_tree | hazmat | all | N seeds (hidden = 0) | 1000 / 1000 |
| `phase1` | run_phase_1, salt/seeds/mu replaced | hazmat | all | h1, deltas (t) | 100 / 25 |
| `phase2` | run_phase_2_and_3, salt/seeds/h1 replaced | hazmat | all | h2 | 100 / 25 |
| `api_generate` | crypto_sign_keypair + RNG failure | public API | all | ret, vk, sk, u32 drawn | 1000 / 1000 |
| `api_sign_rng` | key check + crypto_sign_signature | public API | all | ret, sig, u32 drawn | 100 / 25 |
| `api_sign_det` | key check + signing with rho = 0 | public API | all | ret, sig | 100 / 25 |
| `api_sign_parts` | api_sign_det of the joined message | public API | all | ret, sig | 100 / 25 |
| `api_verify` | length checks + crypto_sign_verify | public API | all | ret | 100 / 25 |
| `api_verify_parts` | api_verify of the joined message | public API | all | ret | 100 / 25 |
| `sk_from_bytes` | key check: ct again, zero S-box input | public API | all | ret, vk | 1000 / 1000 |
| `vk_from_bytes` | length check | public API | all | ret, vk | 1000 / 1000 |

## 부록 B. 입력과 출력

기호: B = λ/8 (16, 24, 32), H = 2B, S = salt 크기 = B, gf = 체 원소 B바이트, M = 행렬 λ·B바이트, var = u32 길이 + 바이트, parts = u32 조각 수 + var 조각들, ret = u8 (0 성공, 1 실패). vk = 2B, sk = 3B (pt ‖ iv ‖ ct). "D" = 반복 하나의 deltas (ℓ+2)·B.

| 함수 | 입력 | 출력 |
|---|---|---|
| `params` | 없음 | u32: λ, ℓ, τ, N, log N, vk, sk, 서명 크기, H0 접두사, 지수 e_0..e_ℓ |
| `keypair_internal` | pt B, iv B | ret, 성공이면 ct B |
| `sign_internal` | sk 3B, ρ B, ctx var, msg var | ret, 성공이면 서명 |
| `sign_mu` | sk 3B, ρ B, μ H | 서명 |
| `verify_internal` | vk 2B, ctx var, msg var, sig var | ret |
| `mu` | vk 2B, ctx var, msg var | ret, 성공이면 μ H |
| `h3` | pt B, μ H, ρ B | salt S, 루트 시드 τ·B |
| `expand_h1` | h1 H, rep u8 | gf × (ℓ+1) |
| `expand_h2` | h2 H | u8 × τ |
| `commit_and_expand_tape` | salt S, rep u8, party u8, seed B | 커밋 H, 테이프 (2ℓ+3)·B |
| `gf_mul` | (a gf, b gf) × 16 | gf × 16 |
| `gf_sqr`, `gf_inv`, `gf_from_bytes` | gf × 16 | gf × 16 (`gf_from_bytes`는 u64 W개 × 16) |
| `gf_to_bytes` | u64 W개 × 16 | gf × 16 |
| `mul64` | (a u64, b u64) × 64 | (hi u64, lo u64) × 64 |
| `generate_linear` | iv B | M × 2ℓ, gf × (ℓ+1) |
| `mat_vec_mul` | v gf, M | gf |
| `transpose` | M | M |
| `parity64` | u64 × 64 | u64 |
| `sbox` | j u8, gf × 16 | gf × 16 |
| `sbox_values` | sk 3B | x gf × (ℓ+1), y gf × (ℓ+1) |
| `mpc` | iv B, ct gf, 테이프 (2ℓ+3)·B, party u8 | x, z, b 몫 각각 gf × (ℓ+1) |
| `expand_leaves` | salt S, rep u8, root B | 잎 N·B |
| `open_path` | salt S, rep u8, root B, index u8 | 경로 (log N)·B, 숨긴 잎 B |
| `reconstruct_leaves` | salt S, rep u8, 경로 (log N)·B, index u8 | 잎 N·B (숨긴 자리 0) |
| `phase1` | sk 3B, salt S, 루트 시드 τ·B, μ H | h1 H, D × τ |
| `phase2` | sk 3B, salt S, 루트 시드 τ·B, D × τ, h1 H | h2 H |
| `api_generate` | RNG 바이트 var | ret, 성공이면 vk, sk. 끝에 u32 뽑은 바이트 수 |
| `api_sign_rng` | sk var, RNG 바이트 var, ctx var, msg var | ret, 성공이면 서명과 u32 뽑은 바이트 수 |
| `api_sign_det` | sk var, ctx var, msg var | ret, 성공이면 서명 |
| `api_sign_parts` | sk var, ctx var, msg parts | ret, 성공이면 서명 |
| `api_verify` | vk var, ctx var, msg var, sig var | ret |
| `api_verify_parts` | vk var, ctx var, msg parts, sig var | ret |
| `sk_from_bytes` | sk var | ret, 성공이면 vk |
| `vk_from_bytes` | vk var | ret, 성공이면 vk |

정확한 바이트는 `verify/aimer-ref/csrc/shim_param.c`의 `call()`이 기준이다.

## 산출물

- [x] 이 설계서
- [x] `verify/aimer-ref/`, `verify/aimer-tests/`, `verify/scripts/aimer-c-check.sh`
- [x] `baseline/aimer/` (KAT 짧은 형태, T2~T5, T5S, ACC, `SHA256SUMS`, `gen.sh`)

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 설계서 7절의 `hazmat` 함수가 모두 시험과 기대값을 가짐 | 예 | 부록 A, `baseline/aimer/T2` |
| 시험의 입력, 생성, 기대 결과 출처, 판정이 정해짐 | 예 | 4절 |
| 기대 결과를 C로 만들고 잠금 | 예 | `baseline/aimer/SHA256SUMS` |
| C로 다시 만들어도 같음 | 예 | 8절 (재생성) |
| 여러 컴파일러와 새니타이저에서 같은 결과 | 예 | 8절 |
| 일부러 넣은 오류를 잡음 | 예 | 8절 (`faults`, 실행기 자체) |
| 구현 창이 문서만으로 연결 가능 | 예 | 9절, 10.1절, 부록 B |
