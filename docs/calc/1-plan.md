# PQC Crypto Calculator: Plan (draft)

- 작성: 2026-12-09 (메인 창)
- 상태: 1차 완료 (2026-12-30). 결정은 ADR-0011
- 관련: `docs/project/kickoff.md`, ADR-0001, ADR-0004

## 설명

KpqC 라이브러리 위에 CLI와 GUI 계산기를 만드는 계획이다. 계산기는 C를 Rust로 옮기는 작업이 아니므로 6단계 방법론을 적용하지 않는다. 대신 이 기획서와 ADR로 관리한다.

## 1. 결론

- **목적은 세 가지다.**
  - 라이브러리를 실제 프로그램에서 써 보며 사용성을 검증한다.
  - KCMVP 하이브리드 방식의 참조 구현과 시험 도구를 만든다.
  - README의 데모로 쓴다.
- **통일 API 계층 (2026-12-10 추가):** Java `Cipher`처럼 알고리즘 이름 하나로 KEM·서명·하이브리드를 같은 메서드로 쓰는 계층을 `calc-core`에 만든다. API가 안정되면 별도 라이브러리 크레이트(가칭 `kpqc-hybrid`)로 떼어 crates.io에 올린다 (5.1절).
- **구성:** `calc-core`(공통 핵심)를 CLI(`kpqc-cli`)와 GUI(`kpqc-gui`)가 함께 쓴다. GUI는 CLI 프로그램을 실행하지 않고 `calc-core`를 직접 부른다.
- **알고리즘:** 국정원 공지의 검증대상 후보 7종과 KCMVP 검증대상 고전 알고리즘 일부를 넣는다.
  - KEM: ML-KEM, NTRU+, SMAUG-T
  - 서명: AIMer, HAETAE, ML-DSA, SLH-DSA
  - 고전: ECDH/ECDSA P-256
- **하이브리드:** 구현안내서 Part 1 부속서 C.5의 예시를 그대로 구현한다.
  - KEM: K_Z = K_T ‖ K_PQ → KDF
  - 서명: 연접 서명과 중첩 서명
- **일정:** 알고리즘은 crates.io에 크레이트를 낸 뒤에 계산기에 더했다. 진행은 10절에 있다.

## 2. 근거 자료

원문은 `reference/policy/`에 있다. GVI는 재배포가 금지되어 있으므로 저장소에는 요지만 적는다. 목록은 `docs/project/references.md`에 있다.

| 자료 | 요지 |
|---|---|
| 양자내성암호 검증대상 후보군 및 추진 일정 공지 (국정원, 2026-09-01) | **KEM 후보:** ML-KEM, NTRU+, SMAUG-T<br>**서명 후보:** AIMer, HAETAE, ML-DSA, SLH-DSA<br>**KEM 일정:** 검증대상 선정 2027-01 → 검증 시행 2028-01 → 탑재 의무화 2029-01<br>**서명 일정:** KEM보다 1년씩 늦음<br>**검증 시행 시:** 현재 검증대상 공개키 알고리즘과 조합하는 "하이브리드 방식" 필수 구현 |
| 암호모듈 구현안내서 Part 1 (2025-12), 부속서 C.5 "양자내성 암호를 활용한 하이브리드 방식" | **PQC의 지위:** 현재는 "비보안 알고리즘"이다. 결과의 안전성은 기존 검증대상 알고리즘 기준으로 평가한다<br>**결합 방식:** 제한하지 않는다. NIST SP 800-227이나 ETSI TS 103 744를 따르거나, 자체 방식을 쓰고 안전성 영향이 없음을 입증한다<br>**키 설정 예:** ECDH로 K_T를 만들고, K_Z = K_T ‖ K_PQ로 이은 뒤, KDF(SP 800-56C Rev.2 One-step/Two-step 또는 HKDF)로 K_Hybrid를 만든다<br>**서명 예:** 연접(Concatenated), 중첩(Nested)<br>**고전 서명의 메시지:** 무결성을 보장할 대상을 모두 포함해야 한다 |
| 암호모듈 구현안내서 GVI Part 2 (2025-10) | **검증대상 키 설정:** DH, ECDH (P-224/256, B-233/283, K-233/283)<br>**검증대상 서명:** RSA-PSS, KCDSA, ECDSA, EC-KCDSA (해시 SHA2-224/256)<br>**검증대상 해시:** SHA-2, SHA-3, LSH |
| 국가공공기관 양자내성암호 전환 가이드북 (Draft, 2026-11) | 기관용 전환 절차 안내서다. 알고리즘 구현 규정이 아니다. 글꼴 인코딩 때문에 텍스트를 뽑지 못해서 일부만 읽었다 |
| 국가공공기관 암호 안전성 기준 (Draft, 2026-11) | 아직 읽지 않았다 (같은 인코딩 문제). 파라미터 세트의 허용 여부를 확인할 때 읽는다 |

### 2.1 Rust 생태계의 통일 API (2026-12 기준)

Java `Cipher`처럼 이름 문자열로 어떤 알고리즘이든 고르는 표준 API는 Rust에 없다.

| 대상 | 방식 | 한계 |
|---|---|---|
| RustCrypto `kem` 0.3, `signature` | trait으로 메서드를 통일한다. `ml-kem`, `ml-dsa`, `smaug-t`가 구현한다 | 알고리즘을 컴파일할 때 정한다 (제네릭). 실행 중에 고르려면 감싸야 한다 |
| `oqs` (liboqs 바인딩) | 실행 중에 알고리즘 값으로 고른다 | C 라이브러리다. KpqC 알고리즘이 없다 |
| `aws-lc-rs` | 알고리즘을 값으로 넘긴다 | NIST 알고리즘만 있다 |
| rustls `X25519MLKEM768`, RustCrypto `x-wing`, HPKE 구현 | 하이브리드 KEM | X25519+ML-KEM 조합을 고정한다. KCMVP 곡선과 KDF 결합이 아니다 |
| IETF composite 서명 | ML-DSA+고전 서명 | 표준화 중이다. Rust 구현은 성숙하지 않다 |

→ **KCMVP 방식(검증대상 고전 알고리즘 + KpqC + C.5 결합)을 실행 중에 고를 수 있는 Rust 크레이트는 없다.** 국내에서 KCMVP 검증 대상 제품을 만드는 개발자에게 쓸모가 있다.

## 3. 범위

### 3.1 기능

| 기능 | CLI 1차 | 이후 |
|---|---|---|
| KEM 키 생성, 캡슐화, 디캡슐레이션 | SMAUG-T, ML-KEM | NTRU+ (2026-12-28 추가) |
| 서명 키 생성, 서명, 검증 | | HAETAE, AIMer, ML-DSA, SLH-DSA |
| 하이브리드 KEM (ECDH P-256 + PQ-KEM) | 예 | |
| 하이브리드 서명 (ECDSA P-256 + PQ-서명, 연접·중첩) | | 예 |
| 결정적 실행 (시드 입력) | 예 | |
| KAT 재현 (`.rsp` 읽어 비교) | 예 | |
| 단계별 보기: 중간값 출력 (A, s, e, r, 암호문 성분 등, `hazmat` 기능 사용) | SMAUG-T | 다른 KpqC |
| 크기·속도 비교표 | 예 | |

### 3.2 알고리즘

| 구분 | 알고리즘 | 구현 |
|---|---|---|
| PQ-KEM | SMAUG-T, NTRU+ | 이 저장소 크레이트 |
| PQ-KEM | ML-KEM | RustCrypto `ml-kem` |
| PQ-서명 | HAETAE, AIMer | 이 저장소 크레이트 |
| PQ-서명 | ML-DSA, SLH-DSA | RustCrypto `ml-dsa`, `slh-dsa` |
| 고전 키 설정 | ECDH P-256 (기본), X25519 (비교용) | RustCrypto `p256`, `x25519-dalek` |
| 고전 서명 | ECDSA P-256 (기본) | RustCrypto `p256` |
| KDF | HKDF-SHA256, SP 800-56C One-step (SHA-256) | RustCrypto `hkdf`, `sha2` |

- EC-KCDSA, KCDSA, LSH, ARIA는 쓸 만한 Rust 구현이 없다. 열린 문제 O-4로 둔다.
- P-256과 SHA-256은 KCMVP 검증대상이다. 하이브리드의 고전 쪽은 이것을 기본으로 한다.

### 3.3 제외

- KCMVP 인증이나 그 준비. 계산기는 시험·학습용이다.
- 실사용 키 관리: 키 저장소, 비밀번호로 키 암호화, PKCS#11.
- 인증서, X.509, OID. KpqC용 OID가 아직 없으므로 만들어 넣지 않는다.

## 4. 하이브리드 방식

### 4.1 하이브리드 KEM (부속서 C.5 예시)

```
송신:  (ct_PQ, K_PQ) = PQ.Encap(pk_PQ)
       (eph_pk, K_T) = ECDH(eph_sk, pk_T)          // P-256, 임시 키
       K_Z = K_T ‖ K_PQ
       K_Hybrid = KDF(K_Z, 부가정보)
       보냄: eph_pk ‖ ct_PQ
```

- **KDF:** `--kdf hkdf-sha256`(기본) 또는 `--kdf sp800-56c-onestep-sha256` 중에서 고른다.
- **HKDF의 K_Z:** Extract 단계의 메시지로 넣는다. PRK는 Expand 단계의 키로 쓴다 (C.5의 HKDF 조건).
- **부가정보:** 알고리즘 이름, eph_pk, ct_PQ, pk_PQ를 넣는다. X-Wing 방식처럼 암호문과 키를 묶는 것이다. C.5는 부가정보를 선택으로 둔다. O-2 제안대로 정했다 (2026-12-10, 계산기 창, CLI 1차).
- **출력:** 32 B.

**CLI 1차에서 정한 세부 형식 (계산기 자체 형식, 표준 아님):**

| 값 | 정의 |
|---|---|
| 부가정보 (FixedInfo) | `L(name) ‖ L(eph_pk) ‖ L(ct_PQ) ‖ L(pk_PQ)`, `L(x) = u32_be(len x) ‖ x`. name은 `p256+smaug-t-3/hkdf-sha256` 같은 알고리즘 이름 |
| K_T | P-256 공유점의 x 좌표 32 B |
| HKDF-SHA256 | `PRK = HKDF-Extract(salt 없음 = 0x00×32, IKM = K_Z)`, `K_Hybrid = HKDF-Expand(PRK, FixedInfo, 32)` |
| One-step | SP 800-56C Rev.2 4.1절 옵션 1, H = SHA-256: `K_Hybrid = SHA-256(00000001 ‖ K_Z ‖ FixedInfo)` |
| 공개키 | `pk_T`(SEC1 비압축 65 B) ‖ `pk_PQ` |
| 비밀키 | `sk_T`(스칼라 32 B) ‖ `sk_PQ`(seed 형식. 지원하면 확장 형식도 받음) |
| 암호문 | `eph_pk`(SEC1 비압축 65 B) ‖ `ct_PQ` |
| 난수 순서 | keygen: P-256 → PQ. encap: PQ.Encap → 임시 P-256 키 (결정적 실행과 시험 벡터가 이 순서에 기댄다) |

- 고전 쪽 정적 공개키 `pk_T`는 부가정보에 넣지 않았다 (O-2 제안 그대로). 넣으면 X-Wing처럼 양쪽 공개키를 모두 묶는다. 바꾸면 시험 벡터를 다시 만든다.
- 시험 벡터: `apps/calc-core/tests/vectors/hybrid-kem.txt` (20개 이름, CTR_DRBG 고정 seed. NTRU+ 6개는 2026-12-28에 뒤에 더했고 앞 14개는 그대로다). 시험이 결합 공식을 `p256`, `hkdf`, `sha2`로 따로 계산해 K_T, K_PQ, K_Hybrid를 확인한다.

### 4.2 하이브리드 서명 (부속서 C.5 예시)

| 방식 | 생성 | 검증 |
|---|---|---|
| 연접 | σ_PQ = Sign_PQ(M), σ_T = Sign_T(M), σ = σ_PQ ‖ σ_T | 둘 다 성공 |
| 중첩 | σ_PQ = Sign_PQ(M), σ_T = Sign_T(M ‖ σ_PQ), σ = σ_PQ ‖ σ_T | 둘 다 성공 |

- C.5 원문의 수식은 텍스트 추출에서 빠졌다. 위 식은 C.5의 설명과 일반적인 정의로 적은 것이다. 구현 전에 원문 그림을 확인한다. 특히 중첩 서명의 바깥 서명이 고전 쪽인지가 중요하다. C.5는 "고전 서명의 메시지에 무결성 대상이 모두 포함되어야 한다"고 요구한다.

## 5. 구조

```
apps/
  calc-core/   통일 API 계층, 형식, KAT 읽기 (std)
  kpqc-cli/    clap
  kpqc-gui/    egui/eframe (순수 Rust, 실행 파일 하나)
```

- **위치:** 같은 워크스페이스의 `apps/`에 두고, `publish = false`로 시작한다. 라이브러리 크레이트(`crates/`)의 `no_std` 규칙과 의존성 제한은 `apps/`에 적용하지 않는다.
- **라이브러리 쪽:** 하이브리드 결합은 `calc-core`에만 둔다. KpqC 크레이트는 단일 알고리즘으로 둔다.
- **API 피드백:** 계산기를 만들다 드러난 라이브러리 API 문제는 `docs/calc/API-feedback.md`에 적고 메인 창이 판단한다.

### 5.1 통일 API 계층

`calc-core` 안의 모듈로 시작한다. CLI와 GUI는 이 계층만 부른다.

```
// 이름으로 고른다
let kem = kem_by_name("smaug-t-3")?;            // Box<dyn DynKem>
let (sk, pk) = kem.keygen(&mut rng)?;            // 바이트열
let (ct, ss) = kem.encap(&pk, &mut rng)?;
let ss2 = kem.decap(&sk, &ct)?;

// 하이브리드도 같은 DynKem이다
let hy = kem_by_name("p256+smaug-t-3/hkdf-sha256")?;

let sig = sig_by_name("haetae-3")?;               // Box<dyn DynSig>
let s = sig.sign(&sk, ctx, msg, &mut rng)?;      // 난수 없이: sign_deterministic
sig.verify(&pk, ctx, msg, &s)?;                  // 틀리면 Error::BadSignature
```

- **`DynKem`, `DynSig`:** 바이트열을 주고받는 object-safe trait이다. 메서드는 keygen, encap/decap(KEM), sign/verify(서명), 길이 정보, 이름이다. 길이가 틀린 입력은 `Err`로 돌려준다.
- **`DynSig` (2026-12-28 구현, `calc-core/src/sig.rs`):** 검증 실패(`BadSignature`)와 형식 오류(`Length`, `Invalid`)를 구분한다. 비밀키가 seed라고 가정하지 않는다. 알고리즘을 더할 때는 `SigSpec`을 구현하고 이름 두 곳에 적는다. `signature` trait에는 문맥이 없어서, KEM과 달리 trait이 아니라 크레이트의 고유 메서드에 연결한다. 화면 설계는 `signature-ux.md`.
- **어댑터 하나로 모두 연결한다.** RustCrypto `kem`·`signature` trait을 구현한 타입이면 제네릭 어댑터로 `DynKem`·`DynSig`가 된다. 그래서 `smaug-t`, `ml-kem`, `ml-dsa`와 이후 KpqC 크레이트를 같은 코드로 붙인다.
- **하이브리드도 `DynKem`·`DynSig`를 구현한다.** 고전 쪽(ECDH/ECDSA P-256), PQC 쪽(`DynKem`·`DynSig`), 결합 방식(KDF, 연접·중첩)을 조합한다. 결합 공식은 4절(부속서 C.5)을 따른다. 호출하는 쪽은 단일 알고리즘과 하이브리드를 구분하지 않는다.
- **이름 규칙:** 단일은 `smaug-t-3`, `ml-kem-768`처럼 쓴다. 하이브리드는 `<고전>+<PQC>/<결합>`이다 (예: `p256+smaug-t-3/hkdf-sha256`, `p256+haetae-3/nested`). `list`가 지원하는 이름을 모두 보여 준다.
- **비밀값:** 비밀키와 공유키는 `Zeroizing<Vec<u8>>`로 돌려준다.
- **떼어 내는 시점:** 하이브리드 KEM과 서명이 모두 들어가고(HAETAE·AIMer 뒤), 계산기에서 API가 바뀌지 않게 되면 별도 크레이트로 옮긴다. 그 크레이트는 `crates/`에 두고 시험 규칙(KAT, 교차 시험 벡터)을 적용한다. 6단계 변환 방법론은 적용하지 않는다 (C 원본이 없다).

### 5.2 KpqC 크레이트의 의존성 방식

`smaug-t`, `ntru-plus`, `haetae-sig`, `aimer-sig`는 모두 **경로와 버전을 함께** 적는다 (2026-12-28).

```toml
ntru-plus = { path = "../../crates/ntru-plus", version = "0.1.1" }
```

- **경로를 쓰는 이유:** 계산기의 목적 중 하나가 옆에 있는 라이브러리 코드의 사용성을 시험하는 것이다. crates.io 버전만 쓰면 `crates/`에서 고친 내용이 다음 출시까지 계산기에 닿지 않는다. 또 이름이 같은 패키지 둘(저장소 것과 crates.io 것)이 한 워크스페이스에 생겨 `cargo test -p ntru-plus`가 모호해진다.
- **버전을 함께 적는 이유:** 어느 출시본에 맞춘 코드인지 남는다. 라이브러리의 버전이 semver로 맞지 않게 오르면 빌드가 바로 실패한다.
- 처음 계획(버전 의존성만)과 다르다. crates.io에 오른 패키지 자체의 확인은 CLI 안내서 8.1절처럼 저장소 밖 새 프로젝트로 한다.

## 6. 입출력 형식

- 키와 암호문은 hex(기본), base64, 파일(바이너리)로 다룬다.
- PEM 비슷한 텍스트 형식을 쓴다. 라벨은 `KPQC-CALC <알고리즘> PUBLIC KEY`처럼 자체 라벨이며, 표준 형식이 아님을 밝힌다.
- `--json` 옵션으로 결과를 JSON으로 내보내 스크립트에서 쓸 수 있게 한다.
- 비밀키를 출력할 때는 평문이라는 안내를 붙인다.

## 7. CLI 스케치

```
kpqc-calc kem keygen   --alg smaug-t-3 [--seed HEX] [-o key]
kpqc-calc kem encap    --alg smaug-t-3 --pk key.pub
kpqc-calc kem decap    --alg smaug-t-3 --sk key --ct ct.bin
kpqc-calc hybrid keygen --kem smaug-t-3 --ecdh p256
kpqc-calc hybrid encap  --kem smaug-t-3 --ecdh p256 --kdf hkdf-sha256 --pk key.pub
kpqc-calc sig keygen|sign|verify --alg haetae-3 --msg TEXT   # signature-ux.md 7절
kpqc-calc kat          --alg smaug-t-3 --rsp PQCkemKAT_smaugt_mode3.rsp
kpqc-calc trace        --alg smaug-t-1 --seed HEX       # 중간값 단계별 출력
kpqc-calc bench        [--alg ...]
kpqc-calc list
```

## 8. GUI

- 탭 구성: KEM, 서명, 하이브리드, KAT, 단계별 보기, 비교.
- 입력 칸마다 hex·base64 전환과 파일 열기·저장을 둔다.
- 단계별 보기는 계산 순서대로 중간값을 펼쳐 보여 준다. 교육용이다.
- GUI 도구는 egui/eframe이다 (O-3 닫음, 2026-12-11). 실행 파일 하나이고, wasm 빌드는 가능하게 두되 아직 내지 않는다.

## 9. 품질

- KAT는 `calc-core`의 시험에서 각 알고리즘의 공식 KAT 일부로 확인한다.
- **하이브리드 시험 벡터:** 스스로 만든 벡터를 잠근다. 같은 입력으로 다른 구현과 교차 확인할 수 있는지 조사한다 (ETSI TS 103 744 부록, X-Wing 시험 벡터 등).
- **비밀값:** 계산기는 비밀키를 평문으로 다룬다. README와 실행 화면에 "시험·학습용이며 독립 감사나 KCMVP 검증을 받지 않았다"를 중립적으로 적는다 (2026-12-30 문구 변경).
- **문구:** "KCMVP 하이브리드 방식의 예시를 구현했다"고만 쓴다. "검증 요구사항을 충족한다"고 쓰지 않는다.

## 10. 일정

| 시기 | 할 일 |
|---|---|
| 2026-12-10 ~ | CLI 1차: 통일 API 계층(KEM), SMAUG-T, ML-KEM, 하이브리드 KEM, KAT, 단계별 보기 |
| 2026-12-11 ~ | GUI 1차 (egui/eframe): 목록, 키 생성, 캡슐화·디캡슐화, 하이브리드 단계별 보기, 시험 벡터 확인, CLI와 같은 파일 형식 |
| 2026-12-28 | NTRU+를 `calc-core`에 추가 (단일, 하이브리드, KAT, CLI, GUI). 의존성 방식은 5.2절 |
| 2026-12-28 | 서명 추가: HAETAE (`DynSig`, CLI `kpqc-calc sig`, GUI Signature 탭, KAT). 화면 설계는 `signature-ux.md` |
| 2026-12-30 | AIMer 여섯 세트 추가 (CLI, GUI, KAT 줄인 형식). KAT와 벡터 검사를 별도 스레드로 옮김 |
| 2026-12-30 | GUI에 Guide 창 추가 (탭별 시험 경로, 진행 표시) |
| 2026-12-31 | 1차 공개. CLI 실행 파일 이름을 `kpqc-calc`로 바꿈 (crates.io의 다른 크레이트 `kpqc`와 헷갈리지 않게). Windows용 실행 파일은 GitHub Releases에 둔다 |
| 다음 | ML-DSA, SLH-DSA, 하이브리드 서명. 통일 API 계층을 별도 크레이트로 떼어 낼지 판단 |

## 11. 열린 문제

| 번호 | 내용 | 제안 |
|---|---|---|
| O-1 | 저장소 위치 | **정함:** 같은 저장소의 `apps/`. crates.io에는 올리지 않고, 실행 파일은 GitHub Releases에 둔다 (2026-12-31) |
| O-2 | 하이브리드 KEM의 부가정보 | **정함 (2026-12-10, CLI 1차):** 알고리즘 이름, eph_pk, ct_PQ, pk_PQ를 길이 접두로 묶는다 (4.1절 표). `pk_T`를 더 넣을지는 Jeff 판단 |
| O-3 | GUI 도구 | **닫음 (2026-12-11, Jeff):** egui/eframe (순수 Rust, 실행 파일 하나, wasm도 가능) |
| O-4 | KCMVP 국산 알고리즘 (EC-KCDSA, LSH, ARIA) | 1차에서는 제외. 필요하면 별도 크레이트를 조사하거나 구현한다 |
| O-5 | 계산기 작업 창 | 라이브러리 구현 창과 분리한 새 창 (ADR-0006 확장) |
| O-6 | 전환 가이드북과 안전성 기준 읽기 | 이미지로 띄워 필요한 장만 읽는다. 파라미터 허용 여부를 확인한다 |
| O-7 | 통일 API 크레이트의 이름과 범위 | 가칭 `kpqc-hybrid`. 이름은 떼어 낼 때 정한다. crates.io 이름 선점 여부는 그때 확인한다 |
