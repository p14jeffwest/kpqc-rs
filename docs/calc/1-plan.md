# PQC Crypto Calculator: Plan (draft)

- 작성: 2026-12-09 (메인 창)
- 상태: 초안. Jeff 검토 대기. 결정은 ADR-0011
- 관련: `docs/project/kickoff.md`, ADR-0001, ADR-0004

## 설명

KpqC 라이브러리 위에 CLI와 GUI 계산기를 만드는 계획이다. 계산기는 C를 Rust로 옮기는 작업이 아니므로 6단계 방법론을 적용하지 않는다. 대신 이 기획서와 ADR로 관리한다.

## 1. 결론

- **목적은 세 가지다.**
  - 라이브러리를 실제 프로그램에서 써 보며 사용성을 검증한다.
  - KCMVP 하이브리드 방식의 참조 구현과 시험 도구를 만든다.
  - 논문과 README의 데모로 쓴다.
- **구성:** `calc-core`(공통 핵심)를 CLI(`kpqc-cli`)와 GUI(`kpqc-gui`)가 함께 쓴다. GUI는 CLI 프로그램을 실행하지 않고 `calc-core`를 직접 부른다.
- **알고리즘:** 국정원 공지의 검증대상 후보 7종과 KCMVP 검증대상 고전 알고리즘 일부를 넣는다.
  - KEM: ML-KEM, NTRU+, SMAUG-T
  - 서명: AIMer, HAETAE, ML-DSA, SLH-DSA
  - 고전: ECDH/ECDSA P-256
- **하이브리드:** 구현안내서 Part 1 부속서 C.5의 예시를 그대로 구현한다.
  - KEM: K_Z = K_T ‖ K_PQ → KDF
  - 서명: 연접 서명과 중첩 서명
- **일정:**
  - SMAUG-T v0.1(2027-01-24)이 먼저다.
  - CLI 1차는 2027년 1월 말부터 2월에 한다. 범위는 KEM과 하이브리드 KEM이다.
  - GUI는 NTRU+ 뒤에 한다.
  - 서명 기능은 HAETAE와 AIMer 뒤에 넣는다.

## 2. 근거 자료

원문은 `reference/policy/`에 있다. GVI는 재배포가 금지되어 있으므로 저장소에는 요지만 적는다. 목록은 `docs/project/references.md`에 있다.

| 자료 | 요지 |
|---|---|
| 양자내성암호 검증대상 후보군 및 추진 일정 공지 (국정원, 2026-09-01) | **KEM 후보:** ML-KEM, NTRU+, SMAUG-T<br>**서명 후보:** AIMer, HAETAE, ML-DSA, SLH-DSA<br>**KEM 일정:** 검증대상 선정 2027-01 → 검증 시행 2028-01 → 탑재 의무화 2029-01<br>**서명 일정:** KEM보다 1년씩 늦음<br>**검증 시행 시:** 현재 검증대상 공개키 알고리즘과 조합하는 "하이브리드 방식" 필수 구현 |
| 암호모듈 구현안내서 Part 1 (2025-12), 부속서 C.5 "양자내성 암호를 활용한 하이브리드 방식" | **PQC의 지위:** 현재는 "비보안 알고리즘"이다. 결과의 안전성은 기존 검증대상 알고리즘 기준으로 평가한다<br>**결합 방식:** 제한하지 않는다. NIST SP 800-227이나 ETSI TS 103 744를 따르거나, 자체 방식을 쓰고 안전성 영향이 없음을 입증한다<br>**키 설정 예:** ECDH로 K_T를 만들고, K_Z = K_T ‖ K_PQ로 이은 뒤, KDF(SP 800-56C Rev.2 One-step/Two-step 또는 HKDF)로 K_Hybrid를 만든다<br>**서명 예:** 연접(Concatenated), 중첩(Nested)<br>**고전 서명의 메시지:** 무결성을 보장할 대상을 모두 포함해야 한다 |
| 암호모듈 구현안내서 GVI Part 2 (2025-10) | **검증대상 키 설정:** DH, ECDH (P-224/256, B-233/283, K-233/283)<br>**검증대상 서명:** RSA-PSS, KCDSA, ECDSA, EC-KCDSA (해시 SHA2-224/256)<br>**검증대상 해시:** SHA-2, SHA-3, LSH |
| 국가공공기관 양자내성암호 전환 가이드북 (Draft, 2026-11) | 기관용 전환 절차 안내서다. 알고리즘 구현 규정이 아니다. 글꼴 인코딩 때문에 텍스트를 뽑지 못해서 일부만 읽었다 |
| 국가공공기관 암호 안전성 기준 (Draft, 2026-11) | 아직 읽지 않았다 (같은 인코딩 문제). 파라미터 세트의 허용 여부를 확인할 때 읽는다 |

## 3. 범위

### 3.1 기능

| 기능 | CLI 1차 | 이후 |
|---|---|---|
| KEM 키 생성, 캡슐화, 디캡슐레이션 | SMAUG-T, ML-KEM | NTRU+ |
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
- **부가정보:** 알고리즘 이름, eph_pk, ct_PQ, pk_PQ를 넣는 것을 기본값으로 제안한다. X-Wing 방식처럼 암호문과 키를 묶는 것이다. C.5는 부가정보를 선택으로 둔다. 열린 문제 O-2.
- **출력:** 32 B.

### 4.2 하이브리드 서명 (부속서 C.5 예시)

| 방식 | 생성 | 검증 |
|---|---|---|
| 연접 | σ_PQ = Sign_PQ(M), σ_T = Sign_T(M), σ = σ_PQ ‖ σ_T | 둘 다 성공 |
| 중첩 | σ_PQ = Sign_PQ(M), σ_T = Sign_T(M ‖ σ_PQ), σ = σ_PQ ‖ σ_T | 둘 다 성공 |

- C.5 원문의 수식은 텍스트 추출에서 빠졌다. 위 식은 C.5의 설명과 일반적인 정의로 적은 것이다. 구현 전에 원문 그림을 확인한다. 특히 중첩 서명의 바깥 서명이 고전 쪽인지가 중요하다. C.5는 "고전 서명의 메시지에 무결성 대상이 모두 포함되어야 한다"고 요구한다.

## 5. 구조

```
apps/
  calc-core/   알고리즘 목록, 형식, 하이브리드 결합, KAT 읽기 (std)
  kpqc-cli/    clap
  kpqc-gui/    egui/eframe (순수 Rust, 실행 파일 하나)
```

- **위치:** 같은 워크스페이스의 `apps/`에 두고, `publish = false`로 시작한다. 라이브러리 크레이트(`crates/`)의 `no_std` 규칙과 의존성 제한은 `apps/`에 적용하지 않는다.
- **라이브러리 쪽:** 하이브리드 결합은 `calc-core`에만 둔다. KpqC 크레이트는 단일 알고리즘으로 둔다.
- **API 피드백:** 계산기를 만들다 드러난 라이브러리 API 문제는 `docs/calc/API-feedback.md`에 적고 메인 창이 판단한다.

## 6. 입출력 형식

- 키와 암호문은 hex(기본), base64, 파일(바이너리)로 다룬다.
- PEM 비슷한 텍스트 형식을 쓴다. 라벨은 `KPQC-CALC <알고리즘> PUBLIC KEY`처럼 자체 라벨이며, 표준 형식이 아님을 밝힌다.
- `--json` 옵션으로 결과를 JSON으로 내보내 스크립트에서 쓸 수 있게 한다.
- 비밀키를 출력할 때는 경고 문구를 붙인다.

## 7. CLI 스케치

```
kpqc kem keygen   --alg smaug-t-3 [--seed HEX] [-o key]
kpqc kem encap    --alg smaug-t-3 --pk key.pub
kpqc kem decap    --alg smaug-t-3 --sk key --ct ct.bin
kpqc hybrid keygen --kem smaug-t-3 --ecdh p256
kpqc hybrid encap  --kem smaug-t-3 --ecdh p256 --kdf hkdf-sha256 --pk key.pub
kpqc kat          --alg smaug-t-3 --rsp PQCkemKAT_smaugt_mode3.rsp
kpqc trace        --alg smaug-t-1 --seed HEX       # 중간값 단계별 출력
kpqc bench        [--alg ...]
kpqc list
```

## 8. GUI

- 탭 구성: KEM, 서명, 하이브리드, KAT, 단계별 보기, 비교.
- 입력 칸마다 hex·base64 전환과 파일 열기·저장을 둔다.
- 단계별 보기는 계산 순서대로 중간값을 펼쳐 보여 준다. 교육용이다.
- GUI 도구는 egui를 제안한다. Tauri(웹 UI)와의 선택은 열린 문제 O-3.

## 9. 품질

- KAT는 `calc-core`의 시험에서 각 알고리즘의 공식 KAT 일부로 확인한다.
- **하이브리드 시험 벡터:** 스스로 만든 벡터를 잠근다. 같은 입력으로 다른 구현과 교차 확인할 수 있는지 조사한다 (ETSI TS 103 744 부록, X-Wing 시험 벡터 등).
- **비밀값:** 계산기는 비밀키를 평문으로 다룬다. README와 실행 화면에 "시험·학습용, 실사용 금지"를 적는다.
- **문구:** "KCMVP 하이브리드 방식의 예시를 구현했다"고만 쓴다. "검증 요구사항을 충족한다"고 쓰지 않는다.

## 10. 일정

| 시기 | 할 일 |
|---|---|
| 지금 ~ 2027-01-24 | 라이브러리 우선 (SMAUG-T v0.1). 계산기는 이 기획서까지만 |
| 2027-01 말 ~ 02 | CLI 1차: SMAUG-T, ML-KEM, 하이브리드 KEM, KAT, 단계별 보기 |
| NTRU+ v0.1 뒤 | GUI 1차, NTRU+ 추가 |
| HAETAE·AIMer 뒤 | 서명, 하이브리드 서명 |

## 11. 열린 문제

| 번호 | 내용 | 제안 |
|---|---|---|
| O-1 | 저장소 위치 | 같은 저장소의 `apps/`. 공개 시점은 ADR-0004를 따른다 |
| O-2 | 하이브리드 KEM의 부가정보 | 알고리즘 이름, eph_pk, ct_PQ, pk_PQ를 묶는다 (X-Wing 방식) |
| O-3 | GUI 도구 | egui (순수 Rust, 실행 파일 하나, wasm도 가능) |
| O-4 | KCMVP 국산 알고리즘 (EC-KCDSA, LSH, ARIA) | 1차에서는 제외. 필요하면 별도 크레이트를 조사하거나 구현한다 |
| O-5 | 계산기 작업 창 | 라이브러리 구현 창과 분리한 새 창 (ADR-0006 확장) |
| O-6 | 전환 가이드북과 안전성 기준 읽기 | 이미지로 띄워 필요한 장만 읽는다. 파라미터 허용 여부를 확인한다 |
