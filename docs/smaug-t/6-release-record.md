# SMAUG-T Stage 6: Release Record

- 작성: 2026-12-09 (메인 창)
- 상태: 완료 (2026-12-09, 결정: ADR-0012, 태그: smaug-t/stage-6, smaug-t-v0.1.0)

## 설명

5단계에서 통과한 구현(9d9e0b7, 태그 `smaug-t/stage-5`)을 crates.io에 `smaug-t` 0.1.0으로 올리고, 같은 날 저장소를 공개한다 (ADR-0004). 방법론의 "인수 인계"를 이 기록이 대신한다 (methodology-deviations).

## 1. 준비한 것 (2026-12-09)

| 항목 | 내용 |
|---|---|
| 크레이트 README | `crates/smaug-t/README.md`. 감사받지 않았다는 경고, 사용 예, 검증 수치(5단계 증명서), 상수 시간 한계, `hazmat` 경고, MSRV, 라이선스. 사용 예는 임시 시험으로 컴파일을 확인했다 |
| 라이선스 | 저장소와 크레이트에 `LICENSE-MIT`, `LICENSE-APACHE`. 저작권자는 "Heejin Park" (ADR-0012 F-4) |
| 원본 고지 | `crates/smaug-t/NOTICE`. SMAUG-T v1.2.1의 MIT 고지(Copyright (c) 2026 Team SMAUG-T)를 그대로 담는다. 포팅이라 MIT 조건상 필요하다 |
| Cargo 메타데이터 | `repository`, `readme`, `include`(소스, README, 라이선스, NOTICE만). `tests/`는 `baseline/`을 읽으므로 패키지에서 뺐다 |
| rustdoc 경고 | `lib.rs` 문서의 [`kem`] 링크가 비공개 모듈을 가리켰다. 문서 문자열만 고쳤다 (코드 변경 없음, 메인 창) |
| 저장소 README | 상태와 라이선스 문단을 고쳤다 |

## 2. 확인 결과

| 확인 | 결과 |
|---|---|
| `cargo test -p smaug-t` | 19개 통과 (KAT 400건 포함) |
| `cargo clippy --all-targets --all-features` | 경고 0 |
| `cargo doc` | 경고 0 |
| `thumbv7em-none-eabihf` release 빌드 (no_std) | 성공 |
| `cargo publish --dry-run` | 성공. 이름 `smaug-t`는 crates.io에 없음 (2026-12-09 `cargo search`) |
| MSRV 1.87 | 4단계에서 확인 (ADR-0009 R-4). 이번 변경은 문서뿐이다 |

## 3. 공개 전 결정 (Jeff)

ADR-0004 "공개 전에 확인할 것"에 따른 항목이다. **2026-12-09 Jeff 결정 (ADR-0012):** F-1 (b), F-2 (b), F-3 (a), F-4 "Heejin Park"(이메일 없이), F-5 (a). 먼저 올리고 계산기로 써 본 결과는 다음 버전에 반영한다.

| 번호 | 내용 | 선택지 | 제안 |
|---|---|---|---|
| F-1 | **알리지 않은 원본 결함.** BUG-SMAUG-004(곱셈 중간값 소거: 주석과 코드 불일치), BUG-SMAUG-005(확장 비밀키의 s 패턴 `11` 미검사)는 v1.2.1에 남아 있고 원저자에게 알리지 않았다. 둘 다 정상 사용에서 출력이 바뀌지 않는 낮은 위험이다 | (a) 공개 전에 원저자에게 알리고 회신을 기다린다, (b) 공개 전에 알리기만 하고 바로 공개한다, (c) 공개 뒤에 알린다 | (b). 위험이 낮아 기다릴 이유는 작지만, 원저자가 저장소에서 먼저 보게 하지는 않는다 |
| F-2 | **BUG-SMAUG-002 하류 패키지.** v1.1.1의 가우시안 오류를 담은 하류 패키지 조사가 시작 전이다 (조사 카드). 원본은 v1.2.0에서 고쳤고 명세 부록에도 적혀 있다 | (a) 조사와 알림을 끝낸 뒤 공개, (b) 공개는 하고 조사는 따로 진행 | (b). 결함은 이미 원저자가 공개했다. 우리 기록은 새 정보를 더하지 않는다 |
| F-3 | **`docs/ct-study/`.** 지금은 계획 README 하나뿐이고 실험 자료는 없다 | (a) 그대로 공개, (b) 공개 전에 뺀다 | (a). 계획만 있고 미발표 결과가 없다 |
| F-4 | **저작권자 표기.** "The kpqc-rs Authors"로 썼다 | (a) 그대로, (b) Jeff 실명 | Jeff가 정한다 |
| F-5 | **공개 시점.** 목표는 2027-01-24 | (a) 위 결정 뒤 바로, (b) 목표일에 | (a). 준비는 끝났다 |

## 산출물

- [x] 크레이트 README, 라이선스, NOTICE, 메타데이터
- [x] 패키지 드라이런
- [x] F-1~F-5 결정 (ADR-0012)
- [x] 원저자 알림 (F-1, 2026-12-09, https://github.com/CryptoLabInc/SMAUG-T/issues/1)
- [x] `cargo publish` (2026-12-09, Jeff. https://crates.io/crates/smaug-t 0.1.0)
- [x] 저장소 공개 전환 (2026-12-09, Jeff. https://github.com/p14jeffwest/kpqc-rs). 진행 중 작업은 비공개 `kpqc-rs-dev` (ADR-0004 추가 결정)
- [x] 태그 `smaug-t/stage-6`, `smaug-t-v0.1.0`
- [x] 24시간 퍼징 (ADR-0010 E-2, 공개 뒤). 2026-12-09 22:58 KST 시작, 커밋 5b0f3fc, 집 리눅스 랩탑(Ubuntu 24.04, 4코어)에서 대상 4개 동시 × 각 86,400초 (tmux `fuzz`, 로그 `~/fuzz-logs/`). WSL 대신 리눅스 랩탑을 쓴 것은 Windows 랩탑을 24시간 켜 둘 수 없어서다. 2026-12-10 22:58 KST 종료, 대상마다 86,401초 실행 후 정상 종료. 결과: kem_dec 37,844,738회, kem_enc 20,127,063회, keygen 23,677,659회, unpack 164,649,409회, 합계 246,298,869회. 크래시·타임아웃·메모리 초과·누수 없음(artifacts 비어 있음). 커버리지는 초기에 포화(cov 2484/2180/2754/1470). 상세 수치는 `5-conversion-certificate.md` 부록

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 패키지가 검증된 코드와 같다 (문서만 다름) | 예 | 1절 |
| 공개 전 확인 항목이 정리됨 | 예 | 3절, ADR-0012, CryptoLabInc/SMAUG-T#1 |
| crates.io에 올라감 | 예 | 2026-12-09, `cargo search`로 확인 |
| 저장소 공개 | 예 | 2026-12-09, ADR-0004 |

## 추가 기록: 0.2.0 (2026-12-31)

계산기를 만들며 나온 API 의견(`docs/calc/API-feedback.md` F-1, F-2, F-4)을 반영한 버전이다. 결정은 ADR-0009 추가 결정(2026-12-31)이다.

- **바뀐 것:**
  - C·KAT 형식 비밀키는 새 타입 `ExpandedDecapsulationKey`가 맡는다. `DecapsulationKey`는 늘 시드를 가지며 `KeyExport`를 구현하고, `to_seed()`는 없앴다.
  - `getrandom` 선택 기능을 더했다.
  - `Generate`의 RNG 호출 순서를 semver 약속으로 문서화했다.
  - 크레이트에 `CHANGELOG.md`를 넣었다.
- **출력:** 0.1과 같다. 공식 KAT 400건, verify의 C 비교 시험이 통과했다.
- **컴파일된 코드의 상수 시간 검사:** 0.2.0에서는 다시 하지 않았다. 계산 코드는 0.1.0과 같고, README에 그렇게 적었다.
- **확인:** 작업 공간 시험 194건, clippy, 문서 빌드, Rust 1.87, thumbv7em 빌드, `cargo publish --dry-run`.
- **공개:**
  - 커밋 `3e95e89` (Jeff), 태그 `smaug-t-v0.2.0`. 공개 저장소와 `dev`에 푸시했다 (Jeff).
  - `cargo publish` (2026-12-31, Jeff): https://crates.io/crates/smaug-t 0.2.0
  - 올라간 크레이트의 `.cargo_vcs_info.json`은 `3e95e89`를 가리킨다. `src/`, README, CHANGELOG, 라이선스, NOTICE, `Cargo.toml`이 커밋과 같다.
