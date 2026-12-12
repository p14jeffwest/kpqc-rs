# NTRU+ Stage 6: Release Record

- 작성: 2026-12-12 (메인 창)
- 상태: 완료 (2026-12-12, 태그: ntru-plus/stage-6, ntru-plus-v0.1.0)

## 설명

5단계에서 통과한 구현(태그 `ntru-plus/stage-5` = a1084bf)을 crates.io에 `ntru-plus` 0.1.0으로 올리고, `ntru-plus` 브랜치를 `main`에 합쳐 공개 저장소에 올린다 (ADR-0004 추가 결정). 방법과 절차는 SMAUG-T 6단계(`../smaug-t/6-release-record.md`, ADR-0012)와 같고, 다른 점만 적는다.

## 1. 준비한 것 (2026-12-12)

| 항목 | 내용 |
|---|---|
| 크레이트 README | 4단계에서 이미 썼다 (감사받지 않았다는 경고, 사용 예, 키와 시드, 상수 시간 한계, 스택, 기능, MSRV, 라이선스). 이번에 "How it was verified" 절을 더했다. 수치는 5단계 증명서에서 옮겼다 (아래 표) |
| 라이선스 | `crates/ntru-plus/LICENSE-MIT`, `LICENSE-APACHE`. smaug-t와 같은 파일이다 (저작권자 "Heejin Park", ADR-0012 F-4) |
| 원본 고지 | `crates/ntru-plus/NOTICE`. NTRU+ 참조 구현(`ntruplus/ntruplus` `0c64867`)의 MIT 고지(Copyright (c) 2024–2026 NTRU+ TEAM)를 담는다 |
| Cargo 메타데이터 | 4단계에서 이미 채웠다. `repository`, `readme`, `include`(소스, README, 라이선스, NOTICE만), `keywords`, `categories` |

README "How it was verified" 표의 출처 (`5-conversion-certificate.md`):

| README 줄 | 값 | 출처 |
|---|---|---|
| KAT | 300 / 300 | 2절 T1 |
| 함수 단위 비교 | 157,676건 | 2절 T2~T5 |
| 무작위 차등 | 86,243,756건 | 1차 58,299,884 + 2차 27,943,872 (2절 T7). 4.2절 10분 재확인(약 1,273만 건)은 더하지 않았다 |
| 퍼징 | 4개 대상 × 24시간, 136,806,886회 | 4.1절 |
| 변이 점수 | 97.9% | 1절 |
| 실행 시간 | 0.78~1.05배 | 1절 |
| 스택 | 기본 release에서 32 KiB 이하 | 1절, 7절 |

## 2. 확인 결과 (a1084bf + README 절)

| 확인 | 결과 |
|---|---|
| `cargo test -p ntru-plus --all-features` | 17개 통과 (KAT 포함, README 예제 doctest 포함) |
| `cargo clippy -p ntru-plus --all-targets --all-features -- -D warnings` | 경고 0 |
| `cargo doc` (`-D warnings`) | 경고 0 |
| `thumbv7em-none-eabihf` release 빌드 (no_std) | 성공 |
| MSRV 1.87 (`cargo +1.87 check --all-features`) | 성공 |
| `cargo publish --dry-run` | 성공. 패키지 파일 19개 (소스 12, README, 라이선스 2, NOTICE, Cargo 파일) |
| 이름 | `ntru-plus`는 crates.io에 없음 (2026-12-12, API 404) |

## 3. 공개 전 점검

`main`에 합치면 공개되는 것: 753개 파일. `verify/fuzz-ntru-plus` 425 (씨앗 corpus 417 포함), `baseline/ntru-plus` 256, `verify/ntru-plus-tests` 18, `crates/ntru-plus` 18, `docs/ntru-plus` 11, `docs/project` 7, 그 밖의 verify·tools 파일. 가장 큰 파일은 KAT `.rsp` (1.4 MB).

| 점검 | 결과 |
|---|---|
| 공개 금지 표시 (ADR-0004) | 없음 |
| 알리지 않은 결함 (`- 상태: 기록`) | 없음 |
| 이메일 주소 | 없음 |
| PDF, `reference/` | 추적되지 않음 |

## 4. 공개 전 결정 (Jeff)

**2026-12-12 Jeff 결정:** G-1 (b), G-2 (a), G-3 (a), G-4 (a). 모두 제안대로다.

| 번호 | 내용 | 선택지 | 제안 |
|---|---|---|---|
| G-1 | **원저자 알림 회신.** BUG-NTRU-001은 2026-12-10 ntruplus/reference#1로 알렸다. 2026-12-12 현재 열려 있고 회신이 없다 | (a) 회신을 기다린다, (b) 바로 공개한다 | (b). 원본 `main`은 이미 고쳤고, 요청은 패키지 갱신뿐이다 (SMAUG-T F-1 (b)와 같다) |
| G-2 | **BUG-NTRU-002.** 알리지 않았다. 원본 `main`에서 고쳐졌고 출력에 영향이 없다 (2026-12-10 결정) | (a) 그대로, (b) 공개 전에 reference#1에 덧붙인다 | (a) |
| G-3 | **한성대 구현 관련 기록.** `bugs/BUG-NTRU-001.md` 등에 "한성대 구현팀에 알리지 않는다"는 결정과 그 이유가 적혀 있고, 함께 공개된다 | (a) 그대로, (b) 공개 전에 문구를 다듬는다 | (a). 이유가 사실이고(개정 전 판을 따르는 구현의 결함이 아니다) 상대를 깎아내리지 않는다 |
| G-4 | **공개 시점.** 목표는 2027-02-28 | (a) 결정 뒤 바로, (b) 목표일에 | (a) |

## 산출물

- [x] 크레이트 README "How it was verified", 라이선스, NOTICE, 메타데이터
- [x] 패키지 드라이런
- [x] G-1~G-4 결정 (2026-12-12, Jeff)
- [x] `cargo publish` (2026-12-12, Jeff. https://crates.io/crates/ntru-plus 0.1.0)
- [x] `ntru-plus`를 `main`에 합치고 공개 저장소에 올림 (2026-12-12, 명시한 URL, ADR-0004)
- [x] 루트 README NTRU+ 줄
- [x] 태그 `ntru-plus/stage-6`, `ntru-plus-v0.1.0`
- 24시간 퍼징은 5단계에서 공개 전에 끝냈다 (증명서 4.1절). SMAUG-T와 달리 공개 뒤 퍼징은 없다
