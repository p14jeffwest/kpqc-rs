# AIMer Stage 6: Release Record

- 작성: 2026-12-29 (메인 창)
- 상태: 완료 (2026-12-30 공개)

## 설명

5단계를 통과한 구현을 crates.io에 `aimer-sig` 0.1.0으로 올리고, 공개 저장소의 `main`에 합친다 (ADR-0004 추가 결정). 절차는 HAETAE 6단계(`../haetae/6-release-record.md`)와 같고, 다른 점만 적는다.

## 1. 준비한 것

| 항목 | 내용 |
|---|---|
| 크레이트 README | "How it was verified" 절과 "Constant-time verification" 절을 5단계 증명서의 수치로 더했다. 하지 않은 조건은 표에서 뺐거나 범위를 적었다 |
| I-1 | `tests/api.rs` 128행을 clippy 1.100의 린트에 맞게 고쳤다. 시험하는 내용은 같다 |
| `verify/README.md` | AIMer 폴더와 스크립트를 목록에 더했다 |

## 2. 공개 방법

HAETAE와 같이 `aimer` 브랜치의 변경을 커밋 하나로 묶어 `main`에 넣는다. 단계별 커밋과 태그 `aimer/stage-1`~`stage-5`는 비공개 저장소에만 둔다.

2026-12-29에 임시 복제본에서 예행 연습을 했다. `aimer`는 HAETAE 공개 전에 갈라졌으므로 HAETAE 파일은 모두 `main`의 것을 쓴다. 함께 고친 파일은 `common-design.md`, `verify/README.md`, `verify/Cargo.toml`, `verify/Cargo.lock`이다.

## 3. 공개 전 결정

| 번호 | 내용 | 결정 |
|---|---|---|
| A-1 | AIMER-COMMENT 기록을 원저자에게 알릴지 (1단계 보고서 11절은 001~004만 알리기로 했다) | 7건 모두 한국어 메일로 알린다. 7건의 기록이 모두 공개되기 때문이다. 답을 기다리지 않고 공개한다 (Jeff 2026-12-29). 본문은 `upstream-notice-mail-ko.md` |

## 4. 할 일

- [x] C 등급 5개 묶음의 Jeff 검토 (`4-intervention-log.md` 4절). 2026-12-29, 문제 없음
- [x] 5단계 증명서와 24시간 퍼징. Jeff 승인 2026-12-29 (메인 창이 원자료를 다시 셌다)
- [x] README 검증 절, I-1 수정
- [x] 크레이트 시험(모든 기능), clippy(1.100.0), fmt, 문서 빌드, 1.87 빌드, thumbv7em `no_std` 빌드, `cargo publish --dry-run` 통과. `aimer-sig`는 crates.io에 아직 없음 (2026-12-29)
- [x] A-1 결정
- [x] 메일 보냄 (2026-12-29, Jeff). 7건의 상태를 "원본에 알림"으로 바꿨다
- [x] 루트 README의 AIMer 줄 (`main`에 합칠 때)
- [x] `cargo publish` (2026-12-30, Jeff. https://crates.io/crates/aimer-sig 0.1.0). 받은 파일이 커밋 `5ca576e`과 같음을 확인했다
- [x] `main`에 합치고 공개 저장소에 올림 (2026-12-30), 태그 `aimer/stage-6`, `aimer-sig-v0.1.0`
