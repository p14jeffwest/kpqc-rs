# AIMer

단계 문서는 `../templates/stage-document.md` 양식으로 이 폴더에 만든다. 파일 목록은 `../README.md`에 있다. 명세와 참조 코드의 차이는 `comments/AIMER-COMMENT-NNN.md`에 적는다. 다른 알고리즘의 `bugs/`에 해당하지만, 대부분 표기의 차이라 이름을 바꿨다 (Jeff 2026-12-29).

진행 중인 작업이므로 커밋은 `aimer` 브랜치에 두고 비공개 원격 `dev`에만 푸시한다 (ADR-0004 추가 결정).

| 단계 | 상태 |
|---|---|
| 1 분석 | 완료 (2026-12-26, `1-analysis-report.md`, ADR-0024 승인, 태그 `aimer/stage-1`). 크레이트 이름 `aimer-sig`. 원저자 알림은 `upstream-notice-mail-ko.md` (2026-12-29 Jeff 결정) |
| 2 설계 | 완료 (2026-12-27, `2-conversion-design.md`, ADR-0025 승인) |
| 3 시험 설계 | 완료 (2026-12-27, `3-test-design.md`, ADR-0026 승인, 태그 `aimer/stage-3`). 기대 결과 `baseline/aimer/` 잠금 (파일 555개, 사례 148,992건, KAT 600건). C 자체 검사 통과. 원본에 대한 새 기록 없음 |
| 4 구현 | 코드 완료 (2026-12-27, `4-intervention-log.md`, `crates/aimer-sig`). C 등급 5개 묶음은 Jeff가 검토했다 (2026-12-29, 문제 없음). `tests/kat.rs`는 잠긴 KAT 600건을 확인한다 (ADR-0026) |
| 5 검증 | 완료 (2026-12-29, `5-verification-certificate.md`, 태그 `aimer/stage-5`). C와 차이 0, 퍼징 5개 대상 24시간씩 충돌 0, 변이 점수 97.6%, 컴파일된 코드의 상수 시간 확인에서 새 보고 0 |
| 6 공개 | 완료 (2026-12-30, `aimer-sig` 0.1.0, `6-release-record.md`, 태그 `aimer/stage-6`). 원저자에게 메일로 알림 (2026-12-29) |
