# NTRU+

단계 문서는 `../templates/stage-document.md` 양식으로 이 폴더에 만든다. 파일 목록은 `../README.md`에 있다. 원본 버그 약어는 `NTRU`다 (`bugs/BUG-NTRU-NNN.md`).

진행 중인 작업이므로 커밋은 `ntru-plus` 브랜치에 두고 비공개 원격 `dev`에만 푸시한다 (ADR-0004 추가 결정).

| 단계 | 상태 |
|---|---|
| 1 분석 | 완료 (2026-12-10, `1-analysis-report.md`, ADR-0013·ADR-0014 승인, 태그 `ntru-plus/stage-1`). BUG-NTRU-001 알림 완료 (2026-12-10, ntruplus/reference#1) |
| 2 설계 | 완료 (2026-12-10, `2-conversion-design.md`, ADR-0015 승인, 태그 `ntru-plus/stage-2`). 계산기 API 의견 F-1~F-6 반영 |
| 3 테스트 설계 | 완료 (2026-12-10, `3-test-design.md`, ADR-0016 승인, 태그 `ntru-plus/stage-3`). baseline `baseline/ntru-plus/` 잠금 |
| 4 변환 | 완료 (2026-12-11, `4-intervention-log.md`, 태그 `ntru-plus/stage-4`. 2차 작업 969ef1d(키 생성 스택), R-1 검토 c16e880) |
| 5 테스트 | 완료 (2026-12-12, 태그 `ntru-plus/stage-5` = a1084bf, `5-conversion-certificate.md`: 2차 검증 969ef1d, 24시간 퍼징 0건, 최종 커밋 39994bb 확인. ADR-0017) |
| 6 릴리스 | 완료 (2026-12-12, `6-release-record.md`, crates.io `ntru-plus` 0.1.0, 태그 `ntru-plus/stage-6`, `ntru-plus-v0.1.0`). 2027-02-28까지 릴리스하면 논문 실험에 포함 (ADR-0013) |
