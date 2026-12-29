# HAETAE

단계 문서는 `../templates/stage-document.md` 양식으로 이 폴더에 만든다. 파일 목록은 `../README.md`에 있다. 원본 버그 약어는 `HAETAE`다 (`bugs/BUG-HAETAE-NNN.md`).

진행 중인 작업이므로 커밋은 `haetae` 브랜치에 두고 비공개 원격 `dev`에만 푸시한다 (ADR-0004 추가 결정). 구현은 2026-12-26에 다시 시작했다 (ADR-0021).

| 단계 | 상태 |
|---|---|
| 1 분석 | 완료 (2026-12-12, `1-analysis-report.md`, ADR-0019 승인, 태그 `haetae/stage-1`). 크레이트 이름 `haetae-sig`. 알림 초안 `upstream-notice-draft.md` (2026-12-13 게시, CryptoLabInc/HAETAE#1), KS 초안 알림 초안 `upstream-notice-draft-ks.md` (2026-12-26 게시, CryptoLabInc/HAETAE#2) |
| 1 보강 | 2026-12-26. 줄 단위 대조, 부채널 문헌, 다른 구현 재확인 (`1-analysis-report.md` 14절) |
| 2 설계 | 완료 (2026-12-26, `2-conversion-design.md`, ADR-0022 승인). AIMer 1단계 시작 가능 (ADR-0021) |
| 3 테스트 설계 | 완료 (2026-12-26, `3-test-requirements.md`, `3-test-design.md`, ADR-0023 승인, 태그 `haetae/stage-3`). `baseline/haetae/` 잠금. `hazmat` 노출 목록은 설계서 10.1절 |
| 4 구현 | 완료 (2026-12-26, `crates/haetae-sig`, `4-intervention-log.md`, 태그 `haetae/stage-4`). C 등급 8개 묶음의 Jeff 검토 완료 (2026-12-27, 4절 R-1) |
| 5 검증 | 완료 (2026-12-28 승인, `5-conversion-certificate.md`, 태그 `haetae/stage-5`). I-1, I-2는 `b182cd9`에서 고치고 다시 확인함 |
| 6 공개 | 완료 (2026-12-28, `haetae-sig` 0.1.0, `6-release-record.md`, 태그 `haetae/stage-6`) |
