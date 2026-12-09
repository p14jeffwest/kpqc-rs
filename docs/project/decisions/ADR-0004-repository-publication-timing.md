# ADR-0004 Repository Publication Timing

- 날짜: 2026-12-07
- 결정한 사람: Jeff
- 상태: 승인

## 결정

github.com/p14jeffwest/kpqc-rs 를 비공개로 시작한다. SMAUG-T v0.1을 crates.io에 올리는 날 공개로 바꾼다.

## 이유

- 원격 백업과 단계별 이력을 처음부터 남긴다.
- 공개 전에는 계획과 진행 상황을 드러내지 않는다.
- 상수 시간 결함을 발견하면 해당 팀에 먼저 알려야 한다.

## 공개 전에 확인할 것

- `docs/ct-study/`의 미발표 실험 자료를 공개 저장소에 둘지
- 알리지 않은 결함이 기록에 남아 있지 않은지
