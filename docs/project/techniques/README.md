# Technique Cards

참고한 논문과 기법을 `templates/technique-card.md` 양식으로 요약한다.

읽을 후보 (2026-12-07 조사):

- ePrint 2026/1420, 2026/2342: 한성대 KpqC 네이티브 Rust 구현과 배포
- ePrint 2026/2066: HAETAE, SMAUG-T Cortex-M4 최적화 (HAETAE 버그 2건 수정, dudect)
- ePrint 2026/2657: Poly2MsgLeaks (SMAUG-TiMER 전력 분석)
- ePrint 2026/2795: AIMer 행렬-벡터 곱 단일 파형 공격
- Bernstein, SMAUG-T 타이밍 공격 시연 (kpqc-bulletin, 2024-05)
- arXiv 2509.04010: NIST PQDSS 후보 타이밍 누출 체계 분석 (TIMECOP, Binsec/Rel2, dudect, RTLF)
- RustCrypto `ctutils` / `cmov`: Rust 상수 시간 비교·선택. x86_64·aarch64·thumbv7em에서 `cmov` asm을 쓰고, `cargo checkct`(BINSEC 기반)로 컴파일 결과를 CI에서 검사한다 (2026-12-08 확인). **ct-study의 관련 연구로 반드시 다룬다**: Rust 컴파일 결과의 상수 시간 검사는 이미 도구와 CI 사례가 있다.
