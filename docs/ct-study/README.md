# Constant-Time Verification Study (paper)

- 대상: C 참조, 한성대 Rust(yulim4hyoung/kpqc-rust) × KpqC 4종, 이 구현 × SMAUG-T (NTRU+는 2027-02-28까지 릴리스되면 추가, ADR-0013)
- 도구: valgrind 기반 동적 추적, Binsec/Rel2, dudect
- 조건: 컴파일러(rustc 여러 버전, gcc, clang) × 최적화(0/1/2/3/s/z, LTO) × 대상(x86_64, aarch64, thumbv7em)
- 목표: TCHES 2027-04-15 마감 (공식 확인 필요)

공개 전 주의: 해당 팀에 알리지 않은 결함은 저장소 공개 전에 정리한다 (ADR-0004).
