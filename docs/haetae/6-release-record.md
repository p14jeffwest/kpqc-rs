# HAETAE Stage 6: Release Record

- 작성: 2026-12-27 (메인 창)
- 상태: 완료 (2026-12-28 공개)

## 설명

5단계를 통과한 구현을 crates.io에 `haetae-sig` 0.1.0으로 올리고, 공개 저장소의 `main`에 합친다 (ADR-0004 추가 결정). 절차는 NTRU+ 6단계(`../ntru-plus/6-release-record.md`)와 같고, 다른 점만 적는다.

## 1. 준비한 것

| 항목 | 내용 |
|---|---|
| 크레이트 README, 라이선스, NOTICE, 메타데이터 | 4단계에서 썼다. "How it was verified" 절과 "Constant-time verification" 절은 5단계 증명서의 수치로 2026-12-28에 더했다 |
| 문서 문구 | 이 저장소에 없는 문서와 일정을 가리키던 문구를 고쳤다 (1단계 보고서, 설계서, ADR-0019, ADR-0021, 알림 초안, BUG-HAETAE-003). 결정 내용은 바꾸지 않았다 |
| 다른 구현 | crates.io `kpqc` 0.3.0이 순수 Rust로 바뀐 사실을 ADR-0021과 1단계 보고서 14절에 더했다 |
| `tools/check-ct-sync.sh` | ADR-0022 결정 2의 장벽 동기 검사. 세 크레이트의 장벽 함수 8개가 같다. 본문이나 `inline` 표시를 바꾼 복사본에서는 실패한다 |

## 2. 공개 방법

`haetae` 브랜치의 변경을 커밋 하나로 묶어 `main`에 넣는다 (`git merge --squash`). NTRU+는 커밋을 모두 합쳤지만, 이번에는 고치기 전 문구가 이전 커밋에 남아 있기 때문이다. 단계별 커밋과 태그 `haetae/stage-1`~`stage-5`는 비공개 저장소에만 둔다.

2026-12-27에 임시 복제본에서 태그 `haetae/stage-4`와 위 문서 수정으로 예행 연습을 했다.

| 확인 | 결과 |
|---|---|
| 묶은 커밋 | 파일 445개. `baseline/haetae` 372, `crates/haetae-sig` 25, 나머지 `docs`, `verify`, `tools` |
| 이메일 주소, PDF, `reference/` | 없음 |
| pre-push 검사 | BUG-HAETAE-006이 `기록` 상태라 거부됐다. H-1 결정으로 상태를 고쳤다. 다른 지적은 없었다 |

## 3. 상수 시간 검증을 README에 알리기 (Jeff 2026-12-27)

컴파일된 결과까지 상수 시간을 확인했다는 것을 crates.io README의 앞부분 특징 목록과 별도 절에서 내세운다. AIMer도 같은 방식으로 한다.

- 수치와 조건은 5단계 증명서 6절에서만 옮긴다. 하지 못한 조건은 넣지 않는다.
- "상수 시간임을 증명했다"고 쓰지 않는다. "이 도구와 조건에서 찾지 못했다"고 쓴다 (`../README.md` 운영 규칙 4).
- 지금 README의 "The compiled binaries have not yet been checked with dedicated tools"는 지운다.

초안 (확정한 글은 `crates/haetae-sig/README.md`에 있다):

> - Constant-time behaviour checked on the **compiled code**, not only in the source ([how](#constant-time-verification))
>
> ## Constant-time verification
>
> Compilers can turn branch-free source code into secret-dependent branches, so the compiled code was checked as well. Secret inputs were marked as undefined, and Valgrind memcheck reported every branch and memory address that depends on them.
>
> | Target | Compilers | Optimization levels | Method |
> |---|---|---|---|
> | x86_64 | rustc <versions> | <levels> | memcheck |
> | i686 | <versions> | <levels> | memcheck |
> | aarch64 | <versions> | <levels> | <method> |
> | thumbv7em (Cortex-M4) | <versions> | <levels> | review of the machine code |
>
> **Result: no secret-dependent branch or memory address was found** outside the places that the design treats as public (see "Security"). Every run also contained two deliberate leaks, and the tool found both.
>
> This is evidence for these compilers and options, not a proof. Power analysis, electromagnetic emission, speculative execution and instructions with data-dependent timing were not examined.

## 4. 공개 전 결정 (Jeff 2026-12-27, 모두 제안대로)

| 번호 | 내용 | 선택지 | 결정 |
|---|---|---|---|
| H-1 | BUG-HAETAE-006 (`__int128`이 없는 경로의 자리올림 손실, 영향 없음) | (a) 알리지 않고 "원본에 남아 있음"으로 적는다, (b) CryptoLabInc/HAETAE#1에 덧붙여 알린다 | (a). BUG-HAETAE-004와 같다 |
| H-2 | 커밋 이력 | (a) 하나로 묶는다, (b) NTRU+처럼 모두 합친다 | (a) |
| H-3 | 공개 시점 | (a) 5단계 승인 뒤 바로, (b) 원저자 회신(#1, #2)을 기다린다 | (a). NTRU+ G-1과 같다 |

## 5. 할 일

- [x] C 등급 8개 묶음의 Jeff 검토 (`4-intervention-log.md` 4절 R-1). 2026-12-27, `ada78ef`, 문제 없음
- [x] 5단계 증명서와 24시간 퍼징. Jeff 승인 2026-12-28 (`870a928`, 메인 창이 원자료와 6.4절 판정을 다시 확인)
- [x] I-1(`tests/api.rs` clippy), I-2(`pack_sig` 버퍼 소거) 수정과 증명서 10.1절의 재확인 (2026-12-28 Jeff 결정. 24시간 퍼징은 다시 하지 않는다) `b182cd9`에서 고쳤고 재확인에서 차이가 없다 (증명서 10.2절, `2fca735`)
- [x] H-1~H-3 결정 (2026-12-27). BUG-HAETAE-006의 상태를 고쳤다
- [x] README "How it was verified" 절, "Constant-time verification" 절 (3절), 루트 README의 HAETAE 줄. 2026-12-28
- [x] `cargo publish --dry-run`, 크레이트 시험(모든 기능), clippy, fmt, MSRV 1.87, 문서 빌드, thumbv7em `no_std` 빌드 통과. `haetae-sig`는 crates.io에 아직 없음 (2026-12-28)
- [x] `cargo publish` (2026-12-28, Jeff. https://crates.io/crates/haetae-sig 0.1.0). 받은 파일이 커밋 `ca81380`와 같음을 확인했다
- [x] `main`에 합치고 공개 저장소에 올림 (2026-12-28), 태그 `haetae/stage-6`, `haetae-sig-v0.1.0`
