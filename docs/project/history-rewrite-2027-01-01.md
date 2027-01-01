# Commit History Rewrite (2027-01-01)

- 날짜: 2027-01-01 (Jeff 결정)
- 대상: 공개 `main`의 커밋 47개와 공개 태그 21개

## 무엇을 했나

커밋 메시지 끝의 공동 작성자 줄(`Co-Authored-By: …`)만 지웠다. 파일 내용(트리), 작성자, 날짜, 나머지 메시지는 그대로다. 그래서 커밋 번호만 바뀌었다. 태그 21개는 같은 내용의 새 커밋으로 다시 붙였다.

문서에 적힌 옛 커밋 번호는 아래 대응표로 새 번호로 바꿨다. 파일 내용이 같으므로 "이 커밋의 코드를 검증했다"는 기록은 새 번호에서도 그대로 성립한다.

## 옛 번호가 남는 곳

- crates.io에 올린 크레이트 안의 `.cargo_vcs_info.json`은 옛 번호를 가리킨다. 아래 표로 새 번호를 찾으면 된다.
- 비공개 `dev`의 작업 브랜치(`calc`, `aimer`, `haetae`, `ct-study`, `paper`)는 옛 기록 위에 있다. 이 브랜치를 `main`에 합치지 않는다. 새 작업은 새 `main`에서 브랜치를 만든다.

## 대응표 (옛 → 새)

| 옛 | 새 | 메시지 |
|---|---|---|
| `a64ac23` | `64dc2bf` | READMEs: related crates section; README-only patch releases |
| `d0c1338` | `2d24c37` | smaug-t 0.2.0 release record |
| `3e95e89` | `5ab2d49` | smaug-t 0.2.0: ExpandedDecapsulationKey, KeyExport, getrandom |
| `c5256bf` | `88b73d0` | PQC calculator 0.1.0: GUI and CLI for the KpqC algorithms |
| `7090b21` | `92305ec` | AIMer stage 6 done: aimer-sig 0.1.0 published |
| `1984b26` | `5ca576e` | READMEs: neutral audit status, moved to the security sections |
| `bcd1b41` | `1eb999d` | AIMer: aimer-sig 0.1.0, pure Rust AIMer v3.0 |
| `164e1dc` | `ca81380` | HAETAE: haetae-sig 0.1.0, pure Rust HAETAE 1.2.1 |
| `171ebd6` | `6e9b43f` | smaug-t 0.1.1, ntru-plus 0.1.1: README with constant-time checks on compiled code |
| `a0cbb16` | `dc24d0a` | NTRU+ stage 6 done: ntru-plus 0.1.0 published |
| `95e223f` | `3e30d85` | Merge NTRU+ (ntru-plus 0.1.0) into main |
| `b01daf1` | `f7aa2bf` | NTRU+ stage 6: release preparation and pre-release decisions |
| `a1084bf` | `485a9ae` | NTRU+ stage 5: 24-hour fuzzing result and final commit check (39994bb) |
| `39994bb` | `747a8ed` | NTRU+ BUG-NTRU-001: record why the notice went to ntruplus/reference |
| `c16e880` | `cb0b478` | NTRU+ stage 4: R-1 review fixes and result |
| `5b157d6` | `6fc1bcf` | NTRU+ stage 5 second verification of 969ef1d: all criteria met (ADR-0017 V-5) |
| `969ef1d` | `d27383f` | NTRU+ stage 4 second pass: key generation stack under 32 KiB (ADR-0017 V-4) |
| `a7e8b1e` | `54bda1a` | NTRU+ stage 5 first verification: Rust adapter, fuzz targets, certificate draft (ADR-0017) |
| `cb7b51b` | `bb9ebcb` | NTRU+ stage 4 done: ntru-plus crate implementation |
| `f643cd6` | `2222121` | SMAUG-T stage 6: record 24-hour fuzzing results; add public-push safeguards |
| `17924a9` | `7b08bb4` | NTRU+ stage 3 done: test design and baseline lock (ADR-0016) |
| `cdae121` | `b91ca6e` | NTRU+ stage 2 done: conversion design (ADR-0015) |
| `6015993` | `c5ef5de` | NTRU+: record BUG-NTRU-001 notice (ntruplus/reference#1) |
| `0250e34` | `302e641` | NTRU+: upstream notice draft for BUG-NTRU-001; no notice to Hansung |
| `3bf8777` | `b86d09d` | NTRU+ stage 1 addendum: spec/code/KAT/implementation mapping table |
| `5f1abe6` | `7b7981f` | NTRU+ stage 1 addendum: record ePrint 2023/1188 (CCA attack on SOTP Inv) |
| `1bbb594` | `7fb5c76` | NTRU+ stage 1 done: analysis, baseline (ADR-0014), paper scope (ADR-0013) |
| `50b3d65` | `c5dd5e0` | SMAUG-T stage 6: record start of the 24-hour fuzzing run |
| `5b0f3fc` | `9d2ccff` | SMAUG-T stage 6 done: smaug-t 0.1.0 published, repository public |
| `279a4fd` | `454c7ed` | ADR-0004 addendum: private dev repository after going public |
| `4ccdf2d` | `921167f` | SMAUG-T stage 6: record upstream notice of BUG-SMAUG-004/005 |
| `944b28e` | `3aa7d86` | SMAUG-T stage 6: release preparation for smaug-t 0.1.0 (ADR-0012) |
| `9d9e0b7` | `b292146` | SMAUG-T stage 5 approved: R-1 review recorded |
| `2a5626e` | `290e799` | Docs: English document titles and doc-citing comments (ADR-0003 addendum) |
| `4f66fd5` | `a9e2274` | SMAUG-T stage 5: second verification round, pass proposed |
| `a1a7c70` | `533d525` | verify: SMAUG-T round-2 tooling (in progress) |
| `a2cbb7a` | `e6703a0` | Add PQC calculator plan draft and policy references |
| `35e17d4` | `d36c38a` | SMAUG-T stage 4 round 2: performance, stack and cleanup (ADR-0010) |
| `ef2e3c2` | `56c55cd` | SMAUG-T stage 5: first verification round |
| `e58126a` | `7c355b7` | SMAUG-T stage 4: pure Rust implementation of all four modes |
| `44229a9` | `7c7a382` | SMAUG-T stage 3: apply ADR-0008 to the test runner |
| `85d694f` | `0c0506d` | SMAUG-T stage 3: test design and locked baseline |
| `10f7374` | `7392d45` | SMAUG-T stage 3: test requirements for the verification session |
| `5aea8f8` | `8e2034f` | SMAUG-T stage 2: common design and conversion design |
| `3bacc39` | `94729be` | SMAUG-T stage 1: analysis report and reference rebuild |
| `0fdfce1` | `b5459ef` | Pin line endings with .gitattributes |
| `a2022b5` | `b1498b1` | Set up project records and repository skeleton |
