# ADR-0009 SMAUG-T Conversion Stage Decisions

- 날짜: 2026-12-08
- 결정한 사람: Jeff
- 상태: 승인 (2026-12-08)

## 배경

SMAUG-T 4단계. 구현 창이 `docs/smaug-t/4-intervention-log.md` 4절에 결정 요청 R-1~R-4를 올렸다. 메인 창은 다음을 직접 확인했다.
- 4개 모드 KAT 일치 (`cargo test -p smaug-t --release --features hazmat`).
- thumbv7em `no_std` 빌드 통과.
- baseline `SHA256SUMS` 변경 없음.
- `unsafe` 0개.

## 결정

1. **R-1: C 등급 함수는 상수 시간 핵심만 Jeff가 검토한다.** 대상은 다음과 같다.
   - `ct` 모듈
   - `sample::hwt`(`rej_sample_mod`, `hwt`)
   - `sample::cbd`
   - `d2`(`flipabs`, `d2_ecd`, `d2_dcd`)
   - `kem::decapsulate`(재암호화 비교와 암묵적 거부)
   - 비밀키 직렬화(`pack_s_poly`, `unpack_s_poly`, D-1 거부 검사)

   나머지 C 등급(직렬화 제네릭, `pack_r2`, PKE, KEM 키 생성·캡슐화 API)은 "AI 작성 + 도구 검증"인 B 등급으로 낮추고, `methodology-deviations.md`에 적는다. 검토 결과는 개입기록에 적고, 5단계 승인 전에 끝낸다.
2. **R-2: `DecapsulationKey`는 `KeyExport`를 구현하지 않는다.** 시드는 `to_seed() -> Option`으로만 내보낸다. 확장 형식으로 읽은 키에는 시드가 없으므로, `KeyExport`를 구현하면 panic해야 한다. 이는 공통설계서의 "panic 없음"과 충돌한다. `KeyInit`과 `FromSeed`는 구현한다.
3. **R-3: 검증 실행기의 Rust 어댑터는 검증 창이 직접 쓴다.** 구현 창이 만든 전체판은 보지 않는다. 이름 대응은 `4-intervention-log.md` 5절(문서)로만 넘긴다. 독립 검증의 근거를 지키기 위해서다.
4. **R-4: MSRV 1.87을 실제 툴체인으로 확인한다.** WSL에 1.87을 설치해 확인했다 (2026-12-08). 호스트 빌드, thumbv7em `no_std` 빌드, `cargo test --release --features hazmat`(KAT 포함)가 모두 통과했다.

## 함께 확인한 것 (ADR-0007 유지)

- 비교와 선택에는 subtle 대신 ctutils를 계속 쓴다. 이유는 세 가지다.
  - hybrid-array와 ml-kem 0.3이 이미 ctutils를 쓴다.
  - cmov가 x86(`cmov`), aarch64(`csel`), ARM32·RISC-V(마스크 asm)에서 asm으로 선택한다.
  - ctutils 자체는 `forbid(unsafe_code)`다.

  subtle 2.6.1의 값 장벽은 asm이 아니라 `read_volatile`(`unsafe`)이다.
- 값 장벽은 `black_box`를 유지한다. 빈 인라인 asm 장벽(`asm!("/* {0} */", inout(reg) x, options(pure, nomem, nostack, preserves_flags))`)은 ct-study에서 비교한다. 비교 대상은 cmov 없는 타깃(i586, thumbv6m 등)의 바이너리다. `black_box`가 분기를 막지 못하면, asm 장벽을 옵트인 기능으로 넣는 ADR을 따로 쓴다. 그때도 `unsafe`는 `ct` 모듈에만 둔다.

## 다른 선택지와 버린 이유

- R-1 (a) C 등급 30개 전부 검토: 방법론에 가장 충실하다. 하지만 KAT와 baseline 30만 건이 이미 기능을 덮는다. 사람 검토가 가치를 더하는 곳은 상수 시간이다.
- R-2 (b) `KeyExport`에서 panic: ml-kem 방식이다. 우리 원칙("panic 없음")과 맞지 않는다.
- R-3 (b) 구현 창의 전체판 사용: 구현이 쓴 채점기로 구현을 채점하게 된다.

## 영향

- 검증 창: R-3 어댑터를 쓰고, 5단계를 한다.
- Jeff: R-1 검토.
- 변환설계서 4절의 등급 표는 이 결정으로 바뀐다 (C → B).

## 추가 결정 (2026-12-31, Jeff): `smaug-t` 0.2에서 R-2를 바꾼다

- **R-2를 (c)로 바꾼다.** C·KAT 형식(`s || d || pk`)은 새 타입 `ExpandedDecapsulationKey`가 맡는다. `DecapsulationKey`는 늘 64바이트 시드를 가지므로 `KeyExport`를 panic 없이 구현한다. `to_seed() -> Option`은 없앤다. NTRU+(ADR-0015)와 같은 모양이다.
- **이유:** 계산기를 만들며 제네릭 코드가 `smaug-t`만 따로 다뤄야 했다 (`docs/calc/API-feedback.md` F-1). (b) panic은 원칙과 맞지 않는다.
- **같이 한다:** `getrandom` 기능 추가 (F-2), `Generate`의 RNG 호출 순서를 semver 약속으로 문서화 (F-4).
- **호환:** 타입과 메서드가 바뀌므로 0.2.0이다. 같은 시드와 RNG 출력에 대한 키, 암호문, 공유 키는 0.1과 같다 (공식 KAT 400건 통과).
- 5-conversion-certificate의 X-3은 0.1.x에 대한 기록으로 둔다.
