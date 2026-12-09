# ADR-0007 Common Design and SMAUG-T Conversion Design

- 날짜: 2026-12-08
- 결정한 사람: Jeff
- 상태: 승인 (2026-12-08)

## 배경

SMAUG-T 2단계. 세부 내용은 `docs/project/common-design.md`와 `docs/smaug-t/2-conversion-design.md`에 있다. 여기에는 판단이 필요한 결정만 모은다.

## 결정

1. **공개 API는 RustCrypto `kem` 0.3 트레이트**를 구현한다. 파라미터 세트는 타입(`SmaugT1`, `SmaugT3`, `SmaugT5`, `SmaugTiMER`)으로, 크기는 `hybrid-array`로 표현한다. 이 방식은 `ml-kem` 0.3과 같다.
2. **비밀키는 64 B 시드(d ‖ seed)로 내보내고 불러온다.** `FromSeed`가 자동으로 붙는다. C와 KAT의 확장 형식(832~1,728 B)은 별도 메서드로 지원한다.
3. **내부 함수와 결정적 함수는 `hazmat` 기능으로만 노출한다.** 검증 창의 함수 단위 비교가 이 기능을 쓴다.
4. **값 장벽은 `ct` 모듈 한 곳에 두고, 기본 구현은 `core::hint::black_box`로 한다.** 비교와 선택은 `ctutils`를 쓴다. `unsafe`는 쓰지 않는다. 기본 구현은 ct-study 결과를 보고 다시 정한다.
5. **다항식 곱셈은 C처럼 Toom-Cook 4-way + Karatsuba로 옮긴다.** 학교식 곱셈은 테스트 기준(오라클)으로만 둔다.
6. **기준: edition 2024, MSRV 1.87, `no_std`(alloc 없음), MIT OR Apache-2.0.** 의존성은 `kem`, `hybrid-array`, `rand_core`, `sha3`, `shake`, `zeroize`(필수), `ctutils`로 한정한다.
7. **함수 등급과 구현 순서**는 변환 설계서 4, 5절대로 한다.

## 다른 선택지와 버린 이유

- 파라미터를 매크로로 모드별 모듈을 찍어 내는 방식: C와 가장 비슷하고 단순하다. 하지만 `kem` 트레이트의 제네릭 사용과 맞지 않는다.
- 값 장벽을 asm으로 구현하는 방식: 효과는 가장 확실하지만 `unsafe`가 필요하다. ct-study에서 필요성이 확인되면 다시 결정한다.
- 학교식 곱셈만 쓰는 방식: 가장 단순하고 상수 시간도 자명하다. 하지만 C보다 크게 느려져 v0.1의 성능 기준(방법론 1.8: 실행 시간 +10% 이내)을 맞추기 어렵다.

## 영향

- 3단계(검증 창)는 `hazmat` 기능과 이 설계서의 함수 목록으로 함수 단위 비교 대상을 정한다.
- 4단계(구현 창)는 변환 설계서 5절의 순서로 진행한다.
