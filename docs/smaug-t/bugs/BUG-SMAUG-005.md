# BUG-SMAUG-005 v1.2.1: pattern `11` in s of the expanded secret key is not checked

- 발견일: 2026-12-08 (3단계 검증 창, 메인 창 확인)
- 발견 단계: 3
- 종류: 입력 검사
- 대상: SMAUG-T v1.2.1 `src/pack.c` `unpack_s_poly`
- 상태: 원본에 남아 있음

## 정의

`unpack_s_poly`는 2비트 t를 `1 - t`로 바꾼다. t = 3(`11`)이면 계수가 −2가 되지만, 명세의 s는 {−1, 0, 1}이다. C는 이런 비밀키로도 디캡슐레이션을 끝까지 수행하고 어떤 공유키(보통 암묵적 거부 값)를 낸다. 정상 키 생성은 `11`을 만들지 않으므로 외부에서 받은 비밀키에만 해당한다.

## 재현

baseline T4 `kem_dec-bad-sk` 사례, 실행기 `t4_every_pattern_roundtrips`.

## 처리 결정

Rust의 `from_expanded_bytes`는 거부(`Err`)한다 (ADR-0008 D-1). 시드(64 B) 형식에는 해당하지 않는다.

## 외부 알림

2026-12-09 원저자에게 알림: https://github.com/CryptoLabInc/SMAUG-T/issues/1 (ADR-0012 F-1). 회신 대기
