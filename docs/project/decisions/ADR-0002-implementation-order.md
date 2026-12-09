# ADR-0002 Implementation Order

- 날짜: 2026-12-07
- 결정한 사람: Jeff
- 상태: 승인

## 배경

처음 순서는 SMAUG-T → HAETAE → NTRU+ → AIMer였다. 논문 마감(2027-04-15 예상)까지 4개월이다.

## 결정

SMAUG-T → NTRU+ → HAETAE → AIMer로 바꾼다.

## 이유

- NTRU+는 SMAUG-T와 같은 KEM이라 공통 코드와 검증 도구를 다시 쓸 수 있다.
- 논문 마감 전에 KEM 두 종을 끝낼 수 있다.
- NTRU+에 대한 부채널 분석은 찾지 못했다. 논문에서 새 결과가 될 수 있다.
- HAETAE는 부동소수 FFT와 rANS가 있어 상수 시간 처리가 가장 어렵다. 논문 실험은 C 참조와 한성대 코드로 4종을 모두 다루므로, 이 구현에 HAETAE가 없어도 결과가 비지 않는다.
