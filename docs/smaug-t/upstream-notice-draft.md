# Upstream Notice Draft: SMAUG-T v1.2.1 (BUG-SMAUG-004, 005)

- 작성: 2026-12-09 (메인 창). 보내는 것은 Jeff (ADR-0012 F-1)
- 받는 곳: SMAUG-T 팀. 경로는 Jeff가 정한다. 공식 GitHub(github.com/CryptoLabInc/SMAUG-T)의 issue 또는 공식 사이트(kpqc.cryptolab.co.kr/smaug-t)의 연락처
- 위험: 둘 다 낮다. 정상 사용에서 출력이 바뀌지 않으므로 공개 issue로 보내도 된다
- 보낸 날짜와 회신은 아래 "기록"에 적는다

## 본문 (영어)

**Title:** Two minor findings in the v1.2.1 reference implementation

Dear SMAUG-T team,

While porting SMAUG-T v1.2.1 (SMAUG-T-1.2.1-dist.zip from kpqc.cryptolab.co.kr) to pure Rust, we compared our port against the C reference function by function. We found two minor issues in the C code. Neither changes any output for keys produced by the reference key generation, and the official KAT values are unaffected.

**1. `unpack_s_poly` accepts the 2-bit pattern `11` (src/pack.c)**

`unpack_s_poly` maps each 2-bit field t to `1 - t`. For t = 3 (`11`) this gives the coefficient -2, while the specification requires s in {-1, 0, 1}. An expanded secret key containing this pattern is accepted, and decapsulation runs to completion with it. Key generation never produces `11`, so only externally supplied secret keys are affected. In our port, loading an expanded secret key rejects this pattern, using a branch-free check accumulated over all coefficients. You may want to consider a similar check, or a note in the documentation.

**2. Comment in `include/secure_clear.h` disagrees with `src/toomcook.c`**

The comment in `secure_clear.h` says that temporaries of polynomial multiplication (Toom-Cook, Karatsuba) are not cleared. However, `karatsuba_simple`, `toom_cook_4way` and `poly_mul_acc` in `toomcook.c` do clear their intermediate buffers with `smaugt_secure_clear`. We assumed the code reflects the intended behaviour and clear these buffers in our port as well. Updating the comment would avoid confusion.

Our Rust port will be published as the `smaug-t` crate under MIT OR Apache-2.0, with your MIT notice retained. Thank you for publishing the reference implementation and the detailed specification.

Best regards,
Heejin Park

## 기록

| 날짜 | 내용 |
|---|---|
| 2026-12-09 | 보냄 (경로: GitHub issue https://github.com/CryptoLabInc/SMAUG-T/issues/1) |
