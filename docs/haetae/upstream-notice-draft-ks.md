# Upstream Notice Draft: HAETAE KS Draft (BUG-HAETAE-005)

- 작성: 2026-12-26 (HAETAE 창). 게시는 Jeff
- 근거: Jeff 결정 (2026-12-26, 메인 창). BUG-HAETAE-005는 알리고, BUG-HAETAE-004는 알리지 않는다
- 대상: KS 표준 초안 "Version 1.2.0 Preview"와 참조 코드 1.2.1 사이의 불일치 여덟 곳
- 위험: 낮다. 문서와 구현의 불일치다. 참조 코드와 KAT에는 문제가 없다. 보안 문제로 쓰지 않는다
- 진행 중인 작업(이 저장소, 구현 계획)과 이메일 주소는 적지 않는다 (ADR-0004)
- 게시한 날짜, 링크, 회신은 맨 아래 "기록"에 적는다

## 1. 어디에 올리나

**권장: CryptoLabInc/HAETAE에 새 이슈를 열고, 본문 끝에 #1을 링크한다.**

- #1(2026-12-13)은 열려 있고 댓글이 없다 (2026-12-26 확인). 주제는 명세 261204와 코드의 차이다. 이번 것은 다른 문서(KS 초안)이고 항목이 여덟 개라서, 댓글로 붙이면 #1의 두 항목이 묻힌다.
- 저장소의 마지막 푸시는 2026-02-05이고, 이슈에는 아직 회신이 없다. 회신이 없으면 공식 사이트 아래의 연락처(이메일)로 이슈 링크를 보내는 방법이 있다. 주소는 사이트에 있으니 여기에 적지 않는다.

## 2. KS 초안의 출처와 배포 조건

- 공식 사이트 kpqc.cryptolab.co.kr/haetae의 "Standards (Version 1.2.0 Preview)" 항목에서 "[standard]" 링크로 공개된다. 링크는 Google Docs다. 받은 사본은 `reference/haetae/downloads/HAETAE-standard-1.2.0-preview.docx`(2026-08-31 배포 표기)다.
- 사이트와 문서 어디에도 저작권, 라이선스, 기밀, 의견 수렴 조건이 적혀 있지 않다 (2026-12-26 확인). 연락 경로는 사이트 아래의 이메일 하나뿐이다.
- #1에서 이미 이 초안의 알고리즘 52를 공개적으로 인용했다.
- 판단: 공개 링크로 배포되는 문서라서, 알고리즘 번호와 짧은 표기를 공개 이슈에서 언급해도 된다. 다만 배포 조건이 명시되지 않았으므로 원문을 길게 옮기지 않는다. 본문은 알고리즘 번호와 필요한 기호만 쓴다. Jeff가 공개 이슈가 부담스러우면 같은 본문을 사이트의 이메일로 보낸다.

## 3. 항목별 판정 (재대조, 2026-12-26)

모두 **확실**하다. KS 원문(docx에서 뽑은 텍스트), C 1.2.1, C 1.2.0, 명세 261204를 처음부터 다시 대조했다. C 1.2.0도 여덟 곳 모두 1.2.1과 같다. 쪽 번호는 docx 목차의 쪽이다.

실행 확인: C 1.2.1을 복사해 항목마다 KS 문자 그대로 바꾼 변형을 만들었다 (WSL gcc 15.2 -O2, 모드마다 키 300개, 키·메시지·rnd는 고정 시드). 산출물은 `reference/build/haetae-1.2.1/ks-literal/`에 있다. a와 c는 Python으로 확인했다.

| 번호 | KS 위치 | C 1.2.1 | 명세 261204 | KS 문자 그대로의 결과 | 확인 |
|---|---|---|---|---|---|
| a | 5.4절(7쪽) 알고리즘 2 NTT: `k ← 0`, `zeta ← zetas[k]` 다음 `k ← k+1`. 부속서 B 표 B-1은 `zetas[0] = 0` | `ntt.c:58` `zeta = zetas[++k]` | NTT의 정의만 있고 배열 순서는 없음 | 첫 층의 영이 0이라 위쪽 128개 계수가 버려진다. 변환이 단사가 아니다 | Python: a와 a+7x^200의 NTT가 같음 (C는 다름) |
| b | 8.1.4절(20쪽) 알고리즘 18 입력 `B^{288k+32}`. 8.3.2절(28쪽) 알고리즘 35는 모드 2·3에서 `B^{256k}`. 9.2.2절 알고리즘 55는 둘을 이어 붙임 | `packing.c:552`, `params.h:125`: 다항식마다 288바이트 칸(상위 비트 256 + 0 32), 그 뒤에 lsb | 해시 입력의 바이트 배치는 정하지 않음 | 모드 2·3에서 챌린지가 C와 다르다. 초안 안에서도 길이가 어긋남 | 모드 2·3 서명 300/300을 C 검증이 거부. 모드 5는 영향 없음 |
| c | 8.3.1절(23쪽) 알고리즘 26 UnpackSK: `s2[i] ← UnpackPoly2Eta(z[i·sizeS1:(i+1)·sizeS1])`. sizeS1 = 64, UnpackPoly2Eta 입력은 `B^96` | `unpack_sk`, `params.h:119` POLY2ETA 96바이트 | 비밀키 바이트 배치는 정하지 않음 | 모드 2·3에서 s2를 잘못된 바이트에서 읽는다 | KAT 비밀키: 둘째 이후 다항식 300/300이 다른 바이트 |
| d | 8.2.1절(22쪽) 알고리즘 21 LowBits는 [−α/2, α/2). 알고리즘 27은 `IntToBytes`(음이 아닌 정수용), 알고리즘 28은 `BytesToInt`(음이 아닌 결과)로 되읽고 부호를 되돌리지 않음. 알고리즘 56은 `256·hb + lb` | `poly.c:392` `(int8_t)buf[i]` | 그림 15 4행 `HighBits·256 + LowBits`. 바이트 부호화는 정하지 않음 | 음수 하위 비트가 256 커져 z1이 틀린다 | 맞는 서명 300/300 거부 (세 모드) |
| e | 9.2.3절(43쪽) 알고리즘 56: `t ← w1′·αh − w′ mod 2q`. 4절의 `mod`는 {0, …, n−1} | `sign.c:557` `polyveck_reduce2q`(중심 대표) 뒤 `div2` | 그림 15 9행 `mod± 2q` | z2가 [0, q)에 놓여 노름 검사에 걸린다 | 맞는 서명 300/300 거부 (세 모드) |
| f | 9.2.2절(42쪽) 알고리즘 55: `σ ← PackSIG(...)`, `return σ`. 알고리즘 27은 ⊥를 낼 수 있음 | `sign.c:355–357` 실패하면 `goto reject` | 그림 14 6행 `while σ = ⊥` (다시 시도) | PackSIG가 실패하면 서명이 실패한다 | PackSIG 실패: 모드 2, 3, 5에서 300개 중 2, 0, 1번. 그만큼 서명 실패 |
| g | 8.1.3절(16쪽) 알고리즘 15: `if len(arr) = l−1 or noLast ≠ 0 then dummy ← r else sample ← r`, 수락되면 `samples ‖ sample` | `sampler.c:502` `dont_write_last && coefcnt == len − 1` | 그림 16 3–8행 (n+1개 뽑고 마지막을 버림) | n+1개를 뽑는 두 다항식(noLast = l mod n = 1)에서 모든 후보가 dummy로 가서, 값이 정해지지 않은 sample이 이어 붙는다. 나머지 다항식(noLast = 0)에서도 마지막 후보가 버려지고 앞 표본이 한 번 더 붙는다 | 서명 300/300이 C와 다름 (세 모드). 검증은 통과 |
| h | 8.1.3절(16쪽) 알고리즘 13은 한 비트 b를 내고, 알고리즘 55는 그 비트를 부호 `(−1)^b′`와 둘째 거부 `∧ b′ = 0`에 함께 씀 | `sign.c:306–307` 부호에 `b & 1`, `sign.c:330` 거부에 `b & 2` | 그림 16 17행 "두 최하위 비트 (b, b′)" | 부호와 거부가 같은 비트에 묶인다 | 서명의 45~55%가 C와 다름. 검증은 통과 |

빼는 것: "역NTT 알고리즘이 없어 Montgomery 배율이 정해지지 않는다"는 불일치가 아니라 빠진 내용이고, 5.4절 본문이 배율을 언급하므로 확실하지 않다. 본문에서는 질문 하나로만 남긴다.

해석 주의:
- g의 "이전 값"은 KS의 `sample` 변수가 처음에 정해지지 않아서, 실행 확인에서는 0에서 시작해 마지막으로 쓴 값을 썼다. 어떻게 해석해도 C와 다르다는 결론은 같다.
- h의 b′가 바이트의 어느 비트인지는 KS의 BitRev 표기에 따라 다르게 읽힌다. 같은 비트를 두 곳에 쓴다는 점은 해석과 상관없다.
- h는 부록 D.3의 항목과 가깝다. D.3은 "b′ = 1이면 다시 시작, 1.2.0 문서는 b′ = 0으로 적었다"고 값만 고친다. 한 비트를 두 곳에 쓰는 문제는 D.3에 없다. 이미 아는 내용이라는 회신을 피하려고 본문에 이 점을 적었다.
- g, h는 서명 분포가 명세와 달라진다. 그 영향은 분석하지 않았다. 본문에는 "분석하지 않았다"고만 쓰고 보안 주장은 하지 않는다.

## 4. 본문 (영어)

제목:

```
Korean standard draft (Version 1.2.0 Preview): eight places that differ from the reference implementation
```

본문:

```markdown
Dear HAETAE team,

Following #1, we also compared the Korean standard draft linked from your homepage ("Standards (Version 1.2.0 Preview)") with the reference implementation. This is a documentation issue, not a security issue: the reference code and the official KAT are not affected. We report it because an implementer who follows the draft literally would produce output that differs from the code.

We left out the changes listed in Appendix D.3 of specification 261204, since the draft describes version 1.2.0. The eight places below are not covered by D.3 (item h is close to one of its entries, see the table), and versions 1.2.0 and 1.2.1 of the code agree with each other on all of them. File and line numbers refer to `HAETAE-1.2.1.zip`.

| # | Draft | Reference code | Effect of following the draft literally |
|---|---|---|---|
| a | Algorithm 2 (NTT) starts with `zetas[k]` at `k = 0`, and Table B-1 has `zetas[0] = 0` | `src/ntt.c:58` uses `zetas[++k]`, so the first twiddle is `zetas[1]` | The first layer multiplies by 0 and drops the upper half; the transform is not invertible |
| b | Algorithm 18 takes `288k + 32` bytes, but Algorithm 35 outputs `256k` bytes in modes 2 and 3, and Algorithm 55 concatenates the two | `src/packing.c:552` and `include/params.h:125` use a 288-byte slot per polynomial (256 bytes of high bits, then 32 zero bytes), followed by the LSB bytes | Different challenge in modes 2 and 3 |
| c | Algorithm 26 (UnpackSK) slices `s2` with `sizeS1` (64 bytes), while UnpackPoly2Eta takes 96 bytes | `HAETAE_POLY2ETA_PACKEDBYTES` = 96 in modes 2 and 3 | `s2` is read from the wrong bytes in modes 2 and 3 |
| d | Algorithm 21 returns LowBits in `[-α/2, α/2)`, but Algorithms 27 and 28 write and read it with IntToBytes/BytesToInt, which are defined for non-negative integers, and the sign is not restored before `256·hb + lb` in Algorithm 56 | `src/poly.c:392` reads the byte back as `int8_t` | Negative low bits come back 256 too large; valid signatures are rejected |
| e | Algorithm 56 computes `t ← w1'·α_h − w' mod 2q`, and Section 4 defines `mod` as the non-negative residue | `src/sign.c:557` uses the centred representative (`polyveck_reduce2q`) before halving; Figure 15, line 9 of specification 261204 says `mod± 2q` | Valid signatures are rejected |
| f | Algorithm 55 returns the result of PackSIG, which can be ⊥ | `src/sign.c:355–357` restarts (`goto reject`); Figure 14, line 6 loops `while σ = ⊥` | Signing fails instead of retrying |
| g | Algorithm 15 uses "`len(arr) = l−1` **or** `noLast ≠ 0`" to choose the dummy slot | `src/sampler.c:502` uses `dont_write_last && coefcnt == len - 1` | In the two polynomials that draw `n + 1` samples, every candidate goes to the dummy slot, so `sample` is appended without having been assigned. In the others, the last candidate is dropped and the previous sample is appended again |
| h | Algorithm 13 returns one bit `b'`, which Algorithm 55 uses both for the sign `(−1)^b'` and for the second rejection test | Two bits: `b & 1` for the sign (`src/sign.c:306–307`) and `b & 2` for the rejection (`src/sign.c:330`), as in Figure 16, line 17 | The sign and the rejection decision depend on the same bit. D.3 already corrects the value that triggers a restart (`b' = 1`, not `b' = 0`), but not the use of one bit for both |

We checked the effect by changing a copy of the reference code at each place to follow the draft (300 key pairs per mode, fixed seeds):

- b: in modes 2 and 3, all signatures were rejected by the unmodified verification. Mode 5 is not affected.
- d and e: all valid signatures were rejected, in all three modes.
- f: PackSIG failed in 2, 0 and 1 of the 300 signatures in modes 2, 3 and 5; each of these became a signing failure.
- g and h: the signatures differ from those of the reference code (all of them for g, where we used the last assigned value of `sample`; about half for h), but they still verify. We have not analysed what these two changes would mean for the distribution of signatures.
- a and c were checked separately: with the draft's Algorithm 2, two inputs that differ only in coefficient 200 give the same output; with the draft's Algorithm 26, every `s2` polynomial after the first is read from different bytes than in the reference code.

One question: the draft does not give an inverse NTT algorithm. Section 5.4 mentions a Montgomery factor in the output of iNTT. Could the next version state the algorithm and the factor, as `invntt_tomont` in `src/ntt.c` does?

If a version of the draft for 1.2.1 is planned, we hope this list helps. We are happy to give more detail on any item.

Best regards,
Heejin Park
```

### Jeff가 올리는 방법

1. github.com/CryptoLabInc/HAETAE/issues/new 에서 위 제목과 본문으로 새 이슈를 연다.
2. 올린 뒤 링크를 이 창에 알려 주면, 아래 "기록", BUG-HAETAE-005, 1단계 보고서 10절을 고친다.
3. 회신이 없고 이메일로도 알리려면, 같은 본문에 이슈 링크를 붙여 사이트 아래의 연락처로 보낸다.

## 기록

| 받는 곳 | 게시일 | 링크 | 회신 |
|---|---|---|---|
| CryptoLabInc/HAETAE (005) | 2026-12-26 | https://github.com/CryptoLabInc/HAETAE/issues/2 | 없음 (2026-12-26 기준) |
