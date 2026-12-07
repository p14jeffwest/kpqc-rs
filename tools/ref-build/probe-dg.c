// BUG-SMAUG-002 재현: d_gaussian_poly가 만드는 오차 계수 중 0의 비율을 센다.
// 정상 이산 가우시안이면 0의 비율은 명세의 분포대로(대략 절반 아래)여야 한다.
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "dg.h"

int main(void) {
    long zero_lo = 0, zero_hi = 0, total_lo = 0, total_hi = 0;
    uint8_t seed[SMAUGT_CRYPTO_BYTES + 1];
    for (int t = 0; t < 1000; t++) {
        for (size_t i = 0; i < sizeof seed; i++) seed[i] = (uint8_t)(t * 131 + i * 7 + 1);
        poly p; memset(&p, 0, sizeof p);
        d_gaussian_poly(&p, seed);
        for (int i = 0; i < SMAUGT_N; i++) {
            int z = (p.coeffs[i] == 0);
            if (i < 64) { zero_lo += z; total_lo++; } else { zero_hi += z; total_hi++; }
        }
    }
    printf("zero ratio  coeff[0..64): %.3f   coeff[64..256): %.3f\n",
           (double)zero_lo / total_lo, (double)zero_hi / total_hi);
    return 0;
}
