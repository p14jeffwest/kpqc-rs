/* KAT 생성기의 AES-256 CTR DRBG (KpqClean_ver2/common/rng.c, 1-분석보고서 3절과 같음).
 * .rsp의 48바이트 seed에서 d, seed, mu를 다시 뽑아 baseline에 적기 위해서만 쓴다.
 * 호출 순서는 PQCgenKAT_kem.c와 같다: d(32), seed(32), mu(MSG_BYTES).
 * DRBG는 호출마다 상태를 갱신하므로 호출을 나눠야 KAT와 같은 값이 나온다. */

#include "rng.h"
#include <stddef.h>
#include <stdint.h>

void smaugt_ref_kat_drbg(const uint8_t seed48[48], uint8_t *out,
                         const size_t *lens, size_t n);
void smaugt_ref_kat_drbg(const uint8_t seed48[48], uint8_t *out,
                         const size_t *lens, size_t n) {
    unsigned char s[48];
    for (int i = 0; i < 48; i++)
        s[i] = seed48[i];
    randombytes_init(s, NULL, 256);
    for (size_t i = 0; i < n; i++) {
        randombytes(out, (unsigned long long)lens[i]);
        out += lens[i];
    }
}
