/* AES-256 CTR DRBG of the KAT generator (KpqClean_ver2/common/rng.c, as in 1-analysis-report section 3).
 * Used only to re-derive d, seed and mu from the 48-byte .rsp seed and write them to the baseline.
 * Call order matches PQCgenKAT_kem.c: d(32), seed(32), mu(MSG_BYTES).
 * The DRBG updates its state on every call, so the calls must be split the same way to match the KAT. */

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
