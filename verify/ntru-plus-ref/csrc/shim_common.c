/* Parameter-independent part: randombytes injection, KAT DRBG wrapper, SHAKE256 entry.
 *
 * kem.c calls randombytes() (void, cannot fail). shim_param.c renames that call to
 * ntrup_ref_randombytes, defined here. It hands out the bytes the test set, in order.
 * Global state: the Rust side holds a lock while it uses it. */

#include "shim.h"
#include <string.h>

#include "fips202/fips202.h"

static const uint8_t *rng_buf;
static size_t rng_len, rng_pos;
static int rng_exhausted;

void ntrup_ref_rng_set(const uint8_t *buf, size_t len) {
    rng_buf = buf;
    rng_len = len;
    rng_pos = 0;
    rng_exhausted = 0;
}

size_t ntrup_ref_rng_used(void) { return rng_pos; }
int ntrup_ref_rng_exhausted(void) { return rng_exhausted; }

void ntrup_ref_randombytes(uint8_t *out, size_t outlen);
void ntrup_ref_randombytes(uint8_t *out, size_t outlen) {
    if (rng_buf == NULL || rng_len - rng_pos < outlen) {
        rng_exhausted = 1;
        memset(out, 0, outlen);
        return;
    }
    memcpy(out, rng_buf + rng_pos, outlen);
    rng_pos += outlen;
}

/* kat/rng.c of the distribution (AES-256 CTR DRBG, no derivation function) */
void randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string,
                      int security_strength);
void randombytes(uint8_t *x, size_t xlen);

void ntrup_ref_kat_init(const uint8_t seed48[48]) {
    unsigned char s[48];
    memcpy(s, seed48, 48);
    randombytes_init(s, NULL, 256);
}

void ntrup_ref_kat_bytes(uint8_t *out, size_t len) { randombytes(out, len); }

void ntrup_ref_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    shake256(out, outlen, in, inlen);
}
