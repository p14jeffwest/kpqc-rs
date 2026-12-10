/* Function table for calling the NTRU+ C reference code (main 0c64867, ADR-0014) from Rust.
 *
 * shim_param.c is compiled once per parameter set and exports ntrup_ref_vt_<n>.
 * The original sources have no symbol namespace, so shim_param.c renames every external
 * symbol with a macro before it #includes the original .c files (the files are not edited).
 * Polynomials are int16_t[n] (same layout as the C `poly`); a block is int16_t[d].
 * Static functions of the original (barrett_reduce, baseinv, genf_derand, ...) are wrapped in
 * the same translation unit. Functions marked "composite" are not in the original: they are
 * built only from original functions to give expected results for rules of our design
 * (3-test-design.md section 3.1). */
#ifndef NTRUP_REF_SHIM_H
#define NTRUP_REF_SHIM_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    /* parameters (params.h) */
    int32_t n, q, d, polybytes, pk_bytes, sk_bytes, ct_bytes, ss_bytes;

    /* symmetric.c */
    void (*fn_hash_f)(uint8_t *out, const uint8_t *in);
    void (*fn_hash_g)(uint8_t *out, const uint8_t *in);
    void (*fn_hash_h)(uint8_t *out, const uint8_t *in);

    /* poly.c, static scalar and block functions */
    int16_t (*fn_barrett_reduce)(int16_t a);
    int16_t (*fn_montgomery_reduce)(int32_t a);
    int16_t (*fn_fqmul)(int16_t a, int16_t b);
    int16_t (*fn_fqinv)(int16_t a);
    int (*fn_baseinv)(int16_t *r, const int16_t *a, int16_t zeta);
    void (*fn_basemul)(int16_t *r, const int16_t *a, const int16_t *b, int16_t zeta);
    const int16_t *zetas; /* n/d entries */

    /* poly.c, external */
    void (*fn_poly_tobytes)(uint8_t *r, const int16_t *a);
    int (*fn_poly_frombytes)(int16_t *r, const uint8_t *a);
    void (*fn_poly_cbd1)(int16_t *r, const uint8_t *buf);
    void (*fn_poly_sotp_encode)(int16_t *r, const uint8_t *msg, const uint8_t *buf);
    int (*fn_poly_sotp_decode)(uint8_t *msg, const int16_t *a, const uint8_t *buf);
    void (*fn_poly_ntt)(int16_t *r);
    void (*fn_poly_invntt)(int16_t *r);
    int (*fn_poly_baseinv)(int16_t *r, const int16_t *a);
    void (*fn_poly_basemul)(int16_t *r, const int16_t *a, const int16_t *b);
    void (*fn_poly_add)(int16_t *r, const int16_t *a, const int16_t *b);
    void (*fn_poly_sub)(int16_t *r, const int16_t *a, const int16_t *b);
    void (*fn_poly_triple)(int16_t *r);
    void (*fn_poly_crepmod3)(int16_t *r);

    /* kem.c, static */
    int (*fn_genf_derand)(int16_t *f, int16_t *finv, const uint8_t *coins);
    int (*fn_geng_derand)(int16_t *g, int16_t *ginv, const uint8_t *coins);
    int (*fn_enc_derand)(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);

    /* kem.c, external (crypto_kem_keypair and crypto_kem_enc draw from the injected randombytes) */
    int (*fn_kem_keypair)(uint8_t *pk, uint8_t *sk);
    int (*fn_kem_enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*fn_kem_dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

    /* composites */
    /* genf_derand(coins_f), geng_derand(coins_g), crypto_kem_keypair_derand. 1 if f or g is not invertible. */
    int (*fn_keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *coins_f, const uint8_t *coins_g);
    /* KeyInit rule (2-conversion-design.md 2.1, ADR-0016 D-2): replace a non-invertible half
     * with SHAKE256(0xFF || coins)[0..32] until invertible. Writes the re-derivation counts. */
    void (*fn_keypair_seed)(uint8_t *pk, uint8_t *sk, const uint8_t *seed64, uint32_t *nf, uint32_t *ng);
    /* from_expanded_bytes checks (2-conversion-design.md 2.2): canonical f and hinv, hinv invertible,
     * F(Encode(h)) == stored F(pk). Returns 0 and writes pk = Encode(h) on success, 1 otherwise. */
    int (*fn_dk_from_expanded)(uint8_t *pk, const uint8_t *sk);
} ntrup_ref_vtable;

/* shim_common.c: randombytes injection. Hands out buf in order. If the bytes run out, it
 * writes zeros and sets the exhausted flag (a generator bug: the caller checks it). */
void ntrup_ref_rng_set(const uint8_t *buf, size_t len);
size_t ntrup_ref_rng_used(void);
int ntrup_ref_rng_exhausted(void);

/* KAT DRBG (kat/rng.c of the distribution): one call to randombytes per request. */
void ntrup_ref_kat_init(const uint8_t seed48[48]);
void ntrup_ref_kat_bytes(uint8_t *out, size_t len);

/* fips202.c (compiled once) */
void ntrup_ref_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#endif
