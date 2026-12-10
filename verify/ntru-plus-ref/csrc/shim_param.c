/* Per-parameter translation unit. Compiled three times with -DNTRUP_P=768|864|1152 and the
 * include path set to Reference_Implementation/NTRU+<P>.
 *
 * The original .c files are #included unchanged. Every external symbol is renamed first so that
 * the three parameter sets can live in one binary. fips202.c is compiled once (shim_common side);
 * randombytes is the injected one in shim_common.c. */

#include "shim.h"

#define NTRUP_CAT2(a, b) a##b
#define NTRUP_CAT(a, b) NTRUP_CAT2(a, b)
#define NTRUP_NS(x) NTRUP_CAT(NTRUP_CAT(ntrup, NTRUP_P), NTRUP_CAT(_, x))

#define poly_tobytes NTRUP_NS(poly_tobytes)
#define poly_frombytes NTRUP_NS(poly_frombytes)
#define poly_cbd1 NTRUP_NS(poly_cbd1)
#define poly_sotp_encode NTRUP_NS(poly_sotp_encode)
#define poly_sotp_decode NTRUP_NS(poly_sotp_decode)
#define poly_ntt NTRUP_NS(poly_ntt)
#define poly_invntt NTRUP_NS(poly_invntt)
#define poly_baseinv NTRUP_NS(poly_baseinv)
#define poly_basemul NTRUP_NS(poly_basemul)
#define poly_add NTRUP_NS(poly_add)
#define poly_sub NTRUP_NS(poly_sub)
#define poly_triple NTRUP_NS(poly_triple)
#define poly_crepmod3 NTRUP_NS(poly_crepmod3)
#define poly_clear NTRUP_NS(poly_clear)
#define hash_f NTRUP_NS(hash_f)
#define hash_g NTRUP_NS(hash_g)
#define hash_h NTRUP_NS(hash_h)
#define crypto_kem_keypair NTRUP_NS(crypto_kem_keypair)
#define crypto_kem_enc NTRUP_NS(crypto_kem_enc)
#define crypto_kem_dec NTRUP_NS(crypto_kem_dec)
#define randombytes ntrup_ref_randombytes

#include "kem.c"
#include "poly.c"
#include "symmetric.c"

#include <stdlib.h>
#include <string.h>

#define VT NTRUP_CAT(ntrup_ref_vt_, NTRUP_P)

static int16_t w_barrett(int16_t a) { return barrett_reduce(a); }
static int16_t w_mont(int32_t a) { return montgomery_reduce(a); }
static int16_t w_fqmul(int16_t a, int16_t b) { return fqmul(a, b); }
static int16_t w_fqinv(int16_t a) { return fqinv(a); }
static int w_baseinv(int16_t *r, const int16_t *a, int16_t zeta) { return baseinv(r, a, zeta); }
static void w_basemul(int16_t *r, const int16_t *a, const int16_t *b, int16_t zeta) {
    basemul(r, a, b, zeta);
}

static void w_tobytes(uint8_t *r, const int16_t *a) { poly_tobytes(r, (const poly *)a); }
static int w_frombytes(int16_t *r, const uint8_t *a) { return poly_frombytes((poly *)r, a); }
static void w_cbd1(int16_t *r, const uint8_t *buf) { poly_cbd1((poly *)r, buf); }
static void w_sotp_encode(int16_t *r, const uint8_t *msg, const uint8_t *buf) {
    poly_sotp_encode((poly *)r, msg, buf);
}
static int w_sotp_decode(uint8_t *msg, const int16_t *a, const uint8_t *buf) {
    return poly_sotp_decode(msg, (const poly *)a, buf);
}
static void w_ntt(int16_t *r) { poly_ntt((poly *)r); }
static void w_invntt(int16_t *r) { poly_invntt((poly *)r); }
static int w_poly_baseinv(int16_t *r, const int16_t *a) {
    return poly_baseinv((poly *)r, (const poly *)a);
}
static void w_poly_basemul(int16_t *r, const int16_t *a, const int16_t *b) {
    poly_basemul((poly *)r, (const poly *)a, (const poly *)b);
}
static void w_add(int16_t *r, const int16_t *a, const int16_t *b) {
    poly_add((poly *)r, (const poly *)a, (const poly *)b);
}
static void w_sub(int16_t *r, const int16_t *a, const int16_t *b) {
    poly_sub((poly *)r, (const poly *)a, (const poly *)b);
}
static void w_triple(int16_t *r) { poly_triple((poly *)r); }
static void w_crepmod3(int16_t *r) { poly_crepmod3((poly *)r); }

static int w_genf(int16_t *f, int16_t *finv, const uint8_t *coins) {
    uint8_t buf[NTRUPLUS_N / 4];
    return genf_derand((poly *)f, (poly *)finv, buf, coins);
}
static int w_geng(int16_t *g, int16_t *ginv, const uint8_t *coins) {
    uint8_t buf[NTRUPLUS_N / 4];
    return geng_derand((poly *)g, (poly *)ginv, buf, coins);
}
static int w_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins) {
    return crypto_kem_enc_derand(ct, ss, pk, coins);
}
static int w_kem_keypair(uint8_t *pk, uint8_t *sk) { return crypto_kem_keypair(pk, sk); }
static int w_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) { return crypto_kem_enc(ct, ss, pk); }
static int w_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { return crypto_kem_dec(ss, ct, sk); }

/* composite: hazmat keypair_derand (2-conversion-design.md section 2) */
static int w_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins_f, const uint8_t *coins_g) {
    uint8_t buf[NTRUPLUS_N / 4];
    poly f, finv, g, ginv;
    if (genf_derand(&f, &finv, buf, coins_f))
        return 1;
    if (geng_derand(&g, &ginv, buf, coins_g))
        return 1;
    crypto_kem_keypair_derand(pk, sk, &f, &finv, &g, &ginv);
    return 0;
}

/* composite: KeyInit seed rule (2-conversion-design.md 2.1) */
static void rederive(uint8_t coins[32]) {
    uint8_t in[33];
    in[0] = 0xFF;
    memcpy(in + 1, coins, 32);
    shake256(coins, 32, in, 33);
}
static void w_keypair_seed(uint8_t *pk, uint8_t *sk, const uint8_t *seed64, uint32_t *nf, uint32_t *ng) {
    uint8_t buf[NTRUPLUS_N / 4], cf[32], cg[32];
    poly f, finv, g, ginv;
    memcpy(cf, seed64, 32);
    memcpy(cg, seed64 + 32, 32);
    *nf = 0;
    while (genf_derand(&f, &finv, buf, cf)) {
        rederive(cf);
        if (++*nf > 10000)
            abort();
    }
    *ng = 0;
    while (geng_derand(&g, &ginv, buf, cg)) {
        rederive(cg);
        if (++*ng > 10000)
            abort();
    }
    crypto_kem_keypair_derand(pk, sk, &f, &finv, &g, &ginv);
}

/* composite: from_expanded_bytes checks (2-conversion-design.md 2.2) */
static int w_dk_from_expanded(uint8_t *pk, const uint8_t *sk) {
    poly f, hinv, h;
    uint8_t fpk[NTRUPLUS_SYMBYTES];
    if (poly_frombytes(&f, sk) || poly_frombytes(&hinv, sk + NTRUPLUS_POLYBYTES))
        return 1;
    if (poly_baseinv(&h, &hinv))
        return 1;
    poly_tobytes(pk, &h);
    hash_f(fpk, pk);
    if (memcmp(fpk, sk + 2 * NTRUPLUS_POLYBYTES, NTRUPLUS_SYMBYTES) != 0)
        return 1;
    return 0;
}

const ntrup_ref_vtable VT = {
    .n = NTRUPLUS_N,
    .q = NTRUPLUS_Q,
    .d = NTRUPLUS_D,
    .polybytes = NTRUPLUS_POLYBYTES,
    .pk_bytes = NTRUPLUS_PUBLICKEYBYTES,
    .sk_bytes = NTRUPLUS_SECRETKEYBYTES,
    .ct_bytes = NTRUPLUS_CIPHERTEXTBYTES,
    .ss_bytes = NTRUPLUS_SSBYTES,
    .fn_hash_f = hash_f,
    .fn_hash_g = hash_g,
    .fn_hash_h = hash_h,
    .fn_barrett_reduce = w_barrett,
    .fn_montgomery_reduce = w_mont,
    .fn_fqmul = w_fqmul,
    .fn_fqinv = w_fqinv,
    .fn_baseinv = w_baseinv,
    .fn_basemul = w_basemul,
    .zetas = zetas,
    .fn_poly_tobytes = w_tobytes,
    .fn_poly_frombytes = w_frombytes,
    .fn_poly_cbd1 = w_cbd1,
    .fn_poly_sotp_encode = w_sotp_encode,
    .fn_poly_sotp_decode = w_sotp_decode,
    .fn_poly_ntt = w_ntt,
    .fn_poly_invntt = w_invntt,
    .fn_poly_baseinv = w_poly_baseinv,
    .fn_poly_basemul = w_poly_basemul,
    .fn_poly_add = w_add,
    .fn_poly_sub = w_sub,
    .fn_poly_triple = w_triple,
    .fn_poly_crepmod3 = w_crepmod3,
    .fn_genf_derand = w_genf,
    .fn_geng_derand = w_geng,
    .fn_enc_derand = w_enc_derand,
    .fn_kem_keypair = w_kem_keypair,
    .fn_kem_enc = w_kem_enc,
    .fn_kem_dec = w_kem_dec,
    .fn_keypair_derand = w_keypair_derand,
    .fn_keypair_seed = w_keypair_seed,
    .fn_dk_from_expanded = w_dk_from_expanded,
};
