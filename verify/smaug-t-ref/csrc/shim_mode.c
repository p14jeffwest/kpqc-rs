/* 모드별 번역 단위. -DSMAUGT_CONFIG_MODE=... 로 4번 컴파일한다.
 *
 * 원본 .c 파일을 고치지 않고 그대로 #include 해서, static 함수까지 같은 번역 단위에서
 * 감싸 함수 표(smaugt_ref_vt_<mode>)로 내보낸다. fips202.c는 모드와 무관해 한 번만
 * 컴파일한다 (shim_common.c 옆). randombytes.c는 쓰지 않고 shim_common.c의 주입판을 쓴다. */

#include "../csrc/shim.h"

#include "cbd.c"
#include "ciphertext.c"
#include "dg.c"
#include "hash.c"
#include "hwt.c"
#include "indcpa.c"
#include "kem.c"
#include "key.c"
#include "pack.c"
#include "packring.c"
#include "poly.c"
#include "toomcook.c"
#include "verify.c"

#include <string.h>

#define VT_NAME SMAUGT_CONCAT(smaugt_ref_vt_, SMAUGT_CONFIG_MODE_STRING)
#define W(name) SMAUGT_CONCAT(w_, name)

/* hwt_stream, expand_s_forced는 다른 번역 단위(shim_inject_*.c)에 있다. */
int SMAUGT_NAMESPACE(ref_hwt_stream)(int16_t *res, const uint8_t *seed,
                                     const uint8_t *stream, size_t len);
void SMAUGT_NAMESPACE(ref_expand_s_forced)(int16_t *s, const uint8_t *seed,
                                           const uint8_t *fails,
                                           uint32_t *calls);

static void w_load16(uint16_t *out, size_t outlen, const uint8_t *in) {
    load16_littleendian(out, outlen, in);
}
static int w_rej(int16_t *si, const uint16_t *rand) {
    return rej_sample_mod(si, rand);
}
static void w_load64(uint64_t *out, size_t outlen, const uint8_t *in) {
    load64_littleendian(out, outlen, in);
}
static int w_dgp(int16_t *op, const uint8_t *seed) {
    return d_gaussian_poly((poly *)op, seed);
}
static void w_dg(int16_t *op, const uint8_t *seed) {
    d_gaussian((polyvec *)op, seed);
}
static void w_spcbd(int16_t *r, const uint8_t *buf) { sp_cbd((poly *)r, buf); }
static void w_expand_A(int16_t *A, const uint8_t *seed) {
    expand_A((polyvec *)A, seed);
}
static void w_expand_s(int16_t *s, const uint8_t *seed) {
    expand_s((secret_key *)s, seed);
}
static void w_expand_b(int16_t *b, const int16_t *A, const int16_t *s,
                       const uint8_t *e_seed) {
    expand_b((polyvec *)b, (const polyvec *)A, (const polyvec *)s, e_seed);
}
static void w_gen_pub_key(int16_t *A_out, int16_t *b_out,
                          const uint8_t *pk_seed, const int16_t *s,
                          const uint8_t *err_seed) {
    public_key pk;
    memset(&pk, 0, sizeof(pk));
    memcpy(pk.seed, pk_seed, SMAUGT_PKSEED_BYTES);
    gen_pub_key(&pk, (const secret_key *)s, err_seed);
    memcpy(A_out, pk.A, sizeof(pk.A));
    memcpy(b_out, &pk.b, sizeof(pk.b));
}
static void w_expand_r(int16_t *r, const uint8_t *seed) {
    expand_r((polyvec *)r, seed);
}
static void w_round1(int16_t *v) { round1((polyvec *)v); }
static void w_round2(int16_t *p) { round2((poly *)p); }
static void w_c1(int16_t *c1, const int16_t *A, const int16_t *r) {
    computeC1((polyvec *)c1, (const polyvec *)A, (const polyvec *)r);
}
static void w_c2(int16_t *c2, const uint8_t *mu, const int16_t *b,
                 const int16_t *r) {
    computeC2((poly *)c2, mu, (const polyvec *)b, (const polyvec *)r);
}
#if SMAUGT_MODE == SMAUGT_MODET
static uint16_t w_flipabs(uint16_t x) { return flipabs(x); }
static void w_d2_ecd(int16_t *r, const uint8_t *msg) { d2_ecd((poly *)r, msg); }
static void w_d2_dcd(uint8_t *msg, const int16_t *x) {
    d2_dcd(msg, (const poly *)x);
}
#endif
static void w_poly_add(int16_t *r, const int16_t *a, const int16_t *b) {
    poly_add((poly *)r, (const poly *)a, (const poly *)b);
}
static void w_poly_sub(int16_t *r, const int16_t *a, const int16_t *b) {
    poly_sub((poly *)r, (const poly *)a, (const poly *)b);
}
static int16_t w_shl16(int16_t a, uint32_t s) { return shl16(a, s); }
static void w_vvm(int16_t *r, const int16_t *a, const int16_t *b) {
    vec_vec_mult((poly *)r, (const polyvec *)a, (const polyvec *)b);
}
static void w_vvma(int16_t *r, const int16_t *a, const int16_t *b,
                   uint8_t mod) {
    vec_vec_mult_add((poly *)r, (const polyvec *)a, (const polyvec *)b, mod);
}
static void w_mvma(int16_t *r, const int16_t *A, const int16_t *b) {
    matrix_vec_mult_add((polyvec *)r, (const polyvec *)A, (const polyvec *)b);
}
static void w_mvms(int16_t *r, const int16_t *A, const int16_t *b) {
    matrix_vec_mult_sub((polyvec *)r, (const polyvec *)A, (const polyvec *)b);
}
static void w_kara(const uint16_t *a, const uint16_t *b, uint16_t *res) {
    karatsuba_simple(a, b, res);
}
static void w_toom(const uint16_t *a, const uint16_t *b, uint16_t *res) {
    toom_cook_4way(a, b, res);
}
static void w_pma(const int16_t *a, const int16_t *b, int16_t *res) {
    poly_mul_acc(a, b, res);
}
static void w_pack_enck(uint8_t *out, const uint8_t *seed, const int16_t *b) {
    public_key pk;
    memset(&pk, 0, sizeof(pk));
    memcpy(pk.seed, seed, SMAUGT_PKSEED_BYTES);
    memcpy(&pk.b, b, sizeof(pk.b));
    pack_enck(out, &pk);
}
static void w_unpack_enck(uint8_t *seed, int16_t *A, int16_t *b,
                          const uint8_t *in) {
    public_key pk;
    memset(&pk, 0, sizeof(pk));
    unpack_enck(&pk, in);
    memcpy(seed, pk.seed, SMAUGT_PKSEED_BYTES);
    memcpy(A, pk.A, sizeof(pk.A));
    memcpy(b, &pk.b, sizeof(pk.b));
}
static void w_pack_deck(uint8_t *out, const int16_t *s) {
    pack_deck(out, (const secret_key *)s);
}
static void w_unpack_deck(int16_t *s, const uint8_t *in) {
    unpack_deck((secret_key *)s, in);
}
static void w_pack_s(uint8_t *out, const int16_t *s) {
    pack_s_poly(out, (const poly *)s);
}
static void w_unpack_s(int16_t *s, const uint8_t *in) {
    unpack_s_poly((poly *)s, in);
}
static void w_pack_ct(uint8_t *out, const int16_t *c1, const int16_t *c2) {
    ciphertext ct;
    memcpy(&ct.c1, c1, sizeof(ct.c1));
    memcpy(&ct.c2, c2, sizeof(ct.c2));
    pack_ct(out, &ct);
}
static void w_unpack_ct(int16_t *c1, int16_t *c2, const uint8_t *in) {
    ciphertext ct;
    memset(&ct, 0, sizeof(ct));
    unpack_ct(&ct, in);
    memcpy(c1, &ct.c1, sizeof(ct.c1));
    memcpy(c2, &ct.c2, sizeof(ct.c2));
}
#define PK1(fn)                                                                \
    static void W(fn)(uint8_t *out, const int16_t *p) {                        \
        fn(out, (const poly *)p);                                              \
    }
#define UPK1(fn)                                                               \
    static void W(fn)(int16_t *p, const uint8_t *in) { fn((poly *)p, in); }
#define PKV(fn)                                                                \
    static void W(fn)(uint8_t *out, const int16_t *v) {                        \
        fn(out, (const polyvec *)v);                                           \
    }
#define UPKV(fn)                                                               \
    static void W(fn)(int16_t *v, const uint8_t *in) { fn((polyvec *)v, in); }
PK1(pack_ring)
UPK1(unpack_ring)
PK1(pack_ring_p)
UPK1(unpack_ring_p)
PK1(pack_ring_p_prime)
UPK1(unpack_ring_p_prime)
PKV(pack_ring_vec)
UPKV(unpack_ring_vec)
PKV(pack_ring_p_vec)
UPKV(unpack_ring_p_vec)
PKV(pack_ring_mat)
UPKV(unpack_ring_mat)
#define PR2(bits)                                                              \
    static void SMAUGT_CONCAT(w_pack_r2_, bits)(uint8_t * out,                \
                                                const int16_t *p) {            \
        PACK_RING(bits)(out, (const poly *)p);                                 \
    }                                                                          \
    static void SMAUGT_CONCAT(w_unpack_r2_, bits)(int16_t * p,                \
                                                  const uint8_t *in) {         \
        UNPACK_RING(bits)((poly *)p, in);                                      \
    }
PR2(SMAUGT_LOG_Q)
PR2(SMAUGT_LOG_P)
PR2(SMAUGT_LOG_P_PRIME)

static int w_kem_kp_int(uint8_t *pk, uint8_t *sk, uint8_t *d, uint8_t *seed) {
    return crypto_kem_keypair_internal(pk, sk, d, seed);
}
static int w_kem_kp(uint8_t *pk, uint8_t *sk) {
    return crypto_kem_keypair(pk, sk);
}
static int w_kem_enc_int(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                         const uint8_t *mu) {
    return crypto_kem_enc_internal(ct, ss, pk, mu);
}
static int w_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    return crypto_kem_enc(ct, ss, pk);
}
static int w_kem_dec_int(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return crypto_kem_dec_internal(ss, ct, sk);
}
static int w_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return crypto_kem_dec(ss, ct, sk);
}
static void w_hash_g(uint8_t *out, size_t outlen, const uint8_t *in1,
                     size_t l1, const uint8_t *in2, size_t l2) {
    hash_g(out, outlen, in1, l1, in2, l2);
}

const smaugt_ref_vtable VT_NAME = {
    .mode = SMAUGT_MODE,
    .k = SMAUGT_K,
    .log_q = SMAUGT_LOG_Q,
    .log_p = SMAUGT_LOG_P,
    .log_p_prime = SMAUGT_LOG_P_PRIME,
    .hs = SMAUGT_HS,
    .msg_bytes = SMAUGT_MSG_BYTES,
    .cbdseed_bytes = SMAUGT_CBDSEED_BYTES,
    .pk_bytes = SMAUGT_PUBLICKEY_BYTES,
    .kem_sk_bytes = SMAUGT_KEM_SECRETKEY_BYTES,
    .pke_sk_bytes = SMAUGT_PKE_SECRETKEY_BYTES,
    .ct_bytes = SMAUGT_CIPHERTEXT_BYTES,
    .pkpoly_bytes = SMAUGT_PKPOLY_BYTES,
    .ctpoly1_bytes = SMAUGT_CTPOLY1_BYTES,
    .ctpoly2_bytes = SMAUGT_CTPOLY2_BYTES,
    .hwtseed_bytes = SMAUGT_HWTSEEDBYTES,
    .dg_seed_len = SMAUGT_DG_SMAUGT_SEED_LEN,
    .fn_hash_g = w_hash_g,
    .fn_load16_le = w_load16,
    .fn_rej_sample_mod = w_rej,
    .fn_hwt = hwt,
    .fn_hwt_stream = SMAUGT_NAMESPACE(ref_hwt_stream),
    .fn_load64_le = w_load64,
    .fn_d_gaussian_poly = w_dgp,
    .fn_d_gaussian = w_dg,
    .fn_sp_cbd = w_spcbd,
    .fn_expand_A = w_expand_A,
    .fn_expand_s = w_expand_s,
    .fn_expand_s_forced = SMAUGT_NAMESPACE(ref_expand_s_forced),
    .fn_expand_b = w_expand_b,
    .fn_gen_pub_key = w_gen_pub_key,
    .fn_expand_r = w_expand_r,
    .fn_indcpa_keypair = indcpa_keypair,
    .fn_indcpa_enc = indcpa_enc,
    .fn_indcpa_dec = indcpa_dec,
    .fn_round1 = w_round1,
    .fn_round2 = w_round2,
    .fn_compute_c1 = w_c1,
    .fn_compute_c2 = w_c2,
    .fn_kem_keypair_internal = w_kem_kp_int,
    .fn_kem_keypair = w_kem_kp,
    .fn_kem_enc_internal = w_kem_enc_int,
    .fn_kem_enc = w_kem_enc,
    .fn_kem_dec_internal = w_kem_dec_int,
    .fn_kem_dec = w_kem_dec,
    .fn_verify = verify,
    .fn_cmov = cmov,
#if SMAUGT_MODE == SMAUGT_MODET
    .fn_flipabs = w_flipabs,
    .fn_d2_ecd = w_d2_ecd,
    .fn_d2_dcd = w_d2_dcd,
#else
    .fn_flipabs = NULL,
    .fn_d2_ecd = NULL,
    .fn_d2_dcd = NULL,
#endif
    .fn_poly_add = w_poly_add,
    .fn_poly_sub = w_poly_sub,
    .fn_shl16 = w_shl16,
    .fn_vec_vec_mult = w_vvm,
    .fn_vec_vec_mult_add = w_vvma,
    .fn_matrix_vec_mult_add = w_mvma,
    .fn_matrix_vec_mult_sub = w_mvms,
    .fn_karatsuba_simple = w_kara,
    .fn_toom_cook_4way = w_toom,
    .fn_poly_mul_acc = w_pma,
    .fn_pack_enck = w_pack_enck,
    .fn_unpack_enck = w_unpack_enck,
    .fn_pack_deck = w_pack_deck,
    .fn_unpack_deck = w_unpack_deck,
    .fn_pack_s_poly = w_pack_s,
    .fn_unpack_s_poly = w_unpack_s,
    .fn_pack_ct = w_pack_ct,
    .fn_unpack_ct = w_unpack_ct,
    .fn_pack_ring = W(pack_ring),
    .fn_unpack_ring = W(unpack_ring),
    .fn_pack_ring_p = W(pack_ring_p),
    .fn_unpack_ring_p = W(unpack_ring_p),
    .fn_pack_ring_p_prime = W(pack_ring_p_prime),
    .fn_unpack_ring_p_prime = W(unpack_ring_p_prime),
    .fn_pack_ring_vec = W(pack_ring_vec),
    .fn_unpack_ring_vec = W(unpack_ring_vec),
    .fn_pack_ring_p_vec = W(pack_ring_p_vec),
    .fn_unpack_ring_p_vec = W(unpack_ring_p_vec),
    .fn_pack_ring_mat = W(pack_ring_mat),
    .fn_unpack_ring_mat = W(unpack_ring_mat),
    .r2_bits = {SMAUGT_LOG_Q, SMAUGT_LOG_P, SMAUGT_LOG_P_PRIME},
    .fn_pack_r2 = {SMAUGT_CONCAT(w_pack_r2_, SMAUGT_LOG_Q),
                SMAUGT_CONCAT(w_pack_r2_, SMAUGT_LOG_P),
                SMAUGT_CONCAT(w_pack_r2_, SMAUGT_LOG_P_PRIME)},
    .fn_unpack_r2 = {SMAUGT_CONCAT(w_unpack_r2_, SMAUGT_LOG_Q),
                  SMAUGT_CONCAT(w_unpack_r2_, SMAUGT_LOG_P),
                  SMAUGT_CONCAT(w_unpack_r2_, SMAUGT_LOG_P_PRIME)},
};
