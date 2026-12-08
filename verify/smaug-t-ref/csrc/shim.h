/* SMAUG-T v1.2.1 참조 코드를 Rust에서 부르기 위한 함수 표.
 *
 * 모드마다 shim_mode.c를 한 번씩 컴파일해 smaugt_ref_vt_<mode> 하나를 만든다.
 * 다항식은 int16_t[256], 다항식 벡터는 int16_t[k*256], 행렬은 int16_t[k*k*256]
 * (C의 poly, polyvec, polyvec[K]와 같은 메모리 배치)로 주고받는다.
 * 원본에서 static인 함수(rej_sample_mod, round1 등)도 같은 번역 단위에서 감싸 내보낸다.
 * 모드에 없는 함수(TiMER 전용 d2 등)는 NULL이다. */
#ifndef SMAUGT_REF_SHIM_H
#define SMAUGT_REF_SHIM_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    /* 파라미터 */
    int32_t mode; /* 0=mode1 1=mode3 2=mode5 3=modet (config.h) */
    int32_t k, log_q, log_p, log_p_prime, hs, msg_bytes, cbdseed_bytes;
    int32_t pk_bytes, kem_sk_bytes, pke_sk_bytes, ct_bytes;
    int32_t pkpoly_bytes, ctpoly1_bytes, ctpoly2_bytes, hwtseed_bytes, dg_seed_len;

    /* hash.c */
    void (*fn_hash_g)(uint8_t *out, size_t outlen, const uint8_t *in1, size_t l1,
                   const uint8_t *in2, size_t l2);
    /* hwt.c */
    void (*fn_load16_le)(uint16_t *out, size_t outlen, const uint8_t *in);
    int (*fn_rej_sample_mod)(int16_t *si, const uint16_t *rand);
    int (*fn_hwt)(int16_t *res, const uint8_t *seed);
    /* hwt에서 SHAKE256 출력(stream)을 주입한 판 (shim_inject_hwt.c) */
    int (*fn_hwt_stream)(int16_t *res, const uint8_t *seed, const uint8_t *stream,
                      size_t stream_len);
    /* dg.c */
    void (*fn_load64_le)(uint64_t *out, size_t outlen, const uint8_t *in);
    int (*fn_d_gaussian_poly)(int16_t *op, const uint8_t *seed33);
    void (*fn_d_gaussian)(int16_t *op, const uint8_t *seed32);
    /* cbd.c */
    void (*fn_sp_cbd)(int16_t *r, const uint8_t *buf);
    /* key.c */
    void (*fn_expand_A)(int16_t *A, const uint8_t *seed);
    void (*fn_expand_s)(int16_t *s, const uint8_t *seed);
    /* hwt 실패를 다항식별로 fails[i]번 강제한 expand_s (shim_inject_s.c).
     * calls에 hwt 호출 횟수를 돌려준다. */
    void (*fn_expand_s_forced)(int16_t *s, const uint8_t *seed,
                            const uint8_t *fails, uint32_t *calls);
    void (*fn_expand_b)(int16_t *b, const int16_t *A, const int16_t *s,
                     const uint8_t *e_seed);
    void (*fn_gen_pub_key)(int16_t *A_out, int16_t *b_out, const uint8_t *pk_seed,
                        const int16_t *s, const uint8_t *err_seed);
    /* indcpa.c */
    void (*fn_expand_r)(int16_t *r, const uint8_t *seed);
    void (*fn_indcpa_keypair)(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    int (*fn_indcpa_enc)(uint8_t *ct, const uint8_t *pk, const uint8_t *mu,
                      const uint8_t *seed /* NULL이면 randombytes */);
    void (*fn_indcpa_dec)(uint8_t *mu, const uint8_t *sk, const uint8_t *ct);
    /* ciphertext.c */
    void (*fn_round1)(int16_t *v);
    void (*fn_round2)(int16_t *p);
    void (*fn_compute_c1)(int16_t *c1, const int16_t *A, const int16_t *r);
    void (*fn_compute_c2)(int16_t *c2, const uint8_t *mu, const int16_t *b,
                       const int16_t *r);
    /* kem.c */
    int (*fn_kem_keypair_internal)(uint8_t *pk, uint8_t *sk, uint8_t *d,
                                uint8_t *seed);
    int (*fn_kem_keypair)(uint8_t *pk, uint8_t *sk);
    int (*fn_kem_enc_internal)(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                            const uint8_t *mu);
    int (*fn_kem_enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*fn_kem_dec_internal)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    int (*fn_kem_dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    /* verify.c (D 등급, 참고용) */
    int (*fn_verify)(const uint8_t *a, const uint8_t *b, size_t len);
    void (*fn_cmov)(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);
    /* poly.c (TiMER 전용 3개는 다른 모드에서 NULL) */
    uint16_t (*fn_flipabs)(uint16_t x);
    void (*fn_d2_ecd)(int16_t *r, const uint8_t *msg);
    void (*fn_d2_dcd)(uint8_t *msg, const int16_t *x);
    void (*fn_poly_add)(int16_t *r, const int16_t *a, const int16_t *b);
    void (*fn_poly_sub)(int16_t *r, const int16_t *a, const int16_t *b);
    int16_t (*fn_shl16)(int16_t a, uint32_t s);
    void (*fn_vec_vec_mult)(int16_t *r, const int16_t *a, const int16_t *b);
    void (*fn_vec_vec_mult_add)(int16_t *r, const int16_t *a, const int16_t *b,
                             uint8_t mod);
    void (*fn_matrix_vec_mult_add)(int16_t *r, const int16_t *A, const int16_t *b);
    void (*fn_matrix_vec_mult_sub)(int16_t *r, const int16_t *A, const int16_t *b);
    /* toomcook.c */
    void (*fn_karatsuba_simple)(const uint16_t *a64, const uint16_t *b64,
                             uint16_t *res127);
    void (*fn_toom_cook_4way)(const uint16_t *a, const uint16_t *b,
                           uint16_t *res512);
    void (*fn_poly_mul_acc)(const int16_t *a, const int16_t *b, int16_t *res);
    /* pack.c */
    void (*fn_pack_enck)(uint8_t *out, const uint8_t *seed, const int16_t *b);
    void (*fn_unpack_enck)(uint8_t *seed, int16_t *A, int16_t *b,
                        const uint8_t *in);
    void (*fn_pack_deck)(uint8_t *out, const int16_t *s);
    void (*fn_unpack_deck)(int16_t *s, const uint8_t *in);
    void (*fn_pack_s_poly)(uint8_t *out, const int16_t *s);
    void (*fn_unpack_s_poly)(int16_t *s, const uint8_t *in);
    void (*fn_pack_ct)(uint8_t *out, const int16_t *c1, const int16_t *c2);
    void (*fn_unpack_ct)(int16_t *c1, int16_t *c2, const uint8_t *in);
    void (*fn_pack_ring)(uint8_t *out, const int16_t *p);
    void (*fn_unpack_ring)(int16_t *p, const uint8_t *in);
    void (*fn_pack_ring_p)(uint8_t *out, const int16_t *p);
    void (*fn_unpack_ring_p)(int16_t *p, const uint8_t *in);
    void (*fn_pack_ring_p_prime)(uint8_t *out, const int16_t *p);
    void (*fn_unpack_ring_p_prime)(int16_t *p, const uint8_t *in);
    void (*fn_pack_ring_vec)(uint8_t *out, const int16_t *v);
    void (*fn_unpack_ring_vec)(int16_t *v, const uint8_t *in);
    void (*fn_pack_ring_p_vec)(uint8_t *out, const int16_t *v);
    void (*fn_unpack_ring_p_vec)(int16_t *v, const uint8_t *in);
    void (*fn_pack_ring_mat)(uint8_t *out, const int16_t *A);
    void (*fn_unpack_ring_mat)(int16_t *A, const uint8_t *in);
    /* packring.c: 이 모드에 컴파일된 pack_R2_<bits> (q, p, p' 순) */
    int32_t r2_bits[3];
    void (*fn_pack_r2[3])(uint8_t *out, const int16_t *p);
    void (*fn_unpack_r2[3])(int16_t *p, const uint8_t *in);
} smaugt_ref_vtable;

/* shim_common.c: randombytes 주입.
 * buf의 바이트를 차례로 내준다. fail_call >= 0이면 그 번째(0부터) 호출이 -1을 돌려준다.
 * 바이트가 모자라면 -1. */
void smaugt_ref_rng_set(const uint8_t *buf, size_t len, int32_t fail_call);
uint32_t smaugt_ref_rng_calls(void);

#endif
