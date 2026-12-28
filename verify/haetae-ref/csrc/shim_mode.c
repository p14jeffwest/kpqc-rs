/* HAETAE C reference code 1.2.1 (ADR-0019) behind one entry point per mode:
 *
 *   int haetae_ref_call_<mode>[w32](const char *name, in, inlen, out, cap, *outlen)
 *
 * The original .c files are #included unchanged, so static functions can be called too. The
 * library has its own symbol prefix per mode (HAETAE_NAMESPACE). Inputs and outputs are in the
 * canonical byte form of verify/haetae-tests/src/codec.rs (little endian, no padding).
 *
 * Input domains: a function whose C code has undefined behaviour for some inputs refuses them
 * with SHIM_BAD_INPUT (3-test-design.md section 5.1, ADR-0023 D-1), so C is never the expected
 * result for such an input.
 *
 * Hooks: sign.c calls a few functions through hk_* wrappers below. They call the original
 * function; on request they also record values (norms, singular values, attempts) or replace one
 * value, so that the comparison under test is the one compiled from sign.c or polyfix.c itself,
 * not a copy.
 *
 * Functions marked "composite" are not in the original. They apply the rules of our own API
 * (2-conversion-design.md 2.2, 2.4) and are built from original functions only. */

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* every original header first, so that the hooks can redefine names before sign.c */
#include "api.h"
#include "ct.h"
#include "decompose.h"
#include "encoding.h"
#include "fft.h"
#include "fips202.h"
#include "fixpoint.h"
#include "ntt.h"
#include "packing.h"
#include "params.h"
#include "poly.h"
#include "polyfix.h"
#include "polymat.h"
#include "polyvec.h"
#include "randombytes.h"
#include "rans_byte.h"
#include "reduce.h"
#include "sampler.h"
#include "secure_clear.h"
#include "symmetric.h"

#include "fips202.c"
#include "symmetric-shake.c"
#include "reduce.c"
#include "ntt.c"
#include "fft.c"
#include "fixpoint.c"
#include "decompose.c"
#include "sampler.c"
#include "poly.c"
#include "polyvec.c"
#include "polymat.c"
#include "encoding.c"
#include "packing.c"
#include "polyfix.c"

#define N HAETAE_N
#define K HAETAE_K
#define L HAETAE_L
#define M HAETAE_M
#define SEEDB HAETAE_SEEDBYTES
#define CRHB HAETAE_CRHBYTES
#define PKB HAETAE_CRYPTO_PUBLICKEYBYTES
#define SKB HAETAE_CRYPTO_SECRETKEYBYTES
#define SIGB HAETAE_CRYPTO_BYTES
#define TOP (N / HAETAE_TAU + 1)

/* ---------------------------------------------------------------- injected randombytes */

static _Thread_local const uint8_t *rng_buf;
static _Thread_local size_t rng_len, rng_pos;
static _Thread_local int rng_calls;

/* same type as the original; fails (-1) when the test's bytes run out */
static int shim_randombytes(uint8_t *out, size_t outlen) {
  rng_calls++;
  if (rng_len - rng_pos < outlen)
    return -1;
  memcpy(out, rng_buf + rng_pos, outlen);
  rng_pos += outlen;
  return 0;
}
static void rng_set(const uint8_t *b, size_t n) {
  rng_buf = b;
  rng_len = n;
  rng_pos = 0;
  rng_calls = 0;
}

/* ---------------------------------------------------------------- hooks into sign.c */

#define MAX_REC 256
static _Thread_local struct {
  /* recorded */
  uint32_t attempts;    /* hyperball samples drawn by the signing loop */
  uint32_t balls;       /* hyperball candidates inside them (norm rejections included) */
  uint32_t pack_calls;  /* pack_sig calls, i.e. attempts that passed both norm tests */
  uint32_t sq_calls;    /* polyfixveclk_sqnorm2 calls since the last hyperball sample */
  uint8_t reason[1 << 14]; /* per attempt: 1 = norm(z), 2 = norm(2z-y), 4 = pack_sig failed */
  uint8_t cur_b;
  uint64_t cur_n1;
  uint32_t nsv;
  int64_t sv[MAX_REC];
  uint32_t sv_total;
  int tie_differs;      /* bit 1: a candidate has a tie, bit 0: its decision depends on the rule */
  uint64_t vnorm;       /* squared norm in verification */
  uint32_t mu_seen;
  /* injected */
  int inj_norms;        /* replace the two norms and b of the first attempt */
  uint64_t inj_n1, inj_n2;
  uint8_t inj_b;
  const uint8_t *inj_mu;
  int inj_vnorm;        /* verification: replace the norm by inj_v (split as 0 + inj_v) */
  uint64_t inj_v;
} hk;

static void hk_reset(void) { memset(&hk, 0, sizeof hk); }

static uint16_t hk_sample_hyperball(polyfixvecl *y1, polyfixveck *y2, uint8_t *b,
                                    const uint8_t *seed, const uint16_t nonce) {
  uint16_t r = polyfixveclk_sample_hyperball(y1, y2, b, seed, nonce);
  if (hk.inj_norms && hk.attempts == 0)
    *b = hk.inj_b;
  hk.balls += ((uint16_t)(r - nonce) - 1) / (K + L);
  hk.attempts++;
  hk.sq_calls = 0;
  hk.cur_b = *b;
  return r;
}

static uint64_t hk_sqnorm2(const polyfixvecl *a, const polyfixveck *b) {
  uint64_t n = polyfixveclk_sqnorm2(a, b);
  uint32_t i = (hk.attempts - 1) & ((1 << 14) - 1);
  if (hk.inj_norms && hk.attempts == 1)
    n = hk.sq_calls == 0 ? hk.inj_n1 : hk.inj_n2;
  /* the reasons are recorded only, for the labels of the vectors */
  if (hk.sq_calls++ == 0)
    hk.reason[i] = n > (uint64_t)HAETAE_B1SQ * HAETAE_LN * HAETAE_LN;
  else if (n <= (uint64_t)HAETAE_B0SQ * HAETAE_LN * HAETAE_LN && (hk.cur_b & 2))
    hk.reason[i] |= 2;
  return n;
}

static int hk_pack_sig(uint8_t *sig, const poly *c, const polyvecl *lb, const polyvecl *hb,
                       const polyveck *h) {
  int r = pack_sig(sig, c, lb, hb, h);
  hk.pack_calls++;
  if (r)
    hk.reason[(hk.attempts - 1) & ((1 << 14) - 1)] |= 4;
  return r;
}

/* the singular value with the tie rule of 1.2.0 (every minimal entry gets N mod TAU), to find
 * keys whose acceptance depends on the rule (BUG-HAETAE-003 d). Not an expected result. */
static int64_t sv_old_tie(const polyvecm *s1, const polyveck *s2, int *ties) {
  complex_fp32_16 in[FFT_N];
  int64_t sum[N] = {0};
  int32_t res = 0;
  for (int i = 0; i < M + K; i++) {
    fft_init_and_bitrev(in, i < M ? &s1->vec[i] : &s2->vec[i - M]);
    fft(in);
    for (int j = 0; j < N; j++)
      sum[j] += sqabs64(in[j]);
  }
  for (int j = 0; j < N; j++)
    if (sum[j] > SV_SAT)
      sum[j] = SV_SAT;
  for (int i = 0; i < TOP; i++) /* selection sort of the TOP largest */
    for (int j = i + 1; j < N; j++)
      if (sum[j] > sum[i]) {
        int64_t t = sum[i];
        sum[i] = sum[j];
        sum[j] = t;
      }
  *ties = 0;
  for (int i = 0; i < TOP; i++) {
    int mn = sum[i] == sum[TOP - 1];
    *ties += mn;
    res += (int32_t)((sum[i] + 0x10200) >> 10) * (mn ? N % HAETAE_TAU : HAETAE_TAU);
  }
  return (res + (1 << 5)) >> 6;
}

static _Thread_local int hk_want_old_tie;
static int64_t hk_sv(const polyvecm *s1, const polyveck *s2) {
  int64_t v = polyvecmk_sk_singular_value(s1, s2);
  if (hk.nsv < MAX_REC)
    hk.sv[hk.nsv++] = v;
  hk.sv_total++;
  if (hk_want_old_tie) {
    int64_t bound = (int64_t)(HAETAE_GAMMA * HAETAE_GAMMA * HAETAE_N) - HAETAE_SV_MARGIN;
    int ties;
    int64_t o = sv_old_tie(s1, s2, &ties);
    if (ties > 1)
      hk.tie_differs |= (o > bound) != (v > bound) ? 3 : 2;
  }
  return v;
}

static void hk_squeeze(uint8_t *out, size_t outlen, keccak_state *st) {
  shake256_squeeze(out, outlen, st);
  if (hk.inj_mu && hk.mu_seen++ == 0) /* the first squeeze of signing gives mu */
    memcpy(out, hk.inj_mu, CRHB);
}

static uint64_t hk_vnorm_l(const polyvecl *a) {
  uint64_t n = polyvecl_sqnorm2(a);
  hk.vnorm = n;
  return hk.inj_vnorm ? 0 : n;
}
static uint64_t hk_vnorm_k(const polyveck *b) {
  uint64_t n = polyveck_sqnorm2(b);
  hk.vnorm += n;
  return hk.inj_vnorm ? hk.inj_v : n;
}

#undef polyfixveclk_sample_hyperball
#define polyfixveclk_sample_hyperball hk_sample_hyperball
#undef polyfixveclk_sqnorm2
#define polyfixveclk_sqnorm2 hk_sqnorm2
#undef pack_sig
#define pack_sig hk_pack_sig
#undef polyvecmk_sk_singular_value
#define polyvecmk_sk_singular_value hk_sv
#undef xof256_squeeze
#define xof256_squeeze(OUT, OUT_LEN, STATE) hk_squeeze(OUT, OUT_LEN, STATE)
#undef polyvecl_sqnorm2
#define polyvecl_sqnorm2 hk_vnorm_l
#undef polyveck_sqnorm2
#define polyveck_sqnorm2 hk_vnorm_k
#undef randombytes
#define randombytes shim_randombytes

#include "sign.c"

#undef polyfixveclk_sample_hyperball
#define polyfixveclk_sample_hyperball HAETAE_NAMESPACE(polyfixveclk_sample_hyperball)
#undef polyfixveclk_sqnorm2
#define polyfixveclk_sqnorm2 HAETAE_NAMESPACE(polyfixveclk_sqnorm2)
#undef pack_sig
#define pack_sig HAETAE_NAMESPACE(pack_sig)
#undef polyvecmk_sk_singular_value
#define polyvecmk_sk_singular_value HAETAE_NAMESPACE(polyvecmk_sk_singular_value)
#undef polyvecl_sqnorm2
#define polyvecl_sqnorm2 HAETAE_NAMESPACE(polyvecl_sqnorm2)
#undef polyveck_sqnorm2
#define polyveck_sqnorm2 HAETAE_NAMESPACE(polyveck_sqnorm2)

/* ---------------------------------------------------------------- second copy of polyfix.c
 *
 * polyfixveclk_sample_hyperball compares the norm inline. In this copy the coefficients of the
 * first candidate come from the test, so the comparison compiled from polyfix.c decides about a
 * norm of our choice. Same source, other symbol prefix. */

static _Thread_local const int32_t *ball_coeffs; /* (K+L)*N values for the first candidate */
static _Thread_local uint32_t ball_pos;

static int32_t ball_mul_rnd13(const fp96_76 *x, const fp96_76 *y, const uint8_t sign) {
  uint32_t i = ball_pos++;
  if (i < (K + L) * N)
    return ball_coeffs[i];
  (void)x, (void)y, (void)sign;
  return 0; /* the second candidate has norm 0: accepted */
}
static void ball_gauss_N(fp96_76 *r, uint8_t *signs, fp96_76 *sqsum, const uint8_t *seed,
                         uint16_t nonce, size_t len) {
  (void)seed, (void)nonce;
  memset(r, 0, N * sizeof *r);
  memset(signs, 0, N / 8);
  sqsum->limb48[1] += (uint64_t)len << 28;
}

#undef HAETAE_CONFIG_NAMESPACE_PREFIX_MODE
#define HAETAE_CONFIG_NAMESPACE_PREFIX_MODE ball_
#undef fixpoint_mul_rnd13
#define fixpoint_mul_rnd13 ball_mul_rnd13
#undef sample_gauss_N
#define sample_gauss_N ball_gauss_N
#undef fixpoint_newton_invsqrt_scaled
static void ball_invsqrt(fp96_76 *w, const fp96_76 *x) { *w = *x; }
#define fixpoint_newton_invsqrt_scaled ball_invsqrt
#undef shake256
static void ball_shake256(uint8_t *o, size_t ol, const uint8_t *i, size_t il) {
  (void)i, (void)il;
  memset(o, 0, ol);
}
#define shake256 ball_shake256
#define polyfixfix_sub ball_polyfixfix_sub
#define fix_round ball_fix_round
/* static linkage for the copy: declare its functions static before the definitions */
static void ball_polyfix_add(polyfix *c, const polyfix *a, const poly *b);
static void ball_polyfix_round(poly *a, const polyfix *b);
static void ball_polyfixveck_add(polyfixveck *w, const polyfixveck *u, const polyveck *v);
static void ball_polyfixfixveck_sub(polyfixveck *w, const polyfixveck *u, const polyfixveck *v);
static void ball_polyfixveck_double(polyfixveck *b, const polyfixveck *a);
static void ball_polyfixveck_round(polyveck *a, const polyfixveck *b);
static void ball_polyfixvecl_add(polyfixvecl *w, const polyfixvecl *u, const polyvecl *v);
static void ball_polyfixfixvecl_sub(polyfixvecl *w, const polyfixvecl *u, const polyfixvecl *v);
static void ball_polyfixvecl_double(polyfixvecl *b, const polyfixvecl *a);
static void ball_polyfixvecl_round(polyvecl *a, const polyfixvecl *b);
static uint64_t ball_polyfixveclk_sqnorm2(const polyfixvecl *a, const polyfixveck *b);
static uint16_t ball_polyfixveclk_sample_hyperball(polyfixvecl *y1, polyfixveck *y2, uint8_t *b,
                                                   const uint8_t seed[CRHB], const uint16_t nonce);
#include "polyfix.c"
#undef polyfixfix_sub
#undef fix_round
#undef shake256
#undef fixpoint_newton_invsqrt_scaled
#undef sample_gauss_N
#undef fixpoint_mul_rnd13
#undef HAETAE_CONFIG_NAMESPACE_PREFIX_MODE
#define HAETAE_CONFIG_NAMESPACE_PREFIX_MODE                                                        \
  HAETAE_CONCAT(HAETAE_ADD_MODE(HAETAE_CONFIG_NAMESPACE_PREFIX), _)
#define shake256 HAETAE_NAMESPACE(shake256)
#define fixpoint_newton_invsqrt_scaled HAETAE_NAMESPACE(fixpoint_newton_invsqrt_scaled)
#define sample_gauss_N HAETAE_NAMESPACE(sample_gauss_N)
#define fixpoint_mul_rnd13 HAETAE_NAMESPACE(fixpoint_mul_rnd13)

/* ---------------------------------------------------------------- canonical input and output */

typedef struct {
  const uint8_t *p;
  size_t n;
  int bad;
} rd;
typedef struct {
  uint8_t *p;
  size_t n, cap;
} wr;

static const uint8_t *rbytes(rd *r, size_t n) {
  static const uint8_t none[1];
  if (r->bad || r->n < n) {
    r->bad = 1;
    return NULL;
  }
  const uint8_t *p = r->p;
  r->p += n;
  r->n -= n;
  return n ? p : none;
}
static int rcopy(rd *r, void *d, size_t n) {
  const uint8_t *p = rbytes(r, n);
  if (!p)
    return 1;
  memcpy(d, p, n);
  return 0;
}
static uint8_t r8(rd *r) { uint8_t x = 0; rcopy(r, &x, 1); return x; }
static uint16_t r16(rd *r) { uint16_t x = 0; rcopy(r, &x, 2); return x; }
static uint32_t r32(rd *r) { uint32_t x = 0; rcopy(r, &x, 4); return x; }
static uint64_t r64(rd *r) { uint64_t x = 0; rcopy(r, &x, 8); return x; }
static const uint8_t *rvar(rd *r, size_t *n) { *n = r32(r); return rbytes(r, *n); }
static void wbytes(wr *w, const void *d, size_t n) {
  if (w->n + n > w->cap)
    abort();
  if (n)
    memcpy(w->p + w->n, d, n);
  w->n += n;
}
static void w8(wr *w, uint8_t x) { wbytes(w, &x, 1); }
static void w32(wr *w, uint32_t x) { wbytes(w, &x, 4); }
static void w64(wr *w, uint64_t x) { wbytes(w, &x, 8); }

enum { SHIM_OK = 0, SHIM_BAD_INPUT = 1, SHIM_UNKNOWN = 2 };

/* all inputs in [lo, hi], or the input is refused */
static void dom(rd *r, const int32_t *a, size_t n, int64_t lo, int64_t hi) {
#ifdef SHIM_DOMAIN_OFF /* ub_probe.c */
  (void)r, (void)a, (void)n, (void)lo, (void)hi;
  return;
#endif
  for (size_t i = 0; i < n; i++)
    if (a[i] < lo || a[i] > hi)
      r->bad = 1;
}
#define I32MAX ((int64_t)INT32_MAX)
#define I32MIN ((int64_t)INT32_MIN)

typedef void (*fn)(rd *, wr *);
#define END                                                                                        \
  if (r->bad || r->n)                                                                              \
    { r->bad = 1; return; }
#define F(name) static void f_##name(rd *r, wr *w)

/* ---- constants (params.h, sign.c, fixpoint.c, packing.c, encoding.c) */
F(constants) {
  END
  const int64_t v[] = {
      K, L, M, HAETAE_TAU, HAETAE_ALPHA_HINT, (int64_t)HAETAE_B0SQ, (int64_t)HAETAE_B1SQ,
      (int64_t)HAETAE_B2SQ, (int64_t)(HAETAE_B0SQ * HAETAE_LN * HAETAE_LN),
      (int64_t)(HAETAE_B1SQ * HAETAE_LN * HAETAE_LN), HAETAE_SV_BOUND, HAETAE_SV_MARGIN,
      (int64_t)(uint64_t)(HAETAE_B0 * HAETAE_LN + HAETAE_SQNM / 2),
      (int64_t)((uint64_t)(HAETAE_B0 * HAETAE_LN + HAETAE_SQNM / 2) << (28 - 13 - INVSQRT_SHIFT / 2)),
      INVSQRT_SHIFT, (int64_t)invsqrt_start.limb48[0], (int64_t)invsqrt_start.limb48[1],
      VK_COEFF_MAX, HAETAE_BASE_ENC_HB_Z1, HAETAE_BASE_ENC_H, M_HB_Z1, OFFSET_HB_Z1, M_H, OFFSET_H,
      PKB, SKB, SIGB};
  wbytes(w, v, sizeof v);
}

/* ---- hash and streams */
F(shake128) { size_t ol = r16(r), n; const uint8_t *m = rvar(r, &n); END
  uint8_t o[1024]; if (ol > sizeof o) { r->bad = 1; return; } shake128(o, ol, m, n); wbytes(w, o, ol); }
F(shake256) { size_t ol = r16(r), n; const uint8_t *m = rvar(r, &n); END
  uint8_t o[1024]; if (ol > sizeof o) { r->bad = 1; return; } shake256(o, ol, m, n); wbytes(w, o, ol); }
F(stream128) { const uint8_t *s = rbytes(r, SEEDB); uint16_t nc = r16(r); END
  stream128_state st; uint8_t o[2 * STREAM128_BLOCKBYTES];
  stream128_init(&st, s, nc); stream128_squeezeblocks(o, 2, &st); wbytes(w, o, sizeof o); }
F(stream256) { const uint8_t *s = rbytes(r, CRHB); uint16_t nc = r16(r); END
  stream256_state st; uint8_t o[2 * STREAM256_BLOCKBYTES];
  stream256_init(&st, s, nc); stream256_squeezeblocks(o, 2, &st); wbytes(w, o, sizeof o); }
/* sign.c 236-242 */
F(mu) { size_t cl, ml; const uint8_t *vk = rbytes(r, PKB), *c = rvar(r, &cl), *m = rvar(r, &ml); END
  if (cl > 255) { r->bad = 1; return; }
  uint8_t pre[256], o[CRHB]; keccak_state st; pre[0] = (uint8_t)cl; memcpy(pre + 1, c, cl);
  xof256_absorb_thrice(&st, vk, PKB, pre, 1 + cl, m, ml); shake256_squeeze(o, CRHB, &st); wbytes(w, o, CRHB); }
F(seed_ybb) { const uint8_t *k = rbytes(r, SEEDB), *rnd = rbytes(r, SEEDB), *mu = rbytes(r, CRHB); END
  uint8_t o[CRHB]; keccak_state st;
  xof256_absorb_thrice(&st, k, SEEDB, rnd, SEEDB, mu, CRHB); shake256_squeeze(o, CRHB, &st); wbytes(w, o, CRHB); }

/* ---- reduction, NTT */
F(montgomery_reduce) {
  int64_t a[64]; rcopy(r, a, sizeof a); END
  const int64_t lim = INT64_MAX - ((int64_t)HAETAE_Q << 31); /* a - t*q must not overflow */
  for (int i = 0; i < 64; i++) if (a[i] > lim || a[i] < -lim) { r->bad = 1; return; }
  for (int i = 0; i < 64; i++) w32(w, (uint32_t)montgomery_reduce(a[i])); }

#define RPOLY(x) poly x; rcopy(r, &x, sizeof x)
#define WPOLY(x) wbytes(w, &(x), sizeof(poly))
#define INPLACE(name, lo, hi, stmt) static void f_##name(rd *r, wr *w) { RPOLY(a); END dom(r, a.coeffs, N, lo, hi); if (r->bad) return; stmt; WPOLY(a); }
INPLACE(poly_caddq, I32MIN, I32MAX, for (int i = 0; i < N; i++) a.coeffs[i] = caddq(a.coeffs[i]))
INPLACE(poly_freeze, I32MIN, I32MAX, poly_freeze(&a))
INPLACE(poly_freeze2q, I32MIN, I32MAX, poly_freeze2q(&a))
INPLACE(poly_reduce2q, I32MIN, I32MAX, poly_reduce2q(&a))
/* each of the 8 levels adds a value below q */
INPLACE(poly_ntt, -(I32MAX - 8 * (int64_t)HAETAE_Q), I32MAX - 8 * (int64_t)HAETAE_Q, poly_ntt(&a))
/* the sums double 8 times without reduction */
INPLACE(poly_invntt_tomont, -((1 << 23) - 1), (1 << 23) - 1, poly_invntt_tomont(&a))
F(poly_pointwise_montgomery) { RPOLY(a); RPOLY(b); END poly c; poly_pointwise_montgomery(&c, &a, &b); WPOLY(c); }

/* ---- decomposition, CRT */
#define UNARY(name, lo, hi, stmt) static void f_##name(rd *r, wr *w) { RPOLY(a); END dom(r, a.coeffs, N, lo, hi); if (r->bad) return; poly o; stmt; WPOLY(o); }
UNARY(poly_highbits, I32MIN, I32MAX - 128, poly_highbits(&o, &a))
UNARY(poly_lowbits, I32MIN, I32MAX - 128, poly_lowbits(&o, &a))
UNARY(poly_highbits_hint, I32MIN, I32MAX - HAETAE_HALF_ALPHA_HINT, for (int i = 0; i < N; i++) decompose_hint(&o.coeffs[i], a.coeffs[i]))
UNARY(poly_lsb, I32MIN, I32MAX, poly_lsb(&o, &a))
UNARY(poly_fromcrt0, I32MIN, I32MAX - HAETAE_Q, poly_fromcrt0(&o, &a))
F(poly_fromcrt) { RPOLY(a); RPOLY(v); END dom(r, a.coeffs, N, I32MIN, I32MAX - HAETAE_Q); if (r->bad) return;
  poly o; poly_fromcrt(&o, &a, &v); WPOLY(o); }
F(poly_decompose_vk) { RPOLY(a); END dom(r, a.coeffs, N, I32MIN, I32MAX - 1); if (r->bad) return;
  poly lo, hi; for (int i = 0; i < N; i++) hi.coeffs[i] = decompose_vk(&lo.coeffs[i], a.coeffs[i]); WPOLY(hi); WPOLY(lo); }
F(poly_compose) { RPOLY(h); RPOLY(l); END dom(r, h.coeffs, N, -(1 << 22), 1 << 22); dom(r, l.coeffs, N, -(1 << 22), 1 << 22);
  if (r->bad) return; poly o; poly_compose(&o, &h, &l); WPOLY(o); }
INPLACE(poly_cadd_dq2alpha, I32MIN, I32MAX, polyveck v; memset(&v, 0, sizeof v); v.vec[0] = a; polyveck_caddDQ2ALPHA(&v); a = v.vec[0])
INPLACE(poly_csub_dq2alpha, I32MIN + (HAETAE_DQ - 2) / HAETAE_ALPHA_HINT, I32MAX, polyveck v; memset(&v, 0, sizeof v); v.vec[0] = a; polyveck_csubDQ2ALPHA(&v); a = v.vec[0])
F(poly_cneg) { RPOLY(a); uint8_t b = r8(r); END dom(r, a.coeffs, N, I32MIN + 1, I32MAX); if (r->bad || b > 1) { r->bad = 1; return; }
  polyvecl v; memset(&v, 0, sizeof v); v.vec[L - 1] = a; polyvecl_cneg(&v, b); WPOLY(v.vec[L - 1]); }

/* ---- uniform sampling, challenge */
F(poly_uniform) { const uint8_t *s = rbytes(r, SEEDB); uint16_t nc = r16(r); END poly a; poly_uniform(&a, s, nc); WPOLY(a); }
F(poly_uniform_eta) { const uint8_t *s = rbytes(r, CRHB); uint16_t nc = r16(r); END poly a; poly_uniform_eta(&a, s, nc); WPOLY(a); }
F(rej_uniform) { size_t len = r16(r), n; const uint8_t *b = rvar(r, &n); END if (len > N) { r->bad = 1; return; }
  int32_t a[N]; uint32_t c = rej_uniform(a, (unsigned)len, b, (unsigned)n); w32(w, c); wbytes(w, a, 4 * c); }
F(rej_eta) { size_t len = r16(r), n; const uint8_t *b = rvar(r, &n); END if (len > N) { r->bad = 1; return; }
  int32_t a[N]; uint32_t c = rej_eta(a, (unsigned)len, b, (unsigned)n); w32(w, c); wbytes(w, a, 4 * c); }
F(poly_challenge) { const uint8_t *h = rbytes(r, HAETAE_POLYVECK_HIGHBITS_PACKEDBYTES + HAETAE_POLYC_PACKEDBYTES);
  const uint8_t *mu = rbytes(r, CRHB); END poly c; poly_challenge(&c, h, mu); WPOLY(c); }
/* sign.c 291-292: the challenge input made of w1 (K polynomials) and the LSB polynomial */
F(pack_challenge_input) { polyveck v; poly l; rcopy(r, &v, sizeof v); rcopy(r, &l, sizeof l); END
  dom(r, &v.vec[0].coeffs[0], K * N, 0, (1 << 23) - 1); if (r->bad) return;
  uint8_t o[HAETAE_POLYVECK_HIGHBITS_PACKEDBYTES + HAETAE_POLYC_PACKEDBYTES] = {0};
  pack_vec_highbits(o, &v); pack_poly_lsb(o + HAETAE_POLYVECK_HIGHBITS_PACKEDBYTES, &l); wbytes(w, o, sizeof o); }

/* ---- fixed point. Batches of 16 (96-bit values) or 64 (words) */
#define RFP(x) fp96_76 x; x.limb48[0] = r64(r); x.limb48[1] = r64(r); \
  if (x.limb48[0] >> 48 || x.limb48[1] >> 48) r->bad = 1
#define WFP(x) (w64(w, (x).limb48[0]), w64(w, (x).limb48[1]))
F(fixpoint_mul) { for (int i = 0; i < 16; i++) { RFP(a); RFP(b); if (r->bad) return; fp96_76 o; fixpoint_mul(&o, &a, &b); WFP(o); } END }
F(fixpoint_square) { for (int i = 0; i < 16; i++) { RFP(a); if (r->bad) return; fp96_76 o; fixpoint_square(&o, &a); WFP(o); } END }
F(fixpoint_square_rnd) { for (int i = 0; i < 16; i++) { RFP(a); if (r->bad) return; fp96_76 o; fixpoint_square_rnd(&o, &a); WFP(o); } END }
F(fixpoint_newton_invsqrt_scaled) { for (int i = 0; i < 16; i++) { RFP(a); if (r->bad) return; fp96_76 o; fixpoint_newton_invsqrt_scaled(&o, &a); WFP(o); } END }
F(fixpoint_mul_high) { for (int i = 0; i < 16; i++) { RFP(a); uint64_t y = r64(r); if (r->bad || y >> 48) { r->bad = 1; return; } fp96_76 o; fixpoint_mul_high(&o, &a, y); WFP(o); } END }
F(fixpoint_mul_rnd13) { for (int i = 0; i < 16; i++) { RFP(a); RFP(b); uint8_t s = r8(r); if (r->bad || s > 1) { r->bad = 1; return; }
  w32(w, (uint32_t)fixpoint_mul_rnd13(&a, &b, s)); } END }
F(smulh48) { for (int i = 0; i < 64; i++) { int64_t a = (int64_t)r64(r); uint64_t b = r64(r);
  if (r->bad || b >> 48 || a > (INT64_C(1) << 62) || a < -(INT64_C(1) << 62)) { r->bad = 1; return; } w64(w, (uint64_t)smulh48(a, b)); } END }
/* The C form for 32-bit targets loses a carry for operands of 2^63 and more (BUG-HAETAE-006), so
 * the common domain of the two forms is below 2^63. The operands of the library are 48-bit limbs. */
F(mul64) { for (int i = 0; i < 64; i++) { uint64_t a = r64(r), b = r64(r), o[2]; if (r->bad || a >> 63 || b >> 63) { r->bad = 1; return; } mul64(o, b, a); wbytes(w, o, 16); } END }
F(sq64) { for (int i = 0; i < 64; i++) { uint64_t a = r64(r), o[2]; if (r->bad || a >> 63) { r->bad = 1; return; } sq64(o, a); wbytes(w, o, 16); } END }

/* ---- Gaussian and hyperball samplers */
F(sample_gauss83) { for (int i = 0; i < 64; i++) { uint64_t lo = r64(r); uint32_t hi = r32(r); if (r->bad || hi >> 19) { r->bad = 1; return; }
  w8(w, (uint8_t)sample_gauss83(lo, hi)); } END }
F(approx_exp) { for (int i = 0; i < 64; i++) { uint64_t x = r64(r); if (r->bad || x >> 48) { r->bad = 1; return; } w64(w, approx_exp(x)); } END }
F(sample_gauss_sigma76) { for (int i = 0; i < 16; i++) { const uint8_t *b = rbytes(r, GAUSS_RAND_BYTES); if (!b) return;
  fp96_76 o, sq; int a = sample_gauss_sigma76(&o, &sq, b); w8(w, (uint8_t)a); WFP(o); WFP(sq); } END }
/* one call on a buffer: accepted count, the samples written, the updated sum of squares */
F(sample_gauss) { size_t len = r16(r); int last = r8(r); fp96_76 sq; sq.limb48[0] = r64(r); sq.limb48[1] = r64(r); size_t n; const uint8_t *b = rvar(r, &n); END
  if (len > N + 1 || last > 1 || sq.limb48[0] >> 48 || sq.limb48[1] >> 48) { r->bad = 1; return; }
  fp96_76 s[N + 2]; memset(s, 0, sizeof s); int c = sample_gauss(s, &sq, b, n, len, last); w32(w, (uint32_t)c);
  size_t wn = (size_t)c; if (last && wn == len && wn) wn--; for (size_t i = 0; i < wn; i++) WFP(s[i]); WFP(sq); }
F(sample_gauss_n) { const uint8_t *seed = rbytes(r, CRHB); uint16_t nc = r16(r); size_t len = r16(r); END
  if (len != N && len != N + 1) { r->bad = 1; return; }
  fp96_76 s[N], sq = {{0, 0}}; uint8_t sg[N / 8]; sample_gauss_N(s, sg, &sq, seed, nc, len);
  for (int i = 0; i < N; i++) WFP(s[i]); wbytes(w, sg, sizeof sg); WFP(sq); }
F(sample_hyperball) { const uint8_t *seed = rbytes(r, CRHB); uint16_t nc = r16(r); END
  polyfixvecl y1; polyfixveck y2; uint8_t b; uint16_t ni = polyfixveclk_sample_hyperball(&y1, &y2, &b, seed, nc);
  wbytes(w, &y1, sizeof y1); wbytes(w, &y2, sizeof y2); w8(w, b); wbytes(w, &ni, 2); }

/* ---- fixed-point polynomials and the norm decisions */
F(polyfix_round) { polyfix a; rcopy(r, &a, sizeof a); END dom(r, a.coeffs, N, I32MIN, I32MAX - HAETAE_LNHALF); if (r->bad) return;
  poly o; polyfix_round(&o, &a); WPOLY(o); }
F(polyfix_add) { polyfix a; rcopy(r, &a, sizeof a); RPOLY(b); END dom(r, a.coeffs, N, -(1 << 30), 1 << 30); dom(r, b.coeffs, N, -(1 << 16), 1 << 16);
  if (r->bad) return; polyfix o; polyfix_add(&o, &a, &b); wbytes(w, &o, sizeof o); }
F(polyfix_sqnorm2) { polyfixvecl a; polyfixveck b; rcopy(r, &a, sizeof a); rcopy(r, &b, sizeof b); END w64(w, polyfixveclk_sqnorm2(&a, &b)); }

/* 1 if the hyperball sampler keeps a candidate of squared norm n (polyfix.c 283) */
F(hyperball_accept) { uint64_t n = r64(r); END
  int32_t c[(K + L) * N] = {0}; uint64_t rest = n; size_t i = 0;
  while (rest) { /* n as a sum of squares below 2^62 */
    if (i == (K + L) * N) { r->bad = 1; return; }
    uint64_t lo = 0, hi = INT32_MAX; while (lo < hi) { uint64_t m = (lo + hi + 1) / 2; if (m * m <= rest) lo = m; else hi = m - 1; }
    c[i++] = (int32_t)lo; rest -= lo * lo; }
  polyfixvecl y1; polyfixveck y2; uint8_t b, seed[CRHB] = {0}; ball_coeffs = c; ball_pos = 0;
  uint16_t ni = ball_polyfixveclk_sample_hyperball(&y1, &y2, &b, seed, 0);
  w8(w, ni == K + L + 1); }

static _Thread_local int have_key;
static _Thread_local uint8_t tvk[PKB], tsk[SKB];
static void test_key(void) {
  if (!have_key) { uint8_t s[SEEDB] = {7}; crypto_sign_keypair_internal(tvk, tsk, s); have_key = 1; }
}
/* 1 if a signing attempt with ||z||^2 = n1, ||2z - y||^2 = n2 (both scaled by 2^26) and the
 * random bits b passes both norm tests (sign.c 312-334) */
F(sign_accept) { uint64_t n1 = r64(r), n2 = r64(r); uint8_t b = r8(r); END
  if (b > 3 || n1 >> 63 || n2 >> 63) { r->bad = 1; return; }
  test_key(); hk_reset(); hk.inj_norms = 1; hk.inj_n1 = n1; hk.inj_n2 = n2; hk.inj_b = b;
  uint8_t sig[SIGB], pre = 0, rnd[SEEDB] = {0}; size_t sl;
  /* attempts continue until a signature comes out; the first one passed iff every attempt after
   * it failed or did not happen: count the attempts that reached pack_sig before the second */
  crypto_sign_signature_internal(sig, &sl, NULL, 0, &pre, 1, rnd, tsk);
  uint32_t later = 0; for (uint32_t i = 1; i < hk.attempts; i++) later += (hk.reason[i] & 3) == 0;
  w8(w, hk.pack_calls - later == 1); hk_reset(); }

/* ---- key rejection */
F(fft) { RPOLY(a); END dom(r, a.coeffs, N, -64, 64); if (r->bad) return; complex_fp32_16 d[FFT_N]; fft_init_and_bitrev(d, &a); fft(d); wbytes(w, d, sizeof d); }
F(sk_singular_value) { polyvecm s1; polyveck s2; rcopy(r, &s1, sizeof s1); rcopy(r, &s2, sizeof s2); END
  dom(r, &s1.vec[0].coeffs[0], M * N, -64, 64); dom(r, &s2.vec[0].coeffs[0], K * N, -64, 64); if (r->bad) return;
  w64(w, (uint64_t)polyvecmk_sk_singular_value(&s1, &s2)); }

/* ---- encoding. ret 1 = failure, then no output */
F(encode_h) { polyveck h; rcopy(r, &h, sizeof h); END uint8_t o[N * K]; uint16_t n = encode_h(o, &h.vec[0].coeffs[0]); w8(w, n == 0); wbytes(w, o, n); }
F(encode_hb_z1) { polyvecl h; rcopy(r, &h, sizeof h); END dom(r, &h.vec[0].coeffs[0], L * N, I32MIN, I32MAX - OFFSET_HB_Z1); if (r->bad) return;
  uint8_t o[N * L]; uint16_t n = encode_hb_z1(o, &h.vec[0].coeffs[0]); w8(w, n == 0); wbytes(w, o, n); }
/* the input is copied to an exact-size heap block so that ASan sees any read past its end */
static uint8_t *exact(const uint8_t *b, size_t n) { uint8_t *p = malloc(n ? n : 1); if (!p) abort(); if (n) memcpy(p, b, n); return p; }
F(decode_h) { size_t n; const uint8_t *b = rvar(r, &n); END if (n > 65535) { r->bad = 1; return; } polyveck h; uint8_t *p = exact(b, n);
  int e = decode_h(&h.vec[0].coeffs[0], p, (uint16_t)n); free(p); w8(w, e != 0); if (!e) wbytes(w, &h, sizeof h); }
F(decode_hb_z1) { size_t n; const uint8_t *b = rvar(r, &n); END if (n > 65535) { r->bad = 1; return; } polyvecl h; uint8_t *p = exact(b, n);
  int e = decode_hb_z1(&h.vec[0].coeffs[0], p, (uint16_t)n); free(p); w8(w, e != 0); if (!e) wbytes(w, &h, sizeof h); }

F(pack_vk) { const uint8_t *s = rbytes(r, SEEDB); polyveck b; rcopy(r, &b, sizeof b); END uint8_t o[PKB]; pack_vk(o, &b, s); wbytes(w, o, PKB); }
F(unpack_vk) { const uint8_t *v = rbytes(r, PKB); END polyvecl A[K]; int e = unpack_vk(A, v); w8(w, e != 0); if (!e) wbytes(w, A, sizeof A); }
F(pack_sk) { const uint8_t *v = rbytes(r, PKB); polyvecm s0; polyveck s1; rcopy(r, &s0, sizeof s0); rcopy(r, &s1, sizeof s1); const uint8_t *k = rbytes(r, SEEDB); END
  dom(r, &s0.vec[0].coeffs[0], M * N, -127, 127); dom(r, &s1.vec[0].coeffs[0], K * N, -127, 127); if (r->bad) return;
  uint8_t o[SKB]; pack_sk(o, v, &s0, &s1, k); wbytes(w, o, SKB); }
F(unpack_sk) { const uint8_t *s = rbytes(r, SKB); END static _Thread_local polyvecl A[K]; polyvecm s0; polyveck s1; uint8_t k[SEEDB];
  unpack_sk(A, &s0, &s1, k, s); wbytes(w, &s0, sizeof s0); wbytes(w, &s1, sizeof s1); wbytes(w, k, SEEDB); }
F(pack_sig) { poly c; polyvecl lb, hb; polyveck h; rcopy(r, &c, sizeof c); rcopy(r, &lb, sizeof lb); rcopy(r, &hb, sizeof hb); rcopy(r, &h, sizeof h); END
  dom(r, c.coeffs, N, 0, 1); dom(r, &hb.vec[0].coeffs[0], L * N, I32MIN, I32MAX - OFFSET_HB_Z1); if (r->bad) return;
  uint8_t o[SIGB]; int e = pack_sig(o, &c, &lb, &hb, &h); w8(w, e != 0); if (!e) wbytes(w, o, SIGB); }
F(unpack_sig) { const uint8_t *s = rbytes(r, SIGB); END poly c; polyvecl lb, hb; polyveck h; uint8_t *p = exact(s, SIGB); int e = unpack_sig(&c, &lb, &hb, &h, p); free(p);
  w8(w, e != 0); if (!e) { wbytes(w, &c, sizeof c); wbytes(w, &lb, sizeof lb); wbytes(w, &hb, sizeof hb); wbytes(w, &h, sizeof h); } }

/* ---- key generation, signing, verification */
F(keypair_internal) { uint8_t s[SEEDB]; rcopy(r, s, SEEDB); END uint8_t vk[PKB], sk[SKB]; hk_reset(); crypto_sign_keypair_internal(vk, sk, s); wbytes(w, vk, PKB); wbytes(w, sk, SKB); }

static size_t mkpre(rd *r, uint8_t *pre, const uint8_t *c, size_t cl) { if (cl > 255) { r->bad = 1; return 0; } pre[0] = (uint8_t)cl; if (cl) memcpy(pre + 1, c, cl); return cl + 1; }
F(sign_internal) { const uint8_t *sk = rbytes(r, SKB), *rnd = rbytes(r, SEEDB); size_t cl, ml; const uint8_t *c = rvar(r, &cl), *m = rvar(r, &ml); END
  uint8_t pre[256], sig[SIGB]; size_t pl = mkpre(r, pre, c, cl), sl; if (r->bad) return; hk_reset();
  int e = crypto_sign_signature_internal(sig, &sl, m, ml, pre, pl, rnd, sk); w8(w, e != 0); if (!e) wbytes(w, sig, sl); }
/* signing from mu: the original function with its first XOF output replaced by mu */
F(sign_mu) { const uint8_t *sk = rbytes(r, SKB), *rnd = rbytes(r, SEEDB), *mu = rbytes(r, CRHB); END uint8_t sig[SIGB], pre = 0; size_t sl; hk_reset(); hk.inj_mu = mu;
  int e = crypto_sign_signature_internal(sig, &sl, NULL, 0, &pre, 1, rnd, sk); hk_reset(); w8(w, e != 0); if (!e) wbytes(w, sig, sl); }
F(verify_internal) { const uint8_t *vk = rbytes(r, PKB); size_t cl, ml, sl; const uint8_t *c = rvar(r, &cl), *m = rvar(r, &ml), *s = rvar(r, &sl); END
  uint8_t pre[256]; size_t pl = mkpre(r, pre, c, cl); if (r->bad) return; hk_reset(); uint8_t *p = exact(s, sl);
  int e = crypto_sign_verify_internal(p, sl, m, ml, pre, pl, vk); free(p); w8(w, e != 0); }

/* ---- public API paths */
/* composite: VerifyingKey::try_from (2.4): length and range */
static int vk_check(const uint8_t *vk, size_t n) { static _Thread_local polyvecl A[K]; return n != PKB || unpack_vk(A, vk); }
F(vk_from_bytes) { size_t n; const uint8_t *vk = rvar(r, &n); END int e = vk_check(vk, n); w8(w, e != 0); if (!e) wbytes(w, vk, n); }
/* composite: ExpandedSigningKey::from_expanded_bytes (2.2): length, range of vk, range of s0 and
 * s1, and vk recomputed from s0, s1 and the matrix seed */
static int sk_check(const uint8_t *sk, size_t n) {
  static _Thread_local polyvecl A1[K]; polyvecm A[K], s0, s0h; polyveck s1, b; uint8_t key[SEEDB], vk[PKB];
  if (n != SKB || unpack_vk(A1, sk)) return 1;
  unpack_sk(A1, &s0, &s1, key, sk);
  for (int i = 0; i < M; i++) for (int j = 0; j < N; j++) if (s0.vec[i].coeffs[j] < -HAETAE_ETA) return 1;
#if HAETAE_MODE == HAETAE_MODE5
  for (int i = 0; i < K; i++) for (int j = 0; j < N; j++) if (s1.vec[i].coeffs[j] < -HAETAE_ETA) return 1;
#else
  for (int i = 0; i < K; i++) for (int j = 0; j < N; j++) if (s1.vec[i].coeffs[j] < -2 * HAETAE_ETA) return 1;
#endif
  polymatkm_expand_matA(A, sk); s0h = s0; polyvecm_ntt(&s0h); polymatkm_pointwise_montgomery(&b, A, &s0h);
#if HAETAE_MODE == HAETAE_MODE5
  polyveck s1h = s1; polyveck_ntt(&s1h); polyveck_frommont(&b); polyveck_add(&b, &b, &s1h); polyveck_double_negate(&b); polyveck_caddq(&b);
#else
  /* keygen stores s1 = s1' - b0 and b1 = (b - b0)/2, so a + A0 s0 + s1 = 2 b1 mod q, and 2 b1 is in [0, q-1] */
  polyveck a; polyveck_expand_vecA(&a, sk); polyveck_invntt_tomont(&b); polyveck_add(&b, &b, &s1); polyveck_add(&b, &b, &a); polyveck_freeze(&b);
  for (int i = 0; i < K; i++) for (int j = 0; j < N; j++) { if (b.vec[i].coeffs[j] & 1) return 1; b.vec[i].coeffs[j] >>= 1; }
#endif
  pack_vk(vk, &b, sk); return memcmp(vk, sk, PKB) != 0; }
F(sk_from_expanded) { size_t n; const uint8_t *sk = rvar(r, &n); END int e = sk_check(sk, n); w8(w, e != 0); if (!e) wbytes(w, sk, PKB); }
F(api_generate) { size_t n; const uint8_t *s = rvar(r, &n); END uint8_t vk[PKB], sk[SKB]; rng_set(s, n); hk_reset(); int e = crypto_sign_keypair(vk, sk); w8(w, e != 0);
  if (!e) { wbytes(w, vk, PKB); wbytes(w, sk, SKB); wbytes(w, s, SEEDB); } w32(w, (uint32_t)rng_pos); }
/* signing with an imported key: import check, context limit, then C */
F(api_sign_rng) { size_t kl, sl, cl, ml; const uint8_t *sk = rvar(r, &kl), *s = rvar(r, &sl), *c = rvar(r, &cl), *m = rvar(r, &ml); END uint8_t sig[SIGB]; size_t gl = 0; rng_set(s, sl); hk_reset();
  int e = sk_check(sk, kl); if (!e) e = crypto_sign_signature(sig, &gl, m, ml, cl ? c : NULL, cl, sk); w8(w, e != 0); if (!e) wbytes(w, sig, gl); w32(w, (uint32_t)rng_pos); }
F(api_sign_det) { size_t kl, cl, ml; const uint8_t *sk = rvar(r, &kl), *c = rvar(r, &cl), *m = rvar(r, &ml); END static const uint8_t zero[SEEDB]; uint8_t sig[SIGB]; size_t gl = 0; rng_set(zero, SEEDB); hk_reset();
  int e = sk_check(sk, kl); if (!e) e = crypto_sign_signature(sig, &gl, m, ml, cl ? c : NULL, cl, sk); w8(w, e != 0); if (!e) wbytes(w, sig, gl); }
F(api_verify) { size_t kl, sl, cl, ml; const uint8_t *vk = rvar(r, &kl), *c = rvar(r, &cl), *m = rvar(r, &ml), *s = rvar(r, &sl); END hk_reset(); uint8_t *p = exact(s, sl);
  int e = vk_check(vk, kl); if (!e) e = crypto_sign_verify(p, sl, m, ml, cl ? c : NULL, cl, vk); free(p); w8(w, e != 0); }

/* ---------------------------------------------------------------- C-only helpers (vector search,
 * labels, C self-check). Not in the catalog: no implementation is compared with them. */

/* singular value with the tie rule of 1.2.0, and the number of tied minimal entries */
F(x_sv_old_tie) { polyvecm s1; polyveck s2; rcopy(r, &s1, sizeof s1); rcopy(r, &s2, sizeof s2); END int t; w64(w, (uint64_t)sv_old_tie(&s1, &s2, &t)); w32(w, (uint32_t)t); }
/* seed, u8 look for ties -> u32 rejected candidates, u8 tie flags, the recorded singular values */
F(x_keygen_trace) { uint8_t s[SEEDB]; rcopy(r, s, SEEDB); hk_want_old_tie = r8(r); END uint8_t vk[PKB], sk[SKB]; hk_reset(); crypto_sign_keypair_internal(vk, sk, s);
  hk_want_old_tie = 0; w32(w, hk.sv_total - 1); w8(w, (uint8_t)hk.tie_differs); for (uint32_t i = 0; i < hk.nsv; i++) w64(w, (uint64_t)hk.sv[i]); }
/* sign_internal input -> ret, u32 attempts, u32 hyperball candidates, reasons of the attempts (at most 2^14) */
F(x_sign_trace) { const uint8_t *sk = rbytes(r, SKB), *rnd = rbytes(r, SEEDB); size_t cl, ml; const uint8_t *c = rvar(r, &cl), *m = rvar(r, &ml); END
  uint8_t pre[256], sig[SIGB]; size_t pl = mkpre(r, pre, c, cl), sl; if (r->bad) return; hk_reset(); int e = crypto_sign_signature_internal(sig, &sl, m, ml, pre, pl, rnd, sk);
  w8(w, e != 0); w32(w, hk.attempts); w32(w, hk.balls); wbytes(w, hk.reason, hk.attempts > (1 << 14) ? 1 << 14 : hk.attempts); }
/* verify_internal input -> ret, norm of z~ (0 if not reached), ret with the norm test disarmed */
F(x_verify_trace) { const uint8_t *vk = rbytes(r, PKB); size_t cl, ml, sl; const uint8_t *c = rvar(r, &cl), *m = rvar(r, &ml), *s = rvar(r, &sl); END
  uint8_t pre[256]; size_t pl = mkpre(r, pre, c, cl); if (r->bad) return; hk_reset(); int e = crypto_sign_verify_internal(s, sl, m, ml, pre, pl, vk); uint64_t n = hk.vnorm;
  hk_reset(); hk.inj_vnorm = 1; int e2 = crypto_sign_verify_internal(s, sl, m, ml, pre, pl, vk); hk_reset(); w8(w, e != 0); w64(w, n); w8(w, e2 != 0); }

/* A signature whose verification norm is exactly `target`, made without the rejection steps of
 * signing: y has a larger norm, and messages m = u64 counter are tried until the norm fits. With
 * v = (round(y1), z~2 - c s1) fixed by y, the norm is ||v + c s||^2 = ||v||^2 + 2 <v, c s> +
 * ||c s||^2: linear and quadratic in the TAU positions of c, so a try costs little more than the
 * two hashes. A hit is then built and measured with the original functions. */
struct forge {
  polyvecm s0h;
  polyveck s1h, Ay, hbs, y2r, u;
  polyvecl y1r;
  poly lsb;
  uint8_t buf[HAETAE_POLYVECK_HIGHBITS_PACKEDBYTES + HAETAE_POLYC_PACKEDBYTES];
  keccak_state st;
};
static void forge_c(poly *c, const struct forge *f, uint64_t t) {
  uint8_t mu[CRHB];
  keccak_state st = f->st;
  shake256_absorb(&st, (const uint8_t *)&t, 8);
  shake256_finalize(&st);
  shake256_squeeze(mu, CRHB, &st);
  poly_challenge(c, f->buf, mu);
}
/* returns the norm; sig (may fail to pack: *ok = 0); u = z~2 - c s1 */
static uint64_t forge_full(struct forge *f, uint64_t t, uint8_t *sig, int *ok) {
  poly c, ch, p;
  polyvecl z1 = f->y1r, lb, hb;
  polyveck z2, h, zt, v;
  forge_c(&c, f, t);
  ch = c;
  poly_ntt(&ch);
  poly_add(&z1.vec[0], &z1.vec[0], &c);
  for (int i = 1; i < L; i++) {
    poly_pointwise_montgomery(&p, &ch, &f->s0h.vec[i - 1]);
    poly_invntt_tomont(&p);
    poly_add(&z1.vec[i], &z1.vec[i], &p);
  }
  for (int i = 0; i < K; i++) {
    poly_pointwise_montgomery(&p, &ch, &f->s1h.vec[i]);
    poly_invntt_tomont(&p);
    poly_add(&z2.vec[i], &f->y2r.vec[i], &p);
    f->u.vec[i] = p;
  }
  polyveck_double(&z2);
  polyveck_sub(&zt, &f->Ay, &z2);
  polyveck_freeze2q(&zt);
  polyveck_highbits_hint(&h, &zt);
  polyveck_sub(&h, &f->hbs, &h);
  polyveck_caddDQ2ALPHA(&h);
  /* z~2 as in verification: (w1 alpha + w' j - (A z - q c j)) / 2 */
  polyveck_mul_alpha(&v, &f->hbs);
  polyveck_sub(&v, &v, &zt);
  poly_add(&v.vec[0], &v.vec[0], &f->lsb);
  polyveck_reduce2q(&v);
  polyveck_div2(&v);
  polyveck_sub(&f->u, &v, &f->u);
  polyvecl_lowbits(&lb, &z1);
  polyvecl_highbits(&hb, &z1);
  *ok = pack_sig(sig, &c, &lb, &hb, &h) == 0;
  return polyvecl_sqnorm2(&z1) + polyveck_sqnorm2(&v);
}
/* t[j] += <v, s x^j>, g[d] += <s, s x^d> (negacyclic) */
static void forge_add(int64_t *t, int64_t *g, const poly *v, const poly *s) {
  for (int j = 0; j < N; j++)
    for (int k = 0; k < N; k++) {
      int64_t x = k >= j ? s->coeffs[k - j] : -s->coeffs[N + k - j];
      t[j] += x * v->coeffs[k];
      g[j] += x * s->coeffs[k];
    }
}
/* in: sk, seed64, u64 target, f64 extra squared norm of y1, u64 first counter, u64 tries (0: only the mean of
 * 200 norms). out: u8 found, u64 counter, signature, f64 mean. For tries = 0 the counter is how many of
 * the 200 pack, plus 2^32 if even norms occur and 2^33 if odd ones do: ||c s||^2 is even when the number
 * of ones in c is (TAU in modes 2 and 3), so y alone fixes the parity and half of all y never hit */
F(x_forge_norm) {
  const uint8_t *sk = rbytes(r, SKB), *seed = rbytes(r, CRHB);
  uint64_t target = r64(r);
  double sc, sum = 0;
  rcopy(r, &sc, 8);
  uint64_t m0 = r64(r), tries = r64(r), packed = 0;
  END
  static _Thread_local polyvecl A1[K];
  struct forge f;
  polyvecm s0;
  polyveck s1, z2;
  polyfixvecl y1;
  polyfixveck y2;
  uint8_t key[SEEDB], b, pre = 0, sig[SIGB] = {0};
  int ok, parity = 0;
  unpack_sk(A1, &s0, &s1, key, sk);
  f.s0h = s0;
  f.s1h = s1;
  polyvecm_ntt(&f.s0h);
  polyveck_ntt(&f.s1h);
  polyfixveclk_sample_hyperball(&y1, &y2, &b, seed, 0);
  polyfixvecl_round(&f.y1r, &y1);
  polyfixveck_round(&f.y2r, &y2);
  /* the extra norm goes into a few coefficients of y1 near the largest value that hb(z1) can
   * express, and the other coefficients shrink: a larger norm spread over all coefficients would
   * make the codes too long for a signature */
  for (int i = 0; i < L * N; i++)
    f.y1r.vec[i / N].coeffs[i % N] = f.y1r.vec[i / N].coeffs[i % N] * 3 / 5;
  for (int i = 0; i < K * N; i++)
    f.y2r.vec[i / N].coeffs[i % N] = f.y2r.vec[i / N].coeffs[i % N] * 3 / 5;
  const double top = OFFSET_HB_Z1 * 256 - 100;
  for (int i = N; i < L * N && sc > 0; i += 5) {
    double x = sc > top * top ? top : sqrt(sc);
    f.y1r.vec[i / N].coeffs[i % N] = (int32_t)x;
    sc -= x * x;
  }
  polyvecl y1h = f.y1r;
  polyvecl_ntt(&y1h);
  polymatkl_pointwise_montgomery(&f.Ay, A1, &y1h);
  polyveck_invntt_tomont(&f.Ay);
  z2 = f.y2r;
  polyveck_double(&z2);
  polyveck_add(&f.Ay, &f.Ay, &z2);
  polyveck_poly_fromcrt(&f.Ay, &f.Ay, &f.y1r.vec[0]);
  polyveck_freeze2q(&f.Ay);
  polyveck_highbits_hint(&f.hbs, &f.Ay);
  poly_lsb(&f.lsb, &f.y1r.vec[0]);
  pack_vec_highbits(f.buf, &f.hbs);
  pack_poly_lsb(f.buf + HAETAE_POLYVECK_HIGHBITS_PACKEDBYTES, &f.lsb);
  shake256_init(&f.st);
  shake256_absorb(&f.st, sk, PKB);
  shake256_absorb(&f.st, &pre, 1);
  if (tries == 0) {
    for (uint64_t t = 0; t < 200; t++) {
      uint64_t n = forge_full(&f, t, sig, &ok);
      sum += (double)n;
      packed += (uint64_t)ok;
      parity |= 1 << (n & 1);
    }
    sum /= 200;
  } else {
    int64_t tj[N] = {0}, g[N] = {0}, base = 0;
    forge_full(&f, m0, sig, &ok); /* gives u */
    base = (int64_t)(polyvecl_sqnorm2(&f.y1r) + polyveck_sqnorm2(&f.u));
    poly one = {{1}};
    forge_add(tj, g, &f.y1r.vec[0], &one);
    for (int i = 0; i < M; i++)
      forge_add(tj, g, &f.y1r.vec[i + 1], &s0.vec[i]);
    for (int i = 0; i < K; i++)
      forge_add(tj, g, &f.u.vec[i], &s1.vec[i]);
    for (uint64_t t = m0; t < m0 + tries; t++) {
      poly c;
      int pos[HAETAE_TAU], n = 0;
      forge_c(&c, &f, t);
      int64_t q = 0;
      for (int i = 0; i < N; i++)
        if (c.coeffs[i]) {
          q += tj[i];
          for (int k = 0; k < n; k++)
            q += g[i - pos[k]];
          pos[n++] = i;
        }
      /* mode 5 challenges can have fewer than TAU ones */
      if (base + n * g[0] + 2 * q == (int64_t)target && forge_full(&f, t, sig, &ok) == target && ok) {
        w8(w, 1);
        w64(w, t);
        wbytes(w, sig, SIGB);
        wbytes(w, &sum, 8);
        return;
      }
    }
  }
  w8(w, 0);
  w64(w, packed | (uint64_t)parity << 32);
  wbytes(w, sig, SIGB);
  wbytes(w, &sum, 8);
}

/* rANS symbol tables: M_HB_Z1 pairs (start, freq) then M_H pairs, u16 each */
F(x_rans_tables) { END wbytes(w, dsyms_hb_z1, sizeof dsyms_hb_z1); wbytes(w, dsyms_h, sizeof dsyms_h); }
F(x_cdt) { END for (int i = 0; i < CDTLEN; i++) { w64(w, CDT83_LO[i]); w32(w, i < CDTHILEN ? CDT83_HI[i] : 0x7ffff); } }

/* crypto_sign, crypto_sign_open and the NULL and in-place conventions of the C API. Our crate has
 * no such API, so this is a self-check of C only (coverage, sanitizers). out: u8 mask of failures */
F(x_signed_message) { size_t cl, ml; const uint8_t *c = rvar(r, &cl), *m = rvar(r, &ml); END uint8_t bad = 0; uint8_t rnd[SEEDB] = {3}, big[256] = {0}; size_t sl, ol; test_key();
  uint8_t *sm = calloc(1, SIGB + ml + 1), *o = calloc(1, SIGB + ml + 1); if (cl > 255 || !sm || !o) { r->bad = 1; return; }
  rng_set(rnd, SEEDB); bad |= crypto_sign(sm, &sl, m, ml, cl ? c : NULL, cl, tsk) != 0 || sl != SIGB + ml;
  bad |= (crypto_sign_open(o, &ol, sm, sl, cl ? c : NULL, cl, tvk) != 0 || ol != ml || memcmp(o, m, ml)) << 1;
  sm[0] ^= 1; bad |= (crypto_sign_open(o, &ol, sm, sl, cl ? c : NULL, cl, tvk) != -1 || ol != (size_t)-1) << 2;
  bad |= (crypto_sign_open(o, &ol, sm, SIGB - 1, c, cl, tvk) != -1) << 3;
  memcpy(sm, m, ml); rng_set(rnd, SEEDB); bad |= (crypto_sign(sm, &sl, sm, ml, cl ? c : NULL, cl, tsk) != 0 || crypto_sign_open(sm, &ol, sm, sl, cl ? c : NULL, cl, tvk) != 0 || ol != ml || memcmp(sm, m, ml)) << 4;
  rng_set(rnd, 5); bad |= (crypto_sign(sm, &sl, sm, ml, NULL, 0, tsk) != -1 || sl != 0 || memcmp(sm, m, ml)) << 5; /* RNG failure, in place */
  bad |= (crypto_sign(sm, &sl, sm, ml, big, 256, tsk) != -1 || crypto_sign_verify(sm, SIGB, m, ml, big, 256, tvk) != -1 || crypto_sign_signature(sm, &sl, m, ml, big, 256, tsk) != -1) << 6;
  uint8_t vk[PKB], sk[SKB]; rng_set(rnd, 5); bad |= (crypto_sign_keypair(vk, sk) != -1) << 7;
  free(sm); free(o); w8(w, bad); }

#define E(n) {#n, f_##n}
static const struct { const char *name; fn f; } table[] = {
    E(constants), E(shake128), E(shake256), E(stream128), E(stream256), E(mu), E(seed_ybb), E(montgomery_reduce), E(poly_caddq), E(poly_freeze), E(poly_freeze2q),
    E(poly_reduce2q), E(poly_ntt), E(poly_invntt_tomont), E(poly_pointwise_montgomery), E(poly_highbits), E(poly_lowbits), E(poly_highbits_hint), E(poly_lsb),
    E(poly_fromcrt0), E(poly_fromcrt), E(poly_decompose_vk), E(poly_compose), E(poly_cadd_dq2alpha), E(poly_csub_dq2alpha), E(poly_cneg), E(poly_uniform), E(poly_uniform_eta),
    E(rej_uniform), E(rej_eta), E(poly_challenge), E(pack_challenge_input), E(fixpoint_mul), E(fixpoint_square), E(fixpoint_square_rnd), E(fixpoint_newton_invsqrt_scaled),
    E(fixpoint_mul_high), E(fixpoint_mul_rnd13), E(smulh48), E(mul64), E(sq64), E(sample_gauss83), E(approx_exp), E(sample_gauss_sigma76), E(sample_gauss), E(sample_gauss_n),
    E(sample_hyperball), E(polyfix_round), E(polyfix_add), E(polyfix_sqnorm2), E(hyperball_accept), E(sign_accept), E(fft), E(sk_singular_value), E(encode_h), E(encode_hb_z1),
    E(decode_h), E(decode_hb_z1), E(pack_vk), E(unpack_vk), E(pack_sk), E(unpack_sk), E(pack_sig), E(unpack_sig), E(keypair_internal), E(sign_internal), E(sign_mu),
    E(verify_internal), E(vk_from_bytes), E(sk_from_expanded), E(api_generate), E(api_sign_rng), E(api_sign_det), E(api_verify), E(x_sv_old_tie), E(x_keygen_trace), E(x_sign_trace),
    E(x_verify_trace), E(x_forge_norm), E(x_rans_tables), E(x_cdt), E(x_signed_message)};

int SHIM_ENTRY(const char *name, const uint8_t *in, size_t inlen, uint8_t *out, size_t cap, size_t *outlen);
int SHIM_ENTRY(const char *name, const uint8_t *in, size_t inlen, uint8_t *out, size_t cap, size_t *outlen) {
  for (size_t i = 0; i < sizeof table / sizeof *table; i++)
    if (!strcmp(table[i].name, name)) {
      rd r = {in, inlen, 0};
      wr w = {out, 0, cap};
      table[i].f(&r, &w);
      *outlen = r.bad ? 0 : w.n;
      return r.bad ? SHIM_BAD_INPUT : SHIM_OK;
    }
  return SHIM_UNKNOWN;
}
