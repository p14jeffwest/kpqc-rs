/* AIMer C reference code v3.0 (commit 1453a7c, ADR-0024) behind one entry point per parameter set:
 *
 *   int SHIM_ENTRY(const char *name, in, inlen, out, cap, *outlen)
 *
 * Built once per parameter set with -DPARAMS=128f etc. (and once more as the "alt" form with another
 * compiler, verify/aimer-ref/build.rs). The original .c files are #included unchanged, so static
 * functions can be called by name. Inputs and outputs use the canonical byte form of
 * verify/aimer-tests/src/codec.rs (little endian, no padding; a field element is its
 * gf_to_bytes form, which is also its in-memory form on a little-endian machine).
 *
 * Return value: 0 done, 1 malformed input or outside the domain, 2 unknown function, 3 the C code
 * disagrees with itself (two C paths that must give the same value did not; a finding, not a test
 * failure).
 *
 * Hooks: sign.c calls the hash functions through hk_* below. They call the original function and
 * record its outputs (mu, salt, root seeds, h1, epsilons, h2, indices). On request they replace
 * one output (mu, salt, root seeds, h1), so that phase1, phase2 and sign_mu run the original
 * signing code with chosen intermediate values.
 *
 * Functions marked "composite" are not in the original. They are built from original functions
 * only: either the hash steps written inline in sign.c (checked against the hooks by
 * x_trace_check), or the rules of our public API (2-conversion-design.md 2.4, 2.5). */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"

#define SHIM_PASTE2(a, b) a##b
#define SHIM_PASTE(a, b) SHIM_PASTE2(a, b)
#undef AIMER_NAMESPACE
#define AIMER_NAMESPACE(s) SHIM_PASTE(SHIM_NS, s)

#include "rename.h"

#include "api.h"
#include "field.h"
#include "field_internal.h"
#include "hash.h"
#include "sign.h"
#include "aim3.h"
#include "tree.h"
#include "common/rng.h"

#include "common/fips202.c"
#include "hash.c"
#include "field_common.c"
#if SECURITY_BITS == 128
#include "field128.c"
#elif SECURITY_BITS == 192
#include "field192.c"
#else
#include "field256.c"
#endif
#include "aim3.c"
#include "tree.c"


/* ---------------------------------------------------------------- injected randombytes */

static _Thread_local const uint8_t *rng_buf;
static _Thread_local size_t rng_len, rng_pos;
static _Thread_local int rng_failed;

/* same type as common/rng.h. When the test's bytes run out it fails (-1), fills zeros and
 * remembers the failure; the reference code does not look at the return value (AIMER-COMMENT-007) */
int randombytes(unsigned char *x, unsigned long long xlen) {
  if (rng_len - rng_pos < xlen) {
    rng_failed = 1;
    memset(x, 0, xlen);
    return -1;
  }
  memcpy(x, rng_buf + rng_pos, xlen);
  rng_pos += xlen;
  return 0;
}
static void rng_set(const uint8_t *b, size_t n) {
  rng_buf = b;
  rng_len = n;
  rng_pos = 0;
  rng_failed = 0;
}
static int rng_draw(uint8_t *x, size_t n) {
  randombytes(x, n);
  return rng_failed;
}

/* ---------------------------------------------------------------- hooks into sign.c */

#define HK_SLOTS 16
static _Thread_local struct {
  int inject; /* replacements are allowed (set by the caller for one signing call) */
  const uint8_t *inj_mu, *inj_salt, *inj_roots, *inj_h1;
  int n3, neps, has_mu, has_salt, has_roots, has_h1, has_h2, has_idx;
  uint8_t mu[AIMER_COMMIT_SIZE], salt[AIMER_SALT_SIZE], roots[AIMER_T][AIMER_SEED_SIZE], h1[AIMER_COMMIT_SIZE], h2[AIMER_COMMIT_SIZE];
  uint8_t eps[AIMER_T][(AIMER_L + 1) * AIM3_NUM_BYTES_FIELD];
  uint8_t idx[AIMER_T];
  const void *ctx[HK_SLOTS];
  int pref[HK_SLOTS];
  int nslot;
} hk;

static void hk_reset(void) { memset(&hk, 0, sizeof hk); }

static void hk_note(const void *ctx, int prefix) {
  for (int i = 0; i < hk.nslot; i++)
    if (hk.ctx[i] == ctx) {
      hk.pref[i] = prefix;
      return;
    }
  /* contexts leave the table at release, so it holds only live ones; if it is full anyway, the
   * oldest entry goes */
  if (hk.nslot == HK_SLOTS) {
    memmove(hk.ctx, hk.ctx + 1, sizeof hk.ctx[0] * (HK_SLOTS - 1));
    memmove(hk.pref, hk.pref + 1, sizeof hk.pref[0] * (HK_SLOTS - 1));
    hk.nslot--;
  }
  hk.ctx[hk.nslot] = ctx;
  hk.pref[hk.nslot++] = prefix;
}
/* A released context's address can come back for another hash (with ASan's fake stack it
 * usually does not, so without this the table filled up and lost live contexts) */
static void hk_forget(const void *ctx) {
  for (int i = 0; i < hk.nslot; i++)
    if (hk.ctx[i] == ctx) {
      memmove(hk.ctx + i, hk.ctx + i + 1, sizeof hk.ctx[0] * (size_t)(hk.nslot - i - 1));
      memmove(hk.pref + i, hk.pref + i + 1, sizeof hk.pref[0] * (size_t)(hk.nslot - i - 1));
      hk.nslot--;
      return;
    }
}
static int hk_prefix(const void *ctx) {
  for (int i = 0; i < hk.nslot; i++)
    if (hk.ctx[i] == ctx)
      return hk.pref[i];
  return -2;
}

static void hk_hash_ctx_release(hash_instance *ctx) {
  hash_ctx_release(ctx);
  hk_forget(ctx);
}
static void hk_hash_init(hash_instance *ctx) {
  hash_init(ctx);
  hk_note(ctx, -1);
}
static void hk_hash_init_prefix(hash_instance *ctx, uint8_t prefix) {
  hash_init_prefix(ctx, prefix);
  hk_note(ctx, prefix);
}
static void hk_take(uint8_t *buf, size_t len, const uint8_t *inj, uint8_t *keep, int *has) {
  if (hk.inject && inj)
    memcpy(buf, inj, len);
  memcpy(keep, buf, len);
  *has = 1;
}
static void hk_hash_squeeze(hash_instance *ctx, uint8_t *buf, size_t len) {
  hash_squeeze(ctx, buf, len);
  switch (hk_prefix(ctx)) {
  case AIMER_HASH_PREFIX_0: /* message hash mu (H0; the prefix differs per parameter set) */
    if (len == AIMER_COMMIT_SIZE)
      hk_take(buf, len, hk.inj_mu, hk.mu, &hk.has_mu);
    break;
  case 3: /* salt, then the root seeds (H3) */
    if (hk.n3 == 0 && len == AIMER_SALT_SIZE)
      hk_take(buf, len, hk.inj_salt, hk.salt, &hk.has_salt);
    else if (hk.n3 == 1 && len == sizeof hk.roots)
      hk_take(buf, len, hk.inj_roots, hk.roots[0], &hk.has_roots);
    hk.n3++;
    break;
  case 1: /* h1 (H1) */
    if (len == AIMER_COMMIT_SIZE)
      hk_take(buf, len, hk.inj_h1, hk.h1, &hk.has_h1);
    break;
  case 2: /* h2 (H2) */
    if (len == AIMER_COMMIT_SIZE) {
      memcpy(hk.h2, buf, len);
      hk.has_h2 = 1;
    }
    break;
  case -1: /* no prefix: epsilons from h1, indices from h2 (the lengths never coincide) */
    if (len == (AIMER_L + 1) * AIM3_NUM_BYTES_FIELD && hk.neps < AIMER_T)
      memcpy(hk.eps[hk.neps++], buf, len);
    else if (len == AIMER_T) {
      memcpy(hk.idx, buf, len);
      hk.has_idx = 1;
    }
    break;
  }
}

#undef hash_init
#undef hash_init_prefix
#undef hash_squeeze
#define hash_init hk_hash_init
#define hash_init_prefix hk_hash_init_prefix
#define hash_squeeze hk_hash_squeeze
#define hash_ctx_release hk_hash_ctx_release
#include "sign.c"
#undef hash_init
#undef hash_init_prefix
#undef hash_squeeze
#undef hash_ctx_release
#define hash_ctx_release AIMER_NAMESPACE(hash_ctx_release)
#define hash_init AIMER_NAMESPACE(hash_init)
#define hash_init_prefix AIMER_NAMESPACE(hash_init_prefix)
#define hash_squeeze AIMER_NAMESPACE(hash_squeeze)

#define B AIM3_NUM_BYTES_FIELD
#define W AIM3_NUM_WORDS_FIELD
#define NB AIM3_NUM_BITS_FIELD
#define H AIMER_COMMIT_SIZE
#define L AIMER_L
#define T AIMER_T
#define NP AIMER_N
#define LOGN AIMER_LOGN
#define PKB CRYPTO_PUBLICKEYBYTES
#define SKB CRYPTO_SECRETKEYBYTES
#define SIGB CRYPTO_BYTES
#define DELTAB ((L + 2) * B) /* delta_pt, delta_ys, delta_c of one repetition */

/* ---------------------------------------------------------------- canonical input and output */

typedef struct {
  const uint8_t *p;
  size_t n;
  int bad;
} rd_t;
typedef struct {
  uint8_t *p;
  size_t n, cap;
  int over;
} wr_t;

static const uint8_t *take(rd_t *r, size_t n) {
  if (r->bad || r->n < n) {
    r->bad = 1;
    return NULL;
  }
  const uint8_t *q = r->p;
  r->p += n;
  r->n -= n;
  return q;
}
static uint32_t take_u32(rd_t *r) {
  const uint8_t *q = take(r, 4);
  return q ? (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24 : 0;
}
static int take_u8(rd_t *r) {
  const uint8_t *q = take(r, 1);
  return q ? q[0] : 0;
}
static const uint8_t *take_var(rd_t *r, size_t *len) {
  *len = take_u32(r);
  return take(r, *len);
}
static uint64_t le64(const uint8_t *b) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; i--)
    v = v << 8 | b[i];
  return v;
}
static void take_gf(rd_t *r, gf x) {
  const uint8_t *q = take(r, B);
  for (size_t i = 0; i < W; i++)
    x[i] = q ? le64(q + 8 * i) : 0;
}
static void put(wr_t *w, const void *b, size_t n) {
  if (w->n + n > w->cap) {
    w->over = 1;
    return;
  }
  if (n)
    memcpy(w->p + w->n, b, n);
  w->n += n;
}
static void put_u8(wr_t *w, uint8_t x) { put(w, &x, 1); }
static void put_u32(wr_t *w, uint32_t x) {
  uint8_t b[4] = {(uint8_t)x, (uint8_t)(x >> 8), (uint8_t)(x >> 16), (uint8_t)(x >> 24)};
  put(w, b, 4);
}
static void put_u64(wr_t *w, uint64_t x) {
  uint8_t b[8];
  for (int i = 0; i < 8; i++)
    b[i] = (uint8_t)(x >> (8 * i));
  put(w, b, 8);
}
static void put_gf(wr_t *w, const gf x) {
  for (size_t i = 0; i < W; i++)
    put_u64(w, x[i]);
}

#define BAD 1
#define UNKNOWN 2
#define SELF 3

/* ---------------------------------------------------------------- pieces shared by functions */

/* context string as the reference code builds it: length byte, then the context */
static size_t prefix_of(uint8_t pre[256], const uint8_t *ctx, size_t ctxlen) {
  pre[0] = (uint8_t)ctxlen;
  memcpy(pre + 1, ctx, ctxlen);
  return ctxlen + 1;
}

static void sign_raw(uint8_t sig[SIGB], const uint8_t *sk, const uint8_t *rnd, const uint8_t *pre,
                     size_t prelen, const uint8_t *m, size_t mlen) {
  size_t siglen = 0;
  if (crypto_sign_signature_internal(sig, &siglen, m, mlen, pre, prelen, rnd, sk) != 0 || siglen != SIGB)
    abort(); /* allocation failure only */
}

/* composite: H0 of sign.c run_phase_1 and crypto_sign_verify_internal */
static void mu_of(uint8_t mu[H], const uint8_t *pk, const uint8_t *pre, size_t prelen, const uint8_t *m,
                  size_t mlen) {
  hash_instance c;
  hash_init_prefix(&c, HASH_PREFIX_0);
  hash_update(&c, pk, PKB);
  hash_update(&c, pre, prelen);
  hash_update(&c, m, mlen);
  hash_final(&c);
  hash_squeeze(&c, mu, H);
  hash_ctx_release(&c);
}

/* composite: H3 of run_phase_1 (pt || mu || rnd, AIMER-COMMENT-001) */
static void h3_of(uint8_t salt[AIMER_SALT_SIZE], uint8_t roots[T][AIMER_SEED_SIZE], const uint8_t *pt,
                  const uint8_t *mu, const uint8_t *rnd) {
  hash_instance c;
  hash_init_prefix(&c, HASH_PREFIX_3);
  hash_update(&c, pt, B);
  hash_update(&c, mu, H);
  hash_update(&c, rnd, SECURITY_BYTES);
  hash_final(&c);
  hash_squeeze(&c, salt, AIMER_SALT_SIZE);
  hash_squeeze(&c, roots[0], (size_t)T * AIMER_SEED_SIZE);
  hash_ctx_release(&c);
}

/* composite: the epsilons of repetition rep (run_phase_2_and_3 squeezes them in order) */
static void eps_of(uint8_t out[(L + 1) * B], const uint8_t *h1, size_t rep) {
  hash_instance c;
  hash_init(&c);
  hash_update(&c, h1, H);
  hash_final(&c);
  for (size_t i = 0; i <= rep; i++)
    hash_squeeze(&c, out, (L + 1) * B);
  hash_ctx_release(&c);
}

/* composite: the opened parties (phase 4 of crypto_sign_signature_internal) */
static void idx_of(uint8_t idx[T], const uint8_t *h2) {
  hash_instance c;
  hash_init(&c);
  hash_update(&c, h2, H);
  hash_final(&c);
  hash_squeeze(&c, idx, T);
  hash_ctx_release(&c);
  for (size_t i = 0; i < T; i++)
    idx[i] &= (1 << LOGN) - 1;
}

/* composite: one S-box y = x^{-1} (x^{2^e} + 1), written as in aim3_nozeroinpsb and
 * aim3_sbox_outputs. sbox() checks it against aim3_sbox_outputs, x_trace_check against keys */
static void sbox_of(gf y, const gf x, size_t j) {
  gf s, inv;
  gf_copy(s, x);
  gf_inv(inv, s);
  for (size_t e = 0; e < aim3_exponents[j]; e++)
    gf_sqr(s, s);
  s[0] ^= 1;
  gf_mul(y, s, inv);
}

/* composite: S-box inputs of a key (2-conversion-design.md section 7, sbox_values), from the
 * outputs of aim3_sbox_outputs */
static void sbox_values_of(gf x[L + 1], gf y[L + 1], const uint8_t *sk) {
  static _Thread_local aim_lin_t lin;
  gf pt, ct;
  gf_from_bytes(pt, sk);
  gf_from_bytes(ct, sk + B + AIM3_IV_SIZE);
  aim3_generate_linear_secret(&lin, sk + B);
  aim3_sbox_outputs(y, &lin, pt, ct);
  for (size_t i = 0; i < L; i++) {
    lin_mat_vec_mul(x[i], pt, &lin, i);
    gf_add(x[i], x[i], lin.vec_b[i]);
  }
  gf_set0(x[L]);
  for (size_t i = 0; i < L; i++)
    lin_mat_vec_mul_add(x[L], y[i], &lin, i + L);
  gf_add(x[L], x[L], lin.vec_b[L]);
}

/* composite rule of SigningKey::from_bytes (2-conversion-design.md 2.4): the S-box inputs are
 * not zero and ct = AIM3(pt, iv). 0 = accepted */
static int sk_check(const uint8_t *sk, size_t sklen) {
  uint8_t ct[B];
  if (sklen != SKB)
    return 1;
  if (crypto_sign_keypair_internal(ct, sk, sk + B) != 0)
    return 1;
  return memcmp(ct, sk + B + AIM3_IV_SIZE, B) != 0;
}

static void matrix_take(rd_t *r, gf m[NB]) {
  for (size_t i = 0; i < NB; i++)
    take_gf(r, m[i]);
}
static void matrix_put(wr_t *w, gf m[NB]) {
  for (size_t i = 0; i < NB; i++)
    put_gf(w, m[i]);
}

static int gf_eq(const gf a, const gf b) {
  return memcmp(a, b, sizeof(gf)) == 0;
}

/* ---------------------------------------------------------------- the functions */

static int call(const char *f, rd_t *r, wr_t *w) {
#define IS(s) (strcmp(f, s) == 0)
  static _Thread_local uint8_t sig[SIGB];
  static _Thread_local aim_lin_t lin, lin2;
  static _Thread_local uint8_t nodes[2 * NP - 1][AIMER_SEED_SIZE];
  uint8_t pre[256];
  size_t ctxlen, mlen, len;

  if (IS("params")) {
    uint32_t v[] = {SECURITY_BITS, L, T, NP, LOGN, PKB, SKB, SIGB, AIMER_HASH_PREFIX_0};
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++)
      put_u32(w, v[i]);
    for (size_t i = 0; i <= L; i++)
      put_u32(w, (uint32_t)aim3_exponents[i]);
    return 0;
  }

  /* --- entry points */
  if (IS("keypair_internal")) {
    const uint8_t *pt = take(r, B), *iv = take(r, AIM3_IV_SIZE);
    uint8_t ct[B];
    if (r->bad)
      return BAD;
    int ret = crypto_sign_keypair_internal(ct, pt, iv);
    if (ret == 0) {
      put_u8(w, 0);
      put(w, ct, B);
    } else if (ret == -1)
      put_u8(w, 1);
    else
      return SELF;
    return 0;
  }
  if (IS("sign_internal")) {
    const uint8_t *sk = take(r, SKB), *rnd = take(r, SECURITY_BYTES);
    const uint8_t *ctx = take_var(r, &ctxlen), *m = take_var(r, &mlen);
    if (r->bad)
      return BAD;
    if (ctxlen > 255) {
      put_u8(w, 1);
      return 0;
    }
    sign_raw(sig, sk, rnd, pre, prefix_of(pre, ctx, ctxlen), m, mlen);
    put_u8(w, 0);
    put(w, sig, SIGB);
    return 0;
  }
  if (IS("sign_mu")) {
    const uint8_t *sk = take(r, SKB), *rnd = take(r, SECURITY_BYTES), *mu = take(r, H);
    if (r->bad)
      return BAD;
    hk_reset();
    hk.inject = 1;
    hk.inj_mu = mu;
    sign_raw(sig, sk, rnd, (const uint8_t *)"", 1, NULL, 0);
    if (!hk.has_mu)
      return SELF;
    put(w, sig, SIGB);
    return 0;
  }
  if (IS("verify_internal")) {
    const uint8_t *pk = take(r, PKB), *ctx = take_var(r, &ctxlen), *m = take_var(r, &mlen);
    const uint8_t *s = take_var(r, &len);
    if (r->bad)
      return BAD;
    if (ctxlen > 255) {
      put_u8(w, 1);
      return 0;
    }
    int ret = crypto_sign_verify_internal(s, len, m, mlen, pre, prefix_of(pre, ctx, ctxlen), pk);
    put_u8(w, ret != 0);
    return 0;
  }

  /* --- hashes */
  if (IS("mu")) {
    const uint8_t *pk = take(r, PKB), *ctx = take_var(r, &ctxlen), *m = take_var(r, &mlen);
    uint8_t mu[H];
    if (r->bad)
      return BAD;
    if (ctxlen > 255) {
      put_u8(w, 1);
      return 0;
    }
    mu_of(mu, pk, pre, prefix_of(pre, ctx, ctxlen), m, mlen);
    put_u8(w, 0);
    put(w, mu, H);
    return 0;
  }
  if (IS("h3")) {
    const uint8_t *pt = take(r, B), *mu = take(r, H), *rnd = take(r, SECURITY_BYTES);
    uint8_t salt[AIMER_SALT_SIZE], roots[T][AIMER_SEED_SIZE];
    if (r->bad)
      return BAD;
    h3_of(salt, roots, pt, mu, rnd);
    put(w, salt, sizeof salt);
    put(w, roots, sizeof roots);
    return 0;
  }
  if (IS("expand_h1")) {
    const uint8_t *h1 = take(r, H);
    int rep = take_u8(r);
    uint8_t e[(L + 1) * B];
    if (r->bad || rep >= T)
      return BAD;
    eps_of(e, h1, rep);
    put(w, e, sizeof e);
    return 0;
  }
  if (IS("expand_h2")) {
    const uint8_t *h2 = take(r, H);
    uint8_t idx[T];
    if (r->bad)
      return BAD;
    idx_of(idx, h2);
    put(w, idx, T);
    return 0;
  }
  if (IS("commit_and_expand_tape")) {
    const uint8_t *salt = take(r, AIMER_SALT_SIZE);
    int rep = take_u8(r), party = take_u8(r);
    const uint8_t *seed = take(r, AIMER_SEED_SIZE);
    tape_t tape;
    uint8_t commit[H];
    if (r->bad || rep >= T || party >= NP)
      return BAD;
    commit_and_expand_tape(&tape, commit, salt, rep, party, seed);
    put(w, commit, H);
    put(w, &tape, sizeof tape);
    return 0;
  }

  /* --- field */
  if (IS("gf_mul") || IS("gf_sqr") || IS("gf_inv")) {
    for (int k = 0; k < 16; k++) {
      gf a, b, c;
      take_gf(r, a);
      if (IS("gf_mul"))
        take_gf(r, b);
      if (r->bad)
        return BAD;
      if (IS("gf_mul")) {
        gf d;
        gf_mul(c, a, b);
        gf_copy(d, a); /* gf_mul_add must agree */
        gf_mul_add(d, a, b);
        gf_add(d, d, a);
        if (!gf_eq(c, d))
          return SELF;
      } else if (IS("gf_sqr")) {
        gf d;
        gf_sqr(c, a);
        gf_mul(d, a, a); /* squaring is multiplication */
        if (!gf_eq(c, d))
          return SELF;
      } else
        gf_inv(c, a);
      put_gf(w, c);
    }
    return 0;
  }
  if (IS("gf_from_bytes")) {
    for (int k = 0; k < 16; k++) {
      const uint8_t *q = take(r, B);
      gf a;
      if (r->bad)
        return BAD;
      gf_from_bytes(a, q);
      for (size_t i = 0; i < W; i++)
        put_u64(w, a[i]);
    }
    return 0;
  }
  if (IS("gf_to_bytes")) {
    for (int k = 0; k < 16; k++) {
      gf a;
      uint8_t b[B];
      for (size_t i = 0; i < W; i++) {
        const uint8_t *q = take(r, 8);
        a[i] = q ? le64(q) : 0;
      }
      if (r->bad)
        return BAD;
      gf_to_bytes(b, a);
      put(w, b, B);
    }
    return 0;
  }
  if (IS("mul64")) {
    for (int k = 0; k < 64; k++) {
      const uint8_t *q = take(r, 16);
      uint64_t hi, lo;
      if (r->bad)
        return BAD;
      poly64_mul(&hi, &lo, le64(q), le64(q + 8));
      put_u64(w, hi);
      put_u64(w, lo);
    }
    return 0;
  }

  /* --- matrices */
  if (IS("generate_linear")) {
    const uint8_t *iv = take(r, AIM3_IV_SIZE);
    if (r->bad)
      return BAD;
    aim3_generate_linear_public(&lin, iv);
    aim3_generate_linear_secret(&lin2, iv);
    for (size_t e = 0; e < 2 * L; e++) {
      matrix_put(w, lin.mat_A[e]);
      /* the secret copy holds the transposed matrices */
      gf_mat_rowpar_layout(lin2.mat_A[e]);
      if (memcmp(lin.mat_A[e], lin2.mat_A[e], sizeof lin.mat_A[e]) != 0)
        return SELF;
    }
    for (size_t e = 0; e <= L; e++)
      put_gf(w, lin.vec_b[e]);
    return memcmp(lin.vec_b, lin2.vec_b, sizeof lin.vec_b) ? SELF : 0;
  }
  if (IS("mat_vec_mul")) {
    gf v, c1, c2, c3, c4;
    take_gf(r, v);
    matrix_take(r, lin.mat_A[0]);
    if (r->bad)
      return BAD;
    gf_mat_vec_mul(c1, v, (const gf *)lin.mat_A[0]);
    gf_copy(c3, v);
    gf_mat_vec_mul_add(c3, v, (const gf *)lin.mat_A[0]);
    gf_mat_rowpar_layout(lin.mat_A[0]);
    gf_mat_vec_mul_rowpar(c2, v, (const gf *)lin.mat_A[0]);
    gf_copy(c4, v);
    gf_mat_vec_mul_rowpar_add(c4, v, (const gf *)lin.mat_A[0]);
    gf_add(c3, c3, v);
    gf_add(c4, c4, v);
    /* both multiplications of the reference code, and their _add forms */
    if (!gf_eq(c1, c2) || !gf_eq(c1, c3) || !gf_eq(c1, c4))
      return SELF;
    put_gf(w, c1);
    return 0;
  }
  if (IS("transpose")) {
    matrix_take(r, lin.mat_A[0]);
    if (r->bad)
      return BAD;
    gf_mat_rowpar_layout(lin.mat_A[0]);
    matrix_put(w, lin.mat_A[0]);
    return 0;
  }
  if (IS("parity64")) {
    uint64_t s[64];
    for (int i = 0; i < 64; i++) {
      const uint8_t *q = take(r, 8);
      s[i] = q ? le64(q) : 0;
    }
    if (r->bad)
      return BAD;
    put_u64(w, parity_64x64(s));
    return 0;
  }

  /* --- AIM3 */
  if (IS("sbox")) {
    int j = take_u8(r);
    if (r->bad || j > L)
      return BAD;
    /* aim3_sbox_outputs with identity matrices and zero vectors gives the input S-boxes */
    memset(&lin, 0, sizeof lin);
    lin.rowpar = 1;
    for (size_t e = 0; e < L; e++)
      for (size_t i = 0; i < NB; i++)
        lin.mat_A[e][i][i / 64] = (uint64_t)1 << (i % 64);
    for (int k = 0; k < 16; k++) {
      gf x, y, ys[L + 1], zero = {0};
      take_gf(r, x);
      if (r->bad)
        return BAD;
      sbox_of(y, x, j);
      if (j < L) {
        aim3_sbox_outputs(ys, &lin, x, zero);
        if (!gf_eq(ys[j], y))
          return SELF;
      }
      put_gf(w, y);
    }
    return 0;
  }
  if (IS("sbox_values")) {
    const uint8_t *sk = take(r, SKB);
    gf x[L + 1], y[L + 1];
    if (r->bad)
      return BAD;
    sbox_values_of(x, y, sk);
    for (size_t i = 0; i <= L; i++)
      put_gf(w, x[i]);
    for (size_t i = 0; i <= L; i++)
      put_gf(w, y[i]);
    return 0;
  }
  if (IS("mpc")) {
    const uint8_t *iv = take(r, AIM3_IV_SIZE);
    gf ct;
    tape_t tape;
    mult_chk_t m1, m2;
    take_gf(r, ct);
    const uint8_t *tb = take(r, sizeof tape);
    int party = take_u8(r);
    if (r->bad || party >= NP)
      return BAD;
    memcpy(&tape, tb, sizeof tape);
    /* the signer uses the transposed (secret) matrices, the verifier the plain ones */
    aim3_generate_linear_secret(&lin, iv);
    aim3_generate_linear_public(&lin2, iv);
    memset(&m1, 0, sizeof m1);
    memset(&m2, 0, sizeof m2);
    aim3_mpc(&m1, &lin, &tape, ct, party);
    aim3_mpc(&m2, &lin2, &tape, ct, party);
    if (memcmp(&m1, &m2, sizeof m1) != 0)
      return SELF;
    for (size_t i = 0; i <= L; i++)
      put_gf(w, m1.x_shares[i]);
    for (size_t i = 0; i <= L; i++)
      put_gf(w, m1.z_shares[i]);
    for (size_t i = 0; i <= L; i++)
      put_gf(w, m1.b_shares[i]);
    return 0;
  }

  /* --- seed tree */
  if (IS("expand_leaves") || IS("open_path")) {
    const uint8_t *salt = take(r, AIMER_SALT_SIZE);
    int rep = take_u8(r);
    const uint8_t *root = take(r, AIMER_SEED_SIZE);
    int open = IS("open_path"), index = open ? take_u8(r) : 0;
    if (r->bad || rep >= T || index >= NP)
      return BAD;
    expand_tree(nodes, salt, rep, root);
    if (open) {
      uint8_t path[LOGN][AIMER_SEED_SIZE];
      reveal_all_but(path, (const uint8_t (*)[AIMER_SEED_SIZE])nodes, index);
      put(w, path, sizeof path);
      put(w, nodes[NP - 1 + index], AIMER_SEED_SIZE);
    } else
      put(w, nodes[NP - 1], (size_t)NP * AIMER_SEED_SIZE);
    return 0;
  }
  if (IS("reconstruct_leaves")) {
    const uint8_t *salt = take(r, AIMER_SALT_SIZE);
    int rep = take_u8(r);
    const uint8_t *path = take(r, (size_t)LOGN * AIMER_SEED_SIZE);
    int index = take_u8(r);
    if (r->bad || rep >= T || index >= NP)
      return BAD;
    /* zeros instead of the uninitialised heap of the original (AIMER-COMMENT-005); the hidden leaf is
     * output as zeros */
    memset(nodes, 0, sizeof nodes);
    reconstruct_tree(nodes, salt, (const uint8_t (*)[AIMER_SEED_SIZE])path, rep, index);
    memset(nodes[NP - 2 + index], 0, AIMER_SEED_SIZE);
    put(w, nodes[NP - 2], (size_t)NP * AIMER_SEED_SIZE);
    return 0;
  }

  /* --- signing phases: the original signing code with salt, root seeds, mu or h1 replaced */
  if (IS("phase1") || IS("phase2")) {
    int two = IS("phase2");
    const uint8_t *sk = take(r, SKB), *salt = take(r, AIMER_SALT_SIZE);
    const uint8_t *roots = take(r, (size_t)T * AIMER_SEED_SIZE);
    const uint8_t *mu = two ? NULL : take(r, H);
    const uint8_t *deltas = two ? take(r, (size_t)T * DELTAB) : NULL;
    const uint8_t *h1 = two ? take(r, H) : NULL;
    uint8_t zero[SECURITY_BYTES] = {0};
    if (r->bad)
      return BAD;
    hk_reset();
    hk.inject = 1;
    hk.inj_mu = mu;
    hk.inj_salt = salt;
    hk.inj_roots = roots;
    hk.inj_h1 = h1;
    sign_raw(sig, sk, zero, (const uint8_t *)"", 1, NULL, 0);
    if (!hk.has_salt || !hk.has_roots || !hk.has_h1 || !hk.has_h2)
      return SELF;
    const signature_t *s = (const signature_t *)sig;
    if (two) {
      /* the deltas follow from sk, salt and root seeds; others are outside the domain */
      for (size_t i = 0; i < T; i++)
        if (memcmp(deltas + i * DELTAB, s->proofs[i].delta_pt_bytes, DELTAB) != 0)
          return BAD;
      put(w, s->h_2, H);
    } else {
      put(w, s->h_1, H);
      for (size_t i = 0; i < T; i++)
        put(w, s->proofs[i].delta_pt_bytes, DELTAB);
    }
    return 0;
  }

  /* --- public API rules (composite) */
  if (IS("api_generate")) {
    const uint8_t *rb = take_var(r, &len);
    uint8_t pt[B], iv[AIM3_IV_SIZE], ct[B], pk[PKB], sk[SKB];
    if (r->bad)
      return BAD;
    rng_set(rb, len);
    for (;;) { /* the loop of crypto_sign_keypair, stopping when the random bytes run out */
      if (rng_draw(pt, B) || rng_draw(iv, AIM3_IV_SIZE)) {
        put_u8(w, 1);
        return 0;
      }
      int ret = crypto_sign_keypair_internal(ct, pt, iv);
      if (ret == 0)
        break;
      if (ret != -1)
        return SELF;
    }
    size_t drawn = rng_pos;
    rng_set(rb, len);
    if (crypto_sign_keypair(pk, sk) != 0 || rng_failed || rng_pos != drawn)
      return SELF;
    if (memcmp(pk, iv, AIM3_IV_SIZE) || memcmp(pk + AIM3_IV_SIZE, ct, B) || memcmp(sk, pt, B) ||
        memcmp(sk + B, pk, PKB))
      return SELF;
    put_u8(w, 0);
    put(w, pk, PKB);
    put(w, sk, SKB);
    put_u32(w, (uint32_t)drawn);
    return 0;
  }
  if (IS("api_sign_rng") || IS("api_sign_det") || IS("api_sign_parts")) {
    int rngp = IS("api_sign_rng"), parts = IS("api_sign_parts");
    size_t sklen, rl = 0;
    const uint8_t *sk = take_var(r, &sklen);
    const uint8_t *rb = rngp ? take_var(r, &rl) : NULL;
    const uint8_t *ctx = take_var(r, &ctxlen);
    static _Thread_local uint8_t msg[1 << 16];
    const uint8_t *m;
    if (parts) {
      uint32_t np = take_u32(r);
      mlen = 0;
      for (uint32_t i = 0; i < np && !r->bad; i++) {
        const uint8_t *q = take_var(r, &len);
        if (q == NULL || mlen + len > sizeof msg)
          return BAD;
        memcpy(msg + mlen, q, len);
        mlen += len;
      }
      m = msg;
    } else
      m = take_var(r, &mlen);
    uint8_t rnd[SECURITY_BYTES] = {0};
    if (r->bad)
      return BAD;
    if (sk_check(sk, sklen) || ctxlen > 255) {
      put_u8(w, 1);
      return 0;
    }
    if (rngp) {
      rng_set(rb, rl);
      if (rng_draw(rnd, SECURITY_BYTES)) {
        put_u8(w, 1);
        return 0;
      }
    }
    sign_raw(sig, sk, rnd, pre, prefix_of(pre, ctx, ctxlen), m, mlen);
    if (rngp) {
      /* the original randomised API draws the same bytes */
      static _Thread_local uint8_t sig2[SIGB];
      size_t siglen = 0;
      rng_set(rb, rl);
      if (crypto_sign_signature(sig2, &siglen, m, mlen, ctx, ctxlen, sk) != 0 || rng_failed ||
          memcmp(sig, sig2, SIGB) != 0)
        return SELF;
    }
    put_u8(w, 0);
    put(w, sig, SIGB);
    if (rngp)
      put_u32(w, SECURITY_BYTES);
    return 0;
  }
  if (IS("api_verify") || IS("api_verify_parts")) {
    size_t pklen, slen;
    const uint8_t *pk = take_var(r, &pklen), *ctx = take_var(r, &ctxlen);
    static _Thread_local uint8_t msg[1 << 16];
    const uint8_t *m;
    if (IS("api_verify_parts")) {
      uint32_t np = take_u32(r);
      mlen = 0;
      for (uint32_t i = 0; i < np && !r->bad; i++) {
        const uint8_t *q = take_var(r, &len);
        if (q == NULL || mlen + len > sizeof msg)
          return BAD;
        memcpy(msg + mlen, q, len);
        mlen += len;
      }
      m = msg;
    } else
      m = take_var(r, &mlen);
    const uint8_t *s = take_var(r, &slen);
    if (r->bad)
      return BAD;
    /* VerifyingKey and Signature from slices check the length only */
    if (pklen != PKB || slen != SIGB) {
      put_u8(w, 1);
      return 0;
    }
    put_u8(w, crypto_sign_verify(s, slen, m, mlen, ctx, ctxlen, pk) != 0);
    return 0;
  }
  if (IS("sk_from_bytes")) {
    size_t sklen;
    const uint8_t *sk = take_var(r, &sklen);
    if (r->bad)
      return BAD;
    if (sk_check(sk, sklen)) {
      put_u8(w, 1);
      return 0;
    }
    put_u8(w, 0);
    put(w, sk + B, PKB);
    return 0;
  }
  if (IS("vk_from_bytes")) {
    size_t pklen;
    const uint8_t *pk = take_var(r, &pklen);
    if (r->bad)
      return BAD;
    if (pklen != PKB) {
      put_u8(w, 1);
      return 0;
    }
    put_u8(w, 0);
    put(w, pk, PKB);
    return 0;
  }

  /* --- C only: checks of this shim and of C functions our crate does not have */
  if (IS("x_trace_check")) {
    /* one signing call with the hooks recording; the composites must give the same values.
     * Output: one byte, a bit per check that failed */
    const uint8_t *sk = take(r, SKB), *rnd = take(r, SECURITY_BYTES);
    const uint8_t *ctx = take_var(r, &ctxlen), *m = take_var(r, &mlen);
    uint8_t mu[H], salt[AIMER_SALT_SIZE], roots[T][AIMER_SEED_SIZE], e[(L + 1) * B], idx[T];
    uint8_t bad = 0;
    if (r->bad || ctxlen > 255)
      return BAD;
    size_t prelen = prefix_of(pre, ctx, ctxlen);
    hk_reset();
    sign_raw(sig, sk, rnd, pre, prelen, m, mlen);
    const signature_t *s = (const signature_t *)sig;
    mu_of(mu, sk + B, pre, prelen, m, mlen);
    bad |= !hk.has_mu || memcmp(mu, hk.mu, H) ? 1 : 0;
    h3_of(salt, roots, sk, mu, rnd);
    bad |= !hk.has_salt || !hk.has_roots || memcmp(salt, hk.salt, sizeof salt) || memcmp(roots, hk.roots, sizeof roots)
               ? 2
               : 0;
    bad |= !hk.has_h1 || memcmp(hk.h1, s->h_1, H) || memcmp(hk.salt, s->salt, sizeof salt) ? 4 : 0;
    for (size_t i = 0; i < T; i++) {
      eps_of(e, s->h_1, i);
      bad |= hk.neps != T || memcmp(e, hk.eps[i], sizeof e) ? 8 : 0;
    }
    idx_of(idx, s->h_2);
    for (size_t i = 0; i < T; i++)
      hk.idx[i] &= (1 << LOGN) - 1;
    bad |= !hk.has_h2 || !hk.has_idx || memcmp(hk.h2, s->h_2, H) || memcmp(idx, hk.idx, T) ? 16 : 0;
    /* last S-box: for a valid key, sbox(x_L, L) = pt + ct (the feed-forward of AIM3) */
    if (!sk_check(sk, SKB)) {
      gf x[L + 1], y[L + 1], z;
      sbox_values_of(x, y, sk);
      sbox_of(z, x[L], L);
      bad |= gf_eq(z, y[L]) ? 0 : 32;
    }
    /* verification records the same mu */
    hk_reset();
    bad |= crypto_sign_verify_internal(sig, SIGB, m, mlen, pre, prelen, sk + B) != 0 && !sk_check(sk, SKB) ? 64 : 0;
    bad |= !hk.has_mu || memcmp(hk.mu, mu, H) ? 128 : 0;
    put_u8(w, bad);
    return 0;
  }
  if (IS("x_signed_message")) {
    /* crypto_sign and crypto_sign_open round trip; a changed byte is rejected. Output: a bit per
     * failed check */
    const uint8_t *sk = take(r, SKB), *ctx = take_var(r, &ctxlen), *m = take_var(r, &mlen);
    const uint8_t *rb = take(r, SECURITY_BYTES);
    if (r->bad || ctxlen > 255)
      return BAD;
    uint8_t *sm = malloc(mlen + SIGB), *m1 = malloc(mlen + SIGB), bad = 0;
    size_t smlen = 0, mlen1 = 0;
    rng_set(rb, SECURITY_BYTES);
    bad |= crypto_sign(sm, &smlen, m, mlen, ctx, ctxlen, sk) != 0 || smlen != mlen + SIGB ? 1 : 0;
    bad |= crypto_sign_open(m1, &mlen1, sm, smlen, ctx, ctxlen, sk + B) != 0 || mlen1 != mlen ||
                   (mlen && memcmp(m1, m, mlen))
               ? 2
               : 0;
    sm[smlen - 1] ^= 1;
    bad |= crypto_sign_open(m1, &mlen1, sm, smlen, ctx, ctxlen, sk + B) == 0 ? 4 : 0;
    bad |= crypto_sign_open(m1, &mlen1, sm, SIGB - 1, ctx, ctxlen, sk + B) == 0 ? 8 : 0;
    /* context longer than 255 bytes: both refuse */
    static uint8_t big[256];
    bad |= crypto_sign_signature(sig, &smlen, m, mlen, big, 256, sk) == 0 ? 16 : 0;
    bad |= crypto_sign_verify(sig, SIGB, m, mlen, big, 256, sk + B) == 0 ? 32 : 0;
    free(sm);
    free(m1);
    put_u8(w, bad);
    return 0;
  }
  return UNKNOWN;
#undef IS
}

int SHIM_ENTRY(const char *name, const uint8_t *in, size_t inlen, uint8_t *out, size_t cap, size_t *outlen) {
  hk_reset();
  rd_t r = {in, inlen, 0};
  wr_t w = {out, 0, cap, 0};
  int ret = call(name, &r, &w);
  if (ret == 0 && (r.bad || r.n != 0))
    ret = BAD; /* every input byte is read */
  if (ret == 0 && w.over)
    ret = SELF;
  *outlen = w.n;
  return ret;
}
