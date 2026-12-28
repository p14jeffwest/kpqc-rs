/* Classifies inputs just outside the domains of shim_mode.c (ADR-0023 D-1): does the C code really
 * have undefined behaviour there? Built and run by verify/scripts/haetae-c-check.sh probe with
 * UBSan; every report must come from the function named before it. Not part of the crate build.
 * The last inputs are values at the edge inside the domain: they must give no report. */
#define SHIM_DOMAIN_OFF
#define SHIM_ENTRY probe_entry
#include "shim_mode.c"
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static uint8_t in[64 * 1024], out[64 * 1024];

/* polys polynomials filled with v (only the first `first` ones; the others are 0) */
static void run(const char *tag, const char *name, int polys, int first, int64_t v, size_t extra) {
  size_t n = 0, ol;
  for (int i = 0; i < polys * N; i++, n += 4) {
    int32_t x = i < first * N ? (int32_t)v : 0;
    memcpy(in + n, &x, 4);
  }
  memset(in + n, 0, extra);
  fprintf(stderr, "== %s %s %lld\n", tag, name, (long long)v);
  /* UBSan reports a place once per process, so every input gets its own */
  fflush(stderr);
  pid_t pid = fork();
  if (pid == 0) {
    if (probe_entry(name, in, n + extra, out, sizeof out, &ol) != SHIM_OK)
      fprintf(stderr, "bad input\n");
    _exit(0);
  }
  int st = -1;
  if (pid < 0 || waitpid(pid, &st, 0) != pid || st != 0)
    fprintf(stderr, "bad input: status %d\n", st);
}

int main(void) {
  const int64_t q = HAETAE_Q, h = HAETAE_HALF_ALPHA_HINT;
  struct { const char *name; int polys, first; int64_t lo, hi; size_t extra; } t[] = {
      {"poly_ntt", 1, 1, -(I32MAX - 8 * q), I32MAX - 8 * q, 0},
      {"poly_invntt_tomont", 1, 1, -((1 << 23) - 1), (1 << 23) - 1, 0},
      {"poly_highbits", 1, 1, I32MIN, I32MAX - 128, 0},
      {"poly_highbits_hint", 1, 1, I32MIN, I32MAX - h, 0},
      {"poly_fromcrt0", 1, 1, I32MIN, I32MAX - q, 0},
      {"poly_decompose_vk", 1, 1, I32MIN, I32MAX - 1, 0},
      {"poly_csub_dq2alpha", 1, 1, I32MIN + (HAETAE_DQ - 2) / HAETAE_ALPHA_HINT, I32MAX, 0},
      {"polyfix_round", 1, 1, I32MIN, I32MAX - HAETAE_LNHALF, 0},
      {"encode_hb_z1", L, L, I32MIN, I32MAX - OFFSET_HB_Z1, 0},
      {"pack_challenge_input", K + 1, K, 0, (1 << 23) - 1, 0},
      {"fft", 1, 1, -64, 64, 0},
      {"sk_singular_value", M + K, M + K, -64, 64, 0},
  };
  for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
    if (t[i].hi < I32MAX)
      run("outside", t[i].name, t[i].polys, t[i].first, t[i].hi + 1, t[i].extra);
    if (t[i].lo > I32MIN)
      run("outside", t[i].name, t[i].polys, t[i].first, t[i].lo - 1, t[i].extra);
  }
  for (int e = 7; e < 31; e++) { /* where fft and the singular value start to overflow */
    run("grow", "fft", 1, 1, INT64_C(1) << e, 0);
    run("grow", "sk_singular_value", M + K, M + K, INT64_C(1) << e, 0);
  }
  for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
    run("inside", t[i].name, t[i].polys, t[i].first, t[i].hi, t[i].extra);
    run("inside", t[i].name, t[i].polys, t[i].first, t[i].lo, t[i].extra);
  }
  /* empty message given as NULL, as a caller of the C API may do */
  uint8_t vk[PKB], sk[SKB], sig[SIGB], seed[SEEDB] = {1};
  size_t sl;
  fprintf(stderr, "== null message\n");
  crypto_sign_keypair_internal(vk, sk, seed);
  rng_set(seed, SEEDB);
  crypto_sign_signature(sig, &sl, NULL, 0, NULL, 0, sk);
  fprintf(stderr, "verify %d\n", crypto_sign_verify(sig, sl, NULL, 0, NULL, 0, vk));
  /* mul64 and sq64 without __int128: operands where the middle sum carries out of 64 bits */
  uint64_t r[2];
  mul64(r, UINT64_MAX, UINT64_MAX);
  fprintf(stderr, "== mul64(2^64-1, 2^64-1) = %016llx %016llx\n", (unsigned long long)r[1], (unsigned long long)r[0]);
  sq64(r, UINT64_MAX);
  fprintf(stderr, "== sq64(2^64-1) = %016llx %016llx\n", (unsigned long long)r[1], (unsigned long long)r[0]);
  return 0;
}
