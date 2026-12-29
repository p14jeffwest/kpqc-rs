/* AIMer C 참조 코드 측정기 (aimer-probe.sh가 빌드한다). 원본 소스는 고치지 않는다.
 *   mem  : 연산별 스택 최고 사용량, 힙 최고 사용량, 남은 비밀값 검사
 *   time : 연산별 CPU 시간 (최솟값/중앙값. 다른 부하가 있으면 최솟값을 본다)
 *   ct   : valgrind memcheck에서 실행. 비밀값을 "정의되지 않음"으로 표시한다.
 *          원본의 crypto_declassify 지점은 -include aimer-declassify.h로 살린다.
 *   ct0  : ct의 대조군. 비밀 표시를 끈다 (남는 오류는 비밀과 무관하다)
 *   tree : 검증의 reconstruct_tree가 채워지지 않은 노드를 해시하는지 센다 (valgrind에서 실행)
 */
#define _GNU_SOURCE
#include "api.h"
#include "aim3.h"
#include "sign.h"
#include "common/rng.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <valgrind/memcheck.h>

#define STK (16u << 20)
static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
static uint8_t sig[CRYPTO_BYTES], msg[64];
static size_t siglen;

static size_t heap_now, heap_peak;
static int track, freed_pt;
static unsigned long undef_hash, all_hash;
static int tree_mode, ct_mode, rnd_calls;

void *__real_malloc(size_t);
void __real_free(void *);
void *__wrap_malloc(size_t n)
{
  uint8_t *p = __real_malloc(n + 16);
  if (!p) return NULL;
  memcpy(p, &n, sizeof n);
  if (track) { heap_now += n; if (heap_now > heap_peak) heap_peak = heap_now; }
  return p + 16;
}
/* gcc는 malloc 뒤 memset 0을 calloc으로 합친다 */
void *__wrap_calloc(size_t a, size_t b)
{
  uint8_t *p = __wrap_malloc(a * b);
  if (p) for (volatile uint8_t *q = p; q < p + a * b; q++) *q = 0;
  return p;
}
void __wrap_free(void *q)
{
  if (!q) return;
  uint8_t *p = (uint8_t *)q - 16;
  size_t n;
  memcpy(&n, p, sizeof n);
  if (track)
  {
    heap_now -= n;
    if (memmem(q, n, sk, SECURITY_BYTES)) freed_pt++;
  }
  __real_free(p);
}

/* 비밀 난수 표시: 키 생성의 pt(첫 호출), 서명의 rnd. iv는 공개다. */
int __real_randombytes(unsigned char *, unsigned long long);
int __wrap_randombytes(unsigned char *x, unsigned long long n)
{
  int r = __real_randombytes(x, n);
  if (ct_mode && rnd_calls++ == 0) (void)VALGRIND_MAKE_MEM_UNDEFINED(x, n);
  return r;
}

void __real_hash_absorb(void *, const uint8_t *, size_t);
void __wrap_hash_absorb(void *c, const uint8_t *d, size_t n)
{
  if (tree_mode)
  {
    all_hash++;
    if (n && VALGRIND_CHECK_MEM_IS_DEFINED(d, n)) undef_hash++;
  }
  __real_hash_absorb(c, d, n);
}

static void op_nop(void) {}
static void op_keygen(void) { if (crypto_sign_keypair(pk, sk)) abort(); }
static void op_sign(void)
{
  if (crypto_sign_signature(sig, &siglen, msg, sizeof msg, NULL, 0, sk)) abort();
}
static void op_verify(void)
{
  if (crypto_sign_verify(sig, siglen, msg, sizeof msg, NULL, 0, pk)) abort();
}

static void *tramp(void *f) { ((void (*)(void))(uintptr_t)f)(); return NULL; }
static int count_pat(const uint8_t *h, size_t n, const uint8_t *p, size_t m)
{
  int c = 0;
  const uint8_t *e = h + n;
  while ((h = memmem(h, (size_t)(e - h), p, m))) { c++; h++; }
  return c;
}
/* 칠한 스택에서 op을 돌리고 최고 사용량을 돌려준다. left: 스택에 남은 pt 사본 수 */
static size_t stack_of(void (*op)(void), int *left)
{
  uint8_t *s = aligned_alloc(4096, STK);
  pthread_attr_t a;
  pthread_t t;
  size_t i = 0;
  memset(s, 0xA5, STK);
  pthread_attr_init(&a);
  pthread_attr_setstack(&a, s, STK);
  if (pthread_create(&t, &a, tramp, (void *)(uintptr_t)op)) abort();
  pthread_join(t, NULL);
  while (i < STK && s[i] == 0xA5) i++;
  if (left) *left = count_pat(s, STK, sk, SECURITY_BYTES);
  __real_free(s);
  return STK - i;
}

static int cmpd(const void *a, const void *b)
{
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}
static double best;
static double med(void (*op)(void), double budget)
{
  static double v[20000];
  size_t n = 0;
  double tot = 0;
  while ((tot < budget || n < 5) && n < 20000)
  {
    struct timespec a, b;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &a);
    op();
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &b);
    v[n] = (double)(b.tv_sec - a.tv_sec) * 1e3 + (double)(b.tv_nsec - a.tv_nsec) / 1e6;
    tot += v[n++];
  }
  qsort(v, n, sizeof *v, cmpd);
  best = v[0];
  return v[n / 2];
}

int main(int argc, char **argv)
{
  unsigned char ent[48];
  for (int i = 0; i < 48; i++) ent[i] = (unsigned char)i;
  randombytes_init(ent, NULL, 256);
  const char *mode = argc > 1 ? argv[1] : "mem";
  if (!strcmp(mode, "mem"))
  {
    size_t base = stack_of(op_nop, NULL), st[3], hp[3];
    int left[3], fr[3];
    void (*ops[3])(void) = {op_keygen, op_sign, op_verify};
    track = 1;
    for (int i = 0; i < 3; i++)
    {
      heap_now = heap_peak = 0; freed_pt = 0;
      st[i] = stack_of(ops[i], &left[i]) - base;
      hp[i] = heap_peak; fr[i] = freed_pt;
    }
    printf("%-10s stack k/s/v %zu %zu %zu | heap %zu %zu %zu | pt copies left on stack %d %d | freed heap blocks holding pt %d %d\n",
           CRYPTO_ALGNAME, st[0], st[1], st[2], hp[0], hp[1], hp[2], left[0], left[1], fr[0], fr[1]);
    printf("%-10s sizeof lin %zu nodes %zu commits %zu mult_chk %zu alpha %zu v %zu sig %zu\n",
           CRYPTO_ALGNAME, sizeof(aim_lin_t), (size_t)AIMER_T * (2 * AIMER_N - 1) * AIMER_SEED_SIZE,
           (size_t)AIMER_T * AIMER_N * AIMER_COMMIT_SIZE, sizeof(mult_chk_t) * AIMER_T * AIMER_N,
           sizeof(gf) * (AIMER_L + 1) * AIMER_N * AIMER_T, sizeof(gf) * AIMER_N * AIMER_T, sizeof(signature_t));
  }
  else if (!strcmp(mode, "time"))
  {
    double k = med(op_keygen, 200), kb = best;
    double g = med(op_sign, 1500), gb = best;
    double v = med(op_verify, 1500), vb = best;
    printf("%-10s ms min/median: keygen %.3f/%.3f sign %.3f/%.3f verify %.3f/%.3f\n",
           CRYPTO_ALGNAME, kb, k, gb, g, vb, v);
  }
  else if (!strcmp(mode, "ct") || !strcmp(mode, "ct0"))
  {
    int mark = !strcmp(mode, "ct"); /* ct0: 비밀 표시를 끈 대조군 */
    ct_mode = mark; rnd_calls = 0;
    op_keygen();
    (void)VALGRIND_MAKE_MEM_DEFINED(pk, sizeof pk);
    (void)VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
    unsigned long kg = VALGRIND_COUNT_ERRORS;
    if (mark) (void)VALGRIND_MAKE_MEM_UNDEFINED(sk, SECURITY_BYTES);
    rnd_calls = 0;
    op_sign();
    printf("%-10s ct errors: keygen %lu sign %lu\n", CRYPTO_ALGNAME, kg,
           (unsigned long)VALGRIND_COUNT_ERRORS - kg);
  }
  else if (!strcmp(mode, "tree"))
  {
    op_keygen(); op_sign();
    tree_mode = 1; op_verify(); tree_mode = 0;
    printf("%-10s verify: hash inputs %lu, with uninitialised bytes %lu\n", CRYPTO_ALGNAME, all_hash, undef_hash);
  }
  return 0;
}
