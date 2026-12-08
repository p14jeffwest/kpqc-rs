/* expand_s의 재시도 경로(hwt가 -1을 돌려줄 때 extseed[33]을 늘려 다시 부름)를
 * 강제로 타는 판 (모드마다 컴파일).
 *
 * key.c를 그대로 #include 하되 그 안의 hwt 호출을 갈고리(hook)로 바꾼다. 갈고리는
 * 다항식 i(= extseed[32] / K)마다 fails[i]번 -1을 돌려준 뒤 원본 hwt를 부른다.
 * key.c의 다른 함수는 이름을 바꿔 모드 번역 단위의 것과 겹치지 않게 한다. */

#include "dg.h"
#include "fips202.h"
#include "hwt.h"
#include "key.h"
#include "pack.h"
#include "params.h"
#include "poly.h"
#include "secure_clear.h"
#include <string.h>

/* 매크로를 바꾸기 전에 원본 hwt(모드 번역 단위의 smaugt_<mode>_hwt)를 잡아 둔다. */
static int (*const real_hwt)(int16_t *, const uint8_t *) = hwt;

static uint8_t fails_left[SMAUGT_K];
static uint32_t hook_calls;

static int hwt_hook(int16_t *res, const uint8_t *seed) {
    hook_calls++;
    unsigned int i = seed[SMAUGT_CRYPTO_BYTES] / SMAUGT_K;
    if (i < SMAUGT_K && fails_left[i] > 0) {
        fails_left[i]--;
        return -1; /* 원본 hwt의 실패와 같이 res는 쓰지 않는다 */
    }
    return real_hwt(res, seed);
}

#undef hwt
#define hwt hwt_hook
#undef expand_A
#define expand_A SMAUGT_NAMESPACE(inj_expand_A)
#undef expand_b
#define expand_b SMAUGT_NAMESPACE(inj_expand_b)
#undef expand_s
#define expand_s SMAUGT_NAMESPACE(inj_expand_s)
#undef gen_pub_key
#define gen_pub_key SMAUGT_NAMESPACE(inj_gen_pub_key)

#include "key.c"

void SMAUGT_NAMESPACE(ref_expand_s_forced)(int16_t *s, const uint8_t *seed,
                                           const uint8_t *fails,
                                           uint32_t *calls) {
    for (unsigned int i = 0; i < SMAUGT_K; i++)
        fails_left[i] = fails[i];
    hook_calls = 0;
    expand_s((secret_key *)s, seed);
    *calls = hook_calls;
}
