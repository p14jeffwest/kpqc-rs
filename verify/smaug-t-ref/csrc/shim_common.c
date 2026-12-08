/* 모드와 무관한 부분: randombytes 주입.
 *
 * 원본 randombytes.c(OS 난수) 대신 이 파일의 smaugt_randombytes를 링크한다.
 * 시험이 정한 바이트를 차례로 내주고, 정한 호출에서 실패(-1)를 돌려준다.
 * 전역 상태이므로 Rust 쪽에서 잠금(Mutex)을 잡고 부른다. */

#include "shim.h"
#include <string.h>

static const uint8_t *rng_buf;
static size_t rng_len, rng_pos;
static int32_t rng_fail_call = -1;
static uint32_t rng_calls;

void smaugt_ref_rng_set(const uint8_t *buf, size_t len, int32_t fail_call) {
    rng_buf = buf;
    rng_len = len;
    rng_pos = 0;
    rng_fail_call = fail_call;
    rng_calls = 0;
}

uint32_t smaugt_ref_rng_calls(void) { return rng_calls; }

int smaugt_randombytes(uint8_t *x, size_t xlen);
int smaugt_randombytes(uint8_t *x, size_t xlen) {
    int32_t call = (int32_t)rng_calls++;
    if (call == rng_fail_call)
        return -1;
    if (rng_buf == NULL || rng_len - rng_pos < xlen)
        return -1;
    memcpy(x, rng_buf + rng_pos, xlen);
    rng_pos += xlen;
    return 0;
}
