/* hwt의 SHAKE256 출력을 주입한 판 (모드마다 컴파일).
 *
 * 자연 발생 확률이 무시할 만큼 작은 경로(rej_sample_mod의 난수 소진 → -1)를 강제로
 * 타기 위해, hwt.c를 그대로 #include 하되 shake256_squeeze만 주입 버퍼를 읽는 함수로
 * 바꾼다. 시드 흡수(shake256_init, absorb_once)는 원본대로 실행된다. */

#include "fips202.h"
#include "hwt.h"
#include "params.h"
#include <string.h>

static const uint8_t *inj_stream;
static size_t inj_len, inj_pos;

static void inj_squeeze(uint8_t *out, size_t outlen, keccak_state *state) {
    (void)state;
    for (size_t i = 0; i < outlen; i++)
        out[i] = (inj_pos < inj_len) ? inj_stream[inj_pos++] : 0;
}

#undef shake256_squeeze
#define shake256_squeeze inj_squeeze
#undef hwt
#define hwt SMAUGT_NAMESPACE(hwt_injected)

#include "hwt.c"

int SMAUGT_NAMESPACE(ref_hwt_stream)(int16_t *res, const uint8_t *seed,
                                     const uint8_t *stream, size_t len) {
    inj_stream = stream;
    inj_len = len;
    inj_pos = 0;
    int r = hwt(res, seed);
    inj_stream = NULL;
    inj_len = inj_pos = 0;
    return r;
}
