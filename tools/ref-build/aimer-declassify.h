/* 원본 common/crypto_declassify.h의 빈 매크로를 valgrind 요청으로 바꾼다 (aimer-probe.sh). */
#ifndef PQCLEAN_CRYPTO_DECLASSIFY
#define PQCLEAN_CRYPTO_DECLASSIFY
#include <valgrind/memcheck.h>
#define crypto_declassify(x, y) ((void)VALGRIND_MAKE_MEM_DEFINED((x), (y)))
#endif
