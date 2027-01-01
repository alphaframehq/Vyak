#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static inline int64_t mix_step(int64_t x, int64_t off) {
    return (x * 17 + off) % 1000003LL;
}

static inline int64_t clamp_nonneg_plus_one(int64_t x) {
    if (x < 0) abort();
    int64_t res = (x % 97LL) + 1;
    if (res < 1) abort();
    return res;
}

int main(void) {
    const int64_t table[8] = {11, 23, 37, 41, 53, 67, 79, 97};
    int64_t acc = 1;
    for (int64_t i = 0; i < 50000; i++) {
        int64_t s1 = table[0] + table[3] + table[7];
        int64_t v = mix_step(acc, s1);
        int64_t b = 0;
        if (v >= 0) {
            b = clamp_nonneg_plus_one(v);
        }
        acc = (v + b + table[5]) % 1000000007LL;
    }
    printf("%lld\n", (long long)acc);
    return 0;
}
