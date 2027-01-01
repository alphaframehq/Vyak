#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    const int64_t limit = 1000000;
    int64_t *is_prime = (int64_t *)malloc((size_t)(limit + 1) * sizeof(int64_t));
    if (!is_prime) return 1;
    for (int64_t i = 0; i <= limit; i++) {
        is_prime[i] = 1;
    }
    is_prime[0] = 0;
    is_prime[1] = 0;

    for (int64_t p = 2; p * p <= limit; p++) {
        if (is_prime[p] == 1) {
            for (int64_t m = p * p; m <= limit; m += p) {
                is_prime[m] = 0;
            }
        }
    }

    int64_t count = 0;
    int64_t checksum = 0;
    for (int64_t k = 2; k <= limit; k++) {
        if (is_prime[k] == 1) {
            count += 1;
            checksum = (checksum * 131 + k) % 1000000007LL;
        }
    }
    free(is_prime);
    printf("%lld\n%lld\n", (long long)count, (long long)checksum);
    return 0;
}
