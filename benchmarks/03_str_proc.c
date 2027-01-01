#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const char *raw = "  vyak-panini::\xce\xb1\xce\xb2\xce\xb3::utf8  ";
    const char *pat = "utf8";
    const char *rep = "wasm32";
    const char *suf = "::step";
    size_t pat_len = 4, rep_len = 6, suf_len = 6;

    int64_t hits = 0;
    int64_t acc = 0;
    for (int iter = 0; iter < 400; iter++) {
        size_t len = strlen(raw);
        size_t start = 0;
        while (start < len && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\n' || raw[start] == '\r')) {
            start++;
        }
        while (len > start && (raw[len - 1] == ' ' || raw[len - 1] == '\t' || raw[len - 1] == '\n' || raw[len - 1] == '\r')) {
            len--;
        }
        char buf[256];
        size_t out_len = 0;
        size_t i = start;
        while (i < len) {
            if (i + pat_len <= len && memcmp(raw + i, pat, pat_len) == 0) {
                memcpy(buf + out_len, rep, rep_len);
                out_len += rep_len;
                i += pat_len;
            } else {
                buf[out_len++] = raw[i++];
            }
        }
        memcpy(buf + out_len, suf, suf_len);
        out_len += suf_len;
        buf[out_len] = '\0';
        if (strstr(buf, "wasm32") != NULL) {
            hits += 1;
        }
        for (size_t j = 0; j < out_len; j++) {
            acc = (acc * 31 + (int64_t)(unsigned char)buf[j]) % 1000000007LL;
        }
    }
    printf("%lld\n%lld\n", (long long)hits, (long long)acc);
    return 0;
}
