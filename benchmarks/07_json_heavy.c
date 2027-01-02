#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum { V_STR, V_RAW, V_OBJ } JKind;

typedef struct JVal JVal;
typedef struct {
    char *key;
    JVal *val;
} JEntry;

struct JVal {
    JKind kind;
    char *str;
    JEntry *entries;
    size_t count;
};

typedef struct {
    const char *s;
    size_t p;
} JParser;

static void skip_ws(JParser *jp) {
    while (jp->s[jp->p] == ' ' || jp->s[jp->p] == '\t' || jp->s[jp->p] == '\r' || jp->s[jp->p] == '\n') {
        jp->p++;
    }
}

static char *parse_jstr(JParser *jp) {
    if (jp->s[jp->p] != '"') return NULL;
    jp->p++;
    size_t start = jp->p;
    while (jp->s[jp->p] && jp->s[jp->p] != '"') {
        if (jp->s[jp->p] == '\\' && jp->s[jp->p + 1]) jp->p += 2;
        else jp->p++;
    }
    size_t len = jp->p - start;
    if (jp->s[jp->p] == '"') jp->p++;
    char *out = (char *)malloc(len + 1);
    memcpy(out, jp->s + start, len);
    out[len] = '\0';
    return out;
}

static int cmp_entry(const void *a, const void *b) {
    const JEntry *ea = (const JEntry *)a;
    const JEntry *eb = (const JEntry *)b;
    return strcmp(ea->key, eb->key);
}

static JVal *parse_jval(JParser *jp) {
    skip_ws(jp);
    JVal *v = (JVal *)calloc(1, sizeof(JVal));
    if (jp->s[jp->p] == '"') {
        v->kind = V_STR;
        v->str = parse_jstr(jp);
        return v;
    }
    if (jp->s[jp->p] == '{') {
        jp->p++;
        v->kind = V_OBJ;
        size_t cap = 8;
        v->entries = (JEntry *)malloc(cap * sizeof(JEntry));
        skip_ws(jp);
        if (jp->s[jp->p] == '}') {
            jp->p++;
            return v;
        }
        while (jp->s[jp->p]) {
            skip_ws(jp);
            char *k = parse_jstr(jp);
            skip_ws(jp);
            if (jp->s[jp->p] == ':') jp->p++;
            JVal *sub = parse_jval(jp);
            if (v->count == cap) {
                cap *= 2;
                v->entries = (JEntry *)realloc(v->entries, cap * sizeof(JEntry));
            }
            v->entries[v->count].key = k;
            v->entries[v->count].val = sub;
            v->count++;
            skip_ws(jp);
            if (jp->s[jp->p] == ',') {
                jp->p++;
            } else {
                if (jp->s[jp->p] == '}') jp->p++;
                break;
            }
        }
        qsort(v->entries, v->count, sizeof(JEntry), cmp_entry);
        return v;
    }
    v->kind = V_RAW;
    size_t start = jp->p;
    while (jp->s[jp->p] && jp->s[jp->p] != ',' && jp->s[jp->p] != '}' && jp->s[jp->p] != ']') {
        jp->p++;
    }
    size_t len = jp->p - start;
    v->str = (char *)malloc(len + 1);
    memcpy(v->str, jp->s + start, len);
    v->str[len] = '\0';
    return v;
}

static size_t emit_jval(const JVal *v, char *buf, size_t pos) {
    if (v->kind == V_STR) {
        buf[pos++] = '"';
        size_t l = strlen(v->str);
        memcpy(buf + pos, v->str, l);
        pos += l;
        buf[pos++] = '"';
        return pos;
    }
    if (v->kind == V_RAW) {
        size_t l = strlen(v->str);
        memcpy(buf + pos, v->str, l);
        return pos + l;
    }
    buf[pos++] = '{';
    for (size_t i = 0; i < v->count; i++) {
        if (i > 0) buf[pos++] = ',';
        buf[pos++] = '"';
        size_t kl = strlen(v->entries[i].key);
        memcpy(buf + pos, v->entries[i].key, kl);
        pos += kl;
        buf[pos++] = '"';
        buf[pos++] = ':';
        pos = emit_jval(v->entries[i].val, buf, pos);
    }
    buf[pos++] = '}';
    return pos;
}

static void free_jval(JVal *v) {
    if (!v) return;
    if (v->kind == V_OBJ) {
        for (size_t i = 0; i < v->count; i++) {
            free(v->entries[i].key);
            free_jval(v->entries[i].val);
        }
        free(v->entries);
    } else {
        free(v->str);
    }
    free(v);
}

static size_t lookup_len(const char *src, const char *key, const char *expected) {
    JParser jp = { src, 0 };
    JVal *root = parse_jval(&jp);
    const char *value = NULL;
    if (root && root->kind == V_OBJ) {
        for (size_t i = 0; i < root->count; i++) {
            if (strcmp(root->entries[i].key, key) == 0) {
                value = root->entries[i].val->str;
                break;
            }
        }
    }
    if (!value || (expected && strcmp(value, expected) != 0)) {
        free_jval(root);
        exit(2);
    }
    size_t out = strlen(value);
    free_jval(root);
    return out;
}

int main(void) {
    const char *payload = "{\"zeta\":99,\"nested\":{\"b\":2,\"a\":\"alpha\"},\"role\":\"karana\",\"alpha\":1,\"meta\":{\"k\":7,\"id\":\"vk-01\"}}";
    int64_t total_len = 0;
    int64_t acc = 0;
    char canon[256];
    for (int64_t i = 0; i < 10000; i++) {
        JParser jp = { payload, 0 };
        JVal *v = parse_jval(&jp);
        size_t len = emit_jval(v, canon, 0);
        canon[len] = '\0';
        free_jval(v);
        if (i == 0) {
            static const char expected[] = "{\"alpha\":1,\"meta\":{\"id\":\"vk-01\",\"k\":7},\"nested\":{\"a\":\"alpha\",\"b\":2},\"role\":\"karana\",\"zeta\":99}";
            if (len != sizeof(expected) - 1 || memcmp(canon, expected, len) != 0) return 2;
        }
        size_t role_len = lookup_len(canon, "role", i == 0 ? "karana" : NULL);
        size_t z_len = lookup_len(canon, "zeta", i == 0 ? "99" : NULL);
        total_len += (int64_t)len;
        acc = (acc * 131 + (int64_t)role_len + (int64_t)z_len + i) % 1000000007LL;
    }
    printf("%lld\n%lld\n", (long long)total_len, (long long)acc);
    return 0;
}
