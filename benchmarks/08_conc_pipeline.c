#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

#define CAP 16

typedef struct {
    int64_t buf[CAP];
    int head, tail, count;
    pthread_mutex_t mtx;
    pthread_cond_t not_full;
    pthread_cond_t not_empty;
} Chan;

static void chan_init(Chan *c) {
    c->head = c->tail = c->count = 0;
    pthread_mutex_init(&c->mtx, NULL);
    pthread_cond_init(&c->not_full, NULL);
    pthread_cond_init(&c->not_empty, NULL);
}

static void chan_send(Chan *c, int64_t v) {
    pthread_mutex_lock(&c->mtx);
    while (c->count == CAP) {
        pthread_cond_wait(&c->not_full, &c->mtx);
    }
    c->buf[c->tail] = v;
    c->tail = (c->tail + 1) % CAP;
    c->count++;
    pthread_cond_signal(&c->not_empty);
    pthread_mutex_unlock(&c->mtx);
}

static int64_t chan_recv(Chan *c) {
    pthread_mutex_lock(&c->mtx);
    while (c->count == 0) {
        pthread_cond_wait(&c->not_empty, &c->mtx);
    }
    int64_t v = c->buf[c->head];
    c->head = (c->head + 1) % CAP;
    c->count--;
    pthread_cond_signal(&c->not_full);
    pthread_mutex_unlock(&c->mtx);
    return v;
}

static int64_t work_hash(int64_t seed, int64_t rounds) {
    int64_t h = (seed * 131 + 17) % 1000000007LL;
    for (int64_t r = 0; r < rounds; r++) {
        h = (h * 1103515245LL + 12345LL) % 1000000007LL;
    }
    return h;
}

typedef struct {
    Chan *in1;
    Chan *in2;
    Chan *out1;
    Chan *out2;
    int64_t items;
    int64_t rounds;
    int64_t final_count;
    int64_t final_checksum;
} PipeArgs;

static void *producer_fn(void *arg) {
    PipeArgs *a = (PipeArgs *)arg;
    for (int64_t k = 1; k <= a->items; k++) {
        chan_send(a->in1, k);
        chan_send(a->in2, k + 10000);
    }
    chan_send(a->in1, -1);
    chan_send(a->in2, -1);
    return NULL;
}

typedef struct {
    Chan *in;
    Chan *out;
    int64_t rounds;
} WorkerArgs;

static void *worker_fn(void *arg) {
    WorkerArgs *w = (WorkerArgs *)arg;
    while (1) {
        int64_t v = chan_recv(w->in);
        if (v < 0) {
            chan_send(w->out, -1);
            break;
        }
        chan_send(w->out, work_hash(v, w->rounds));
    }
    return NULL;
}

static void *consumer_fn(void *arg) {
    PipeArgs *a = (PipeArgs *)arg;
    int64_t total_acc = 0;
    int64_t n = 0;
    while (1) {
        int64_t x = chan_recv(a->out1);
        int64_t y = chan_recv(a->out2);
        if (x < 0 || y < 0) break;
        total_acc = (total_acc * 31 + x + y) % 1000000007LL;
        n += 2;
    }
    a->final_count = n;
    a->final_checksum = total_acc;
    return NULL;
}

int main(void) {
    Chan in1, in2, out1, out2;
    chan_init(&in1);
    chan_init(&in2);
    chan_init(&out1);
    chan_init(&out2);

    PipeArgs pa = { &in1, &in2, &out1, &out2, 200, 500, 0, 0 };
    WorkerArgs w1 = { &in1, &out1, 500 };
    WorkerArgs w2 = { &in2, &out2, 500 };

    pthread_t tp, t1, t2, tc;
    pthread_create(&tp, NULL, producer_fn, &pa);
    pthread_create(&t1, NULL, worker_fn, &w1);
    pthread_create(&t2, NULL, worker_fn, &w2);
    pthread_create(&tc, NULL, consumer_fn, &pa);

    pthread_join(tp, NULL);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(tc, NULL);

    printf("%lld\n%lld\n", (long long)pa.final_count, (long long)pa.final_checksum);
    return 0;
}
