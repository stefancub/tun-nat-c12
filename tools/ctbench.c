/* ctbench - micro-benchmark of the connection table: lookup and insert cost
 * versus number of tracked connections. Prints CSV: conns,lookup_ns,insert_ns */
#include "common.h"
#include "ct.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>

static double now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e9 + ts.tv_nsec;
}

int main(void)
{
    log_init(LOG_ERROR, NULL);
    static const int sizes[] = { 100, 1000, 10000, 50000, 100000, 200000 };
    printf("conns,lookup_ns,insert_ns\n");
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        int n = sizes[s];
        struct ct_table ct;
        size_t buckets = 1;
        while (buckets < (size_t)n) buckets <<= 1;
        ct_init(&ct, buckets, (size_t)n, 1024, 65535);
        struct tuple *o = malloc(sizeof *o * (size_t)n);
        double t0 = now_ns();
        for (int i = 0; i < n; i++) {
            o[i] = (struct tuple){ 0xc0a80000u | (uint32_t)(i % 250 + 2), 0x08080808u + (uint32_t)(i / 60000),
                                   (uint16_t)(1024 + i % 60000), 443, PROTO_TCP };
            struct tuple r = { o[i].dst, 0xcb007101u, 443, (uint16_t)(i % 65000 + 1), PROTO_TCP };
            r.dst += (uint32_t)(i / 65000);
            ct_create(&ct, &o[i], &r, NAT_SNAT, SIDE_LAN, 0, 0, 0);
        }
        double ins = (now_ns() - t0) / n;
        int rounds = 2000000 / n + 1, dir;
        volatile size_t hit = 0;
        t0 = now_ns();
        for (int k = 0; k < rounds; k++)
            for (int i = 0; i < n; i++)
                hit += ct_lookup(&ct, &o[(i * 7919) % n], &dir) != NULL;
        double look = (now_ns() - t0) / ((double)rounds * n);
        printf("%d,%.1f,%.1f\n", n, look, ins);
        free(o);
        ct_free(&ct);
    }
    return 0;
}
