/* gw.h - the packet-processing core of the gateway (independent of TUN I/O) */
#ifndef TUNNAT_GW_H
#define TUNNAT_GW_H

#include "common.h"
#include "config.h"
#include "ct.h"
#include <stdio.h>

struct gw_stats {
    uint64_t rx[2], tx[2];
    uint64_t drop_invalid, drop_spoof, drop_filter, drop_nomatch, drop_ttl, drop_full, drop_frag;
    uint64_t rejected, local_in, local_unhandled, icmp_sent, icmp_related, alg_rewrites, tx_errors;
};

struct gw;
/* Output callback: deliver a datagram to one side (TUN write in the daemon,
 * a capture buffer in tests). */
typedef void (*gw_emit_fn)(struct gw *g, int side, const uint8_t *data, size_t len);

struct gw {
    struct config cfg;
    struct ct_table ct;
    struct gw_stats st;
    gw_emit_fn emit;
    void *user;
    int64_t started;
};

int gw_init(struct gw *g, const struct config *cfg, gw_emit_fn emit, void *user);
void gw_free(struct gw *g);
/* Process one datagram read from 'side'. buf must have room for cap bytes. */
void gw_process(struct gw *g, int side, uint8_t *buf, size_t len, size_t cap);
/* Periodic housekeeping (expire connections). */
void gw_tick(struct gw *g);
/* Replace rules/forwards/timeouts from a new config (interfaces and
 * addresses must stay the same). Returns 0 or -1 with err filled. */
int gw_reload(struct gw *g, const struct config *ncfg, char *err, size_t errlen);

void gw_dump_stats(struct gw *g, FILE *f);
void gw_dump_rules(struct gw *g, FILE *f);

#endif
