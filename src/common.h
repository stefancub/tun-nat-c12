/* common.h - shared definitions for tunnat
 *
 * tunnat is a user-space NAT gateway and stateful firewall built on two
 * TUN interfaces (one facing the LAN, one facing the WAN).
 */
#ifndef TUNNAT_COMMON_H
#define TUNNAT_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <time.h>

#define TUNNAT_VERSION "1.0"

/* The two sides of the gateway. */
enum side { SIDE_LAN = 0, SIDE_WAN = 1 };

/* Packet buffer size: largest IPv4 datagram plus room for ALG growth. */
#define PKT_BUF_SIZE 65600

static inline const char *side_name(int s) { return s == SIDE_LAN ? "lan" : "wan"; }

/* Monotonic time in milliseconds. */
static inline int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Format a host-order IPv4 address into buf (at least 16 bytes). */
const char *ip_str(uint32_t addr, char *buf);
/* Parse dotted quad into host-order address. Returns 0 on success. */
int ip_parse(const char *s, uint32_t *addr);
/* Parse "a.b.c.d/n" (or plain address = /32). Host order addr and mask. */
int cidr_parse(const char *s, uint32_t *addr, uint32_t *mask);
static inline uint32_t prefix_to_mask(int n) { return n <= 0 ? 0 : (n >= 32 ? 0xffffffffu : ~((1u << (32 - n)) - 1)); }

#endif
