/* pkt.h - IPv4/TCP/UDP/ICMP parsing, checksums and header rewriting */
#ifndef TUNNAT_PKT_H
#define TUNNAT_PKT_H

#include "common.h"
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>

#define PROTO_ICMP 1
#define PROTO_TCP 6
#define PROTO_UDP 17

/* A connection tuple. All fields in host byte order.
 * For ICMP echo, sport == dport == echo identifier. */
struct tuple {
    uint32_t src, dst;
    uint16_t sport, dport;
    uint8_t proto;
};

/* A parsed packet. Pointers refer into data[]. */
struct pkt {
    uint8_t *data;          /* start of IP header */
    size_t len;             /* bytes valid in data */
    size_t cap;             /* buffer capacity */
    struct iphdr *ip;
    size_t ihl;             /* IP header length in bytes */
    uint8_t proto;
    uint8_t *l4;            /* transport header */
    size_t l4len;           /* bytes from l4 to end of datagram */
    struct tuple t;
    bool is_fragment;       /* MF set or offset != 0 */
    /* ICMP specifics */
    uint8_t icmp_type, icmp_code;
    bool icmp_is_error;     /* dest-unreach / time-exceeded / param-problem */
    /* TCP specifics */
    uint8_t tcp_flags;      /* FIN=1 SYN=2 RST=4 PSH=8 ACK=16 */
    uint8_t *payload;       /* TCP/UDP payload */
    size_t payload_len;
};

#define TCPF_FIN 0x01
#define TCPF_SYN 0x02
#define TCPF_RST 0x04
#define TCPF_PSH 0x08
#define TCPF_ACK 0x10

/* Parse an IPv4 datagram in place. Returns 0 on success, or a negative
 * value and sets *why to a short reason string. */
int pkt_parse(struct pkt *p, uint8_t *data, size_t len, size_t cap, const char **why);

/* Parse the IP header + first 8 bytes embedded in an ICMP error.
 * On success fills *inner_ip, *inner_l4 (may have < 8 bytes) and *t. */
int pkt_icmp_inner(const struct pkt *p, struct iphdr **inner_ip, uint8_t **inner_l4,
                   size_t *inner_l4len, struct tuple *t);

/* --- checksums (RFC 1071 / RFC 1624) --- */
uint32_t csum_partial(const void *buf, size_t len, uint32_t sum);
uint16_t csum_fold(uint32_t sum);
/* Incremental update of a 16-bit checksum stored in network order at *sum,
 * when a 16/32-bit field changes from old to new (both host order). */
void csum_replace2(uint16_t *sum, uint16_t old_h, uint16_t new_h);
void csum_replace4(uint16_t *sum, uint32_t old_h, uint32_t new_h);
/* Full recomputation. */
void ip_csum_fix(struct iphdr *ip);
void l4_csum_fix(struct pkt *p);       /* TCP, UDP or ICMP of the outer packet */

/* --- header rewriting with incremental checksum updates --- */
void pkt_set_saddr(struct pkt *p, uint32_t a);
void pkt_set_daddr(struct pkt *p, uint32_t a);
void pkt_set_sport(struct pkt *p, uint16_t port);
void pkt_set_dport(struct pkt *p, uint16_t port);
/* Rewrite so that the packet carries tuple *to (only fields that differ). */
void pkt_rewrite(struct pkt *p, const struct tuple *to);
/* Decrement TTL. Returns the TTL before decrement. */
int pkt_dec_ttl(struct pkt *p);

void tuple_invert(const struct tuple *in, struct tuple *out);
bool tuple_eq(const struct tuple *a, const struct tuple *b);
const char *proto_name(int proto);
/* Format "proto src:sport -> dst:dport" */
char *tuple_str(const struct tuple *t, char *buf, size_t n);

#endif
