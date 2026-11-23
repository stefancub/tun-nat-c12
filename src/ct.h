/* ct.h - connection tracking, NAT port allocation, expectations, seq adjust */
#ifndef TUNNAT_CT_H
#define TUNNAT_CT_H

#include "common.h"
#include "pkt.h"
#include "config.h"
#include <stdio.h>

enum ct_dir { DIR_ORIG = 0, DIR_REPLY = 1 };

enum tcp_ct_state {
    TCS_NONE, TCS_SYN_SENT, TCS_SYN_RECV, TCS_ESTABLISHED, TCS_FIN_WAIT,
    TCS_CLOSE_WAIT, TCS_LAST_ACK, TCS_TIME_WAIT, TCS_CLOSE
};

#define CTF_SEEN_REPLY 0x01
#define CTF_ASSURED 0x02
#define CTF_RELATED 0x04     /* created from an expectation */
#define CTF_FTP 0x08         /* FTP control connection (ALG active) */

#define NAT_SNAT 0x01
#define NAT_DNAT 0x02

/* TCP sequence-number adjustment after the ALG changed payload length
 * (same scheme as Linux nf_conntrack_seqadj). Per direction. */
struct seqadj {
    bool active;
    uint32_t corr_pos;          /* raw seq of the segment that was resized */
    int32_t off_before;         /* offset for seq <= corr_pos */
    int32_t off_after;          /* offset for seq >  corr_pos */
};

struct conn;

struct ct_node {
    struct ct_node *next;
    struct conn *c;
    uint8_t dir;
};

struct conn {
    uint64_t id;
    struct tuple t[2];          /* t[DIR_ORIG] as first seen, t[DIR_REPLY] as replies will look */
    struct ct_node hn[2];
    struct conn *prev, *next;   /* list of all connections */
    uint8_t nat;                /* NAT_SNAT / NAT_DNAT */
    uint8_t flags;
    uint8_t tcp_state;
    uint8_t fin_seen;           /* bit per direction */
    uint8_t origin;             /* SIDE_LAN or SIDE_WAN: where the first packet came from */
    uint16_t nat_port;          /* reserved public port (released on destroy) */
    uint8_t nat_proto;
    int64_t created, expires, last_seen;
    uint64_t pkts[2], bytes[2];
    uint64_t master_id;         /* for related connections */
    struct seqadj seqadj[2];
    /* FTP ALG: remember last rewrite so retransmissions are mangled identically */
    bool alg_valid;
    uint32_t alg_seq;
    uint16_t alg_port;
};

struct expect {
    struct expect *next;
    uint64_t id, master_id;
    uint8_t proto;
    uint32_t src;               /* remote that may connect (0 = any) */
    uint32_t dst;               /* public address */
    uint16_t dport;             /* public port (reserved) */
    uint32_t to_ip;
    uint16_t to_port;
    int64_t expires;
    char what[24];
};

struct ct_table {
    struct ct_node **buckets;
    size_t nbuckets;
    struct conn *head;
    size_t count, max;
    uint16_t *portref[3];       /* reference counts per public port: tcp, udp, icmp */
    uint16_t port_lo, port_hi;
    uint32_t cursor[3];
    uint32_t seed;
    struct expect *expects;
    size_t nexpect;
    uint64_t next_id;
    /* statistics */
    uint64_t st_created, st_expired, st_full, st_clash, st_expect_hit;
};

int ct_init(struct ct_table *ct, size_t nbuckets, size_t max, uint16_t port_lo, uint16_t port_hi);
void ct_free(struct ct_table *ct);

struct conn *ct_lookup(struct ct_table *ct, const struct tuple *t, int *dir);
/* Create and insert. reply must already contain the NAT'ed tuple.
 * nat_port (if nonzero) must have been reserved by the caller; ownership
 * passes to the connection. Returns NULL if the table is full or the reply
 * tuple clashes with an existing connection. */
struct conn *ct_create(struct ct_table *ct, const struct tuple *orig, const struct tuple *reply,
                       uint8_t nat, int origin, uint8_t nat_proto, uint16_t nat_port, int64_t now);
void ct_destroy(struct ct_table *ct, struct conn *c);
void ct_flush(struct ct_table *ct);
/* Remove expired connections and expectations. Returns number removed. */
int ct_gc(struct ct_table *ct, int64_t now);

/* Update state machine, counters and timeout for a packet in direction dir. */
void ct_update(struct ct_table *ct, struct conn *c, int dir, const struct pkt *p, const struct timeouts *to,
               int64_t now);
/* Can this packet start a new connection? (TCP SYN, UDP, ICMP echo request) */
bool ct_can_create(const struct pkt *p);

/* Public port management. */
int proto_index(uint8_t proto);
bool ct_port_free(struct ct_table *ct, uint8_t proto, uint16_t port);
void ct_port_ref(struct ct_table *ct, uint8_t proto, uint16_t port);
void ct_port_unref(struct ct_table *ct, uint8_t proto, uint16_t port);
/* Allocate (and reference) a public port, preferring 'preferred'. 0 if none. */
uint16_t ct_port_alloc(struct ct_table *ct, uint8_t proto, uint16_t preferred);

/* Expectations (related connections announced by an ALG). The port in
 * e->dport must already be referenced; it is released when the expectation
 * expires or transferred to the connection it creates. */
struct expect *ct_expect_add(struct ct_table *ct, const struct expect *e);
struct expect *ct_expect_match(struct ct_table *ct, const struct tuple *t);
void ct_expect_remove(struct ct_table *ct, struct expect *e, bool release_port);

/* Sequence adjustment */
static inline bool seq_after(uint32_t a, uint32_t b) { return (int32_t)(b - a) < 0; }
void seqadj_record(struct conn *c, int dir, uint32_t raw_seq, int32_t delta);
bool seqadj_apply(struct conn *c, int dir, struct pkt *p);

const char *tcp_state_name(int s);
void ct_dump(struct ct_table *ct, FILE *f, int64_t now);
void ct_dump_expect(struct ct_table *ct, FILE *f, int64_t now);

#endif
