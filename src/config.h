/* config.h - configuration file, firewall rules and port forwards */
#ifndef TUNNAT_CONFIG_H
#define TUNNAT_CONFIG_H

#include "common.h"
#include "pkt.h"

#define MAX_RULES 256
#define MAX_FWDS 64
#define MAX_PORTSPEC 8

enum chain { CHAIN_INPUT = 0, CHAIN_FORWARD = 1 };
enum action { ACT_ACCEPT = 0, ACT_DROP = 1, ACT_REJECT = 2 };

/* Connection-tracking state of a packet, as seen by the rule engine. */
#define ST_NEW 0x01
#define ST_ESTABLISHED 0x02
#define ST_RELATED 0x04
#define ST_INVALID 0x08

struct portspec {
    int n;                       /* 0 = any */
    uint16_t lo[MAX_PORTSPEC], hi[MAX_PORTSPEC];
};

struct rule {
    int chain;
    int action;
    int in;                      /* -1 any, SIDE_LAN, SIDE_WAN */
    int proto;                   /* 0 any */
    bool has_src, has_dst, neg_src, neg_dst;
    uint32_t src, src_mask, dst, dst_mask;
    struct portspec sport, dport;
    unsigned states;             /* 0 = any */
    bool log;
    int line;
    char text[200];
    uint64_t hits;
};

struct port_forward {
    uint8_t proto;
    uint16_t port;               /* public port on wan_ip */
    uint32_t to_ip;
    uint16_t to_port;
    int line;
    uint64_t hits;
};

struct timeouts {
    int tcp_syn_sent, tcp_syn_recv, tcp_established, tcp_fin_wait, tcp_close_wait,
        tcp_last_ack, tcp_time_wait, tcp_close;
    int udp_unreplied, udp_replied;
    int icmp;
    int expect;
};

struct config {
    char lan_if[16], wan_if[16];
    char lan_netns[256], wan_netns[256];   /* optional: create TUN inside these netns */
    uint32_t lan_ip, lan_net, lan_mask, wan_ip;
    uint16_t port_lo, port_hi;             /* SNAT port range */
    int log_level;
    char log_file[256];
    char ctl_path[108];
    bool ftp_alg;
    bool icmp_errors;                      /* send TTL exceeded / reject messages */
    int max_conns;
    int policy[2];                         /* per chain */
    struct timeouts to;
    struct rule rules[MAX_RULES];
    int nrules;
    struct port_forward fwd[MAX_FWDS];
    int nfwd;
};

void config_defaults(struct config *c);
/* Load from file. On error returns -1 and writes a message to err. */
int config_load(const char *path, struct config *c, char *err, size_t errlen);
/* Parse a single line (exposed for unit tests). */
int config_parse_line(struct config *c, char *line, int lineno, char *err, size_t errlen);

/* Evaluate a chain. Returns the action; *rule_idx is the matching rule or -1
 * if the chain policy applied. */
int filter_eval(struct config *c, int chain, int in_side, const struct pkt *p, unsigned state, int *rule_idx);

const struct port_forward *config_find_forward(const struct config *c, uint8_t proto, uint16_t port);

const char *action_name(int a);
const char *chain_name(int c);
char *states_str(unsigned st, char *buf, size_t n);

#endif
