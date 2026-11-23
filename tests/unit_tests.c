/* unit_tests.c - unit tests for tunnat (no privileges, no network needed)
 *
 * Covers: checksums (full vs. incremental), packet parsing, configuration and
 * rule matching, connection tracking and port allocation, TCP state machine,
 * sequence adjustment, the FTP ALG parser/rewriter and the complete packet
 * path through gw_process() with a capturing output function.
 */
#include "common.h"
#include "config.h"
#include "ct.h"
#include "ftp.h"
#include "gw.h"
#include "log.h"
#include "pkt.h"

#include <arpa/inet.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_run, g_fail;
#define CHECK(cond) do { g_run++; if (!(cond)) { g_fail++; printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define SECTION(name) printf("%s\n", name)

static uint32_t A(const char *s) { uint32_t a; ip_parse(s, &a); return a; }

/* ------------------------------------------------------------------ */
/* packet builders                                                     */
/* ------------------------------------------------------------------ */

static size_t build_ip(uint8_t *b, uint8_t proto, const char *src, const char *dst, size_t l4len)
{
    memset(b, 0, 20);
    struct iphdr *ip = (struct iphdr *)b;
    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = htons((uint16_t)(20 + l4len));
    ip->ttl = 64;
    ip->protocol = proto;
    ip->saddr = htonl(A(src));
    ip->daddr = htonl(A(dst));
    ip_csum_fix(ip);
    return 20 + l4len;
}

static size_t build_tcp(uint8_t *b, const char *src, uint16_t sp, const char *dst, uint16_t dp, uint8_t flags,
                        uint32_t seq, uint32_t ack, const char *payload)
{
    size_t plen = payload ? strlen(payload) : 0;
    size_t len = build_ip(b, PROTO_TCP, src, dst, 20 + plen);
    struct tcphdr *th = (struct tcphdr *)(b + 20);
    memset(th, 0, 20);
    th->source = htons(sp);
    th->dest = htons(dp);
    th->seq = htonl(seq);
    th->ack_seq = htonl(ack);
    th->doff = 5;
    b[33] = flags;
    th->window = htons(65535);
    if (plen)
        memcpy(b + 40, payload, plen);
    struct pkt p;
    const char *why;
    pkt_parse(&p, b, len, PKT_BUF_SIZE, &why);
    l4_csum_fix(&p);
    return len;
}

static size_t build_udp(uint8_t *b, const char *src, uint16_t sp, const char *dst, uint16_t dp, const char *payload)
{
    size_t plen = strlen(payload);
    size_t len = build_ip(b, PROTO_UDP, src, dst, 8 + plen);
    struct udphdr *uh = (struct udphdr *)(b + 20);
    uh->source = htons(sp);
    uh->dest = htons(dp);
    uh->len = htons((uint16_t)(8 + plen));
    uh->check = 0;
    memcpy(b + 28, payload, plen);
    struct pkt p;
    const char *why;
    pkt_parse(&p, b, len, PKT_BUF_SIZE, &why);
    l4_csum_fix(&p);
    return len;
}

static size_t build_echo(uint8_t *b, const char *src, const char *dst, uint16_t id)
{
    size_t len = build_ip(b, PROTO_ICMP, src, dst, 16);
    uint8_t *ic = b + 20;
    memset(ic, 0, 16);
    ic[0] = ICMP_ECHO;
    ic[4] = (uint8_t)(id >> 8);
    ic[5] = (uint8_t)id;
    memcpy(ic + 8, "pingdata", 8);
    struct pkt p;
    const char *why;
    pkt_parse(&p, b, len, PKT_BUF_SIZE, &why);
    l4_csum_fix(&p);
    return len;
}

/* All checksums in a datagram verify (ip header, and tcp/udp/icmp). */
static bool checksums_ok(uint8_t *b, size_t len)
{
    struct pkt p;
    const char *why;
    if (pkt_parse(&p, b, len, PKT_BUF_SIZE, &why))
        return false;
    uint8_t copy[PKT_BUF_SIZE];
    memcpy(copy, b, len);
    struct pkt q;
    pkt_parse(&q, copy, len, sizeof copy, &why);
    l4_csum_fix(&q);
    size_t off = q.proto == PROTO_TCP ? 16 : q.proto == PROTO_UDP ? 6 : 2;
    return memcmp(p.l4 + off, q.l4 + off, 2) == 0;
}

/* ------------------------------------------------------------------ */

static void test_checksums(void)
{
    SECTION("checksums");
    /* RFC 1071 section 3 example: 00 01 f2 03 f4 f5 f6 f7 sums to ddf2 */
    uint8_t ex[] = { 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7 };
    uint32_t s = csum_partial(ex, sizeof ex, 0);
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    CHECK(s == 0xddf2);

    uint8_t b[PKT_BUF_SIZE];
    size_t len = build_tcp(b, "192.168.1.10", 51544, "203.0.113.2", 80, TCPF_SYN, 1000, 0, "hello");
    CHECK(checksums_ok(b, len));
    struct pkt p;
    const char *why;
    CHECK(pkt_parse(&p, b, len, sizeof b, &why) == 0);
    /* incremental updates must equal a full recomputation */
    pkt_set_saddr(&p, A("203.0.113.1"));
    pkt_set_sport(&p, 40001);
    CHECK(checksums_ok(b, len));
    pkt_set_daddr(&p, A("10.9.8.7"));
    pkt_set_dport(&p, 8080);
    CHECK(checksums_ok(b, len));
    CHECK(pkt_dec_ttl(&p) == 64 && p.ip->ttl == 63);
    CHECK(checksums_ok(b, len));

    len = build_udp(b, "192.168.1.10", 5000, "8.8.8.8", 53, "query");
    pkt_parse(&p, b, len, sizeof b, &why);
    pkt_set_saddr(&p, A("203.0.113.1"));
    pkt_set_sport(&p, 40000);
    CHECK(checksums_ok(b, len));
    CHECK(((struct udphdr *)p.l4)->check != 0);

    len = build_echo(b, "192.168.1.10", "1.1.1.1", 0x1234);
    pkt_parse(&p, b, len, sizeof b, &why);
    CHECK(p.t.sport == 0x1234 && p.t.dport == 0x1234);
    pkt_set_sport(&p, 0x4321);
    CHECK(checksums_ok(b, len));
    CHECK(p.t.sport == 0x4321 && p.t.dport == 0x4321);
}

static void test_parse(void)
{
    SECTION("parsing");
    uint8_t b[PKT_BUF_SIZE];
    struct pkt p;
    const char *why;
    size_t len = build_tcp(b, "1.2.3.4", 1, "5.6.7.8", 2, TCPF_SYN | TCPF_ACK, 1, 2, "xy");
    CHECK(pkt_parse(&p, b, len, sizeof b, &why) == 0);
    CHECK(p.tcp_flags == (TCPF_SYN | TCPF_ACK) && p.payload_len == 2);
    CHECK(pkt_parse(&p, b, 19, sizeof b, &why) < 0);              /* truncated */
    b[0] = 0x65;
    CHECK(pkt_parse(&p, b, len, sizeof b, &why) < 0);             /* IPv6 version */
    len = build_tcp(b, "1.2.3.4", 1, "5.6.7.8", 2, TCPF_SYN, 1, 2, NULL);
    b[10] ^= 0xff;                                                 /* corrupt header checksum */
    CHECK(pkt_parse(&p, b, len, sizeof b, &why) < 0 && strstr(why, "checksum"));
    len = build_udp(b, "1.2.3.4", 1, "5.6.7.8", 2, "z");
    ((struct iphdr *)b)->frag_off = htons(IP_MF);
    ip_csum_fix((struct iphdr *)b);
    CHECK(pkt_parse(&p, b, len, sizeof b, &why) < 0 && p.is_fragment);
    len = build_ip(b, 47, "1.2.3.4", "5.6.7.8", 4);                /* GRE */
    CHECK(pkt_parse(&p, b, len, sizeof b, &why) < 0);
}

static void test_config(void)
{
    SECTION("configuration and rules");
    struct config c;
    char err[256];
    config_defaults(&c);
    const char *good[] = {
        "lan_ip 192.168.1.1", "lan_net 192.168.1.0/24", "wan_ip 203.0.113.1",
        "policy forward drop",
        "rule forward accept state established,related",
        "rule forward reject in lan proto tcp dport 25 log",
        "rule forward accept in lan proto tcp dport 80,443,8000-8100",
        "rule forward accept in lan proto udp dst !10.0.0.0/8",
        "rule forward drop in lan src 192.168.1.66   # comment",
        "forward tcp 8080 192.168.1.10:80",
        "timeout udp_replied 99",
    };
    for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
        char line[200];
        strcpy(line, good[i]);
        int r = config_parse_line(&c, line, (int)i + 1, err, sizeof err);
        if (r)
            printf("  unexpected error: %s\n", err);
        CHECK(r == 0);
    }
    CHECK(c.nrules == 5 && c.nfwd == 1 && c.to.udp_replied == 99);
    const char *bad[] = { "rule forward allow", "rule sideways accept", "rule forward accept proto sctp",
                          "rule forward accept proto icmp dport 1", "forward tcp 80 1.2.3.4", "port_range 10-20",
                          "lan_ip 300.1.1.1", "frobnicate on", "rule forward accept dport 70000",
                          "forward tcp 8080 192.168.1.11:80" /* duplicate public port */ };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char line[200];
        strcpy(line, bad[i]);
        CHECK(config_parse_line(&c, line, 1, err, sizeof err) != 0);
    }

    uint8_t b[PKT_BUF_SIZE];
    struct pkt p;
    const char *why;
    int ri;
    size_t len = build_tcp(b, "192.168.1.10", 5555, "1.1.1.1", 25, TCPF_SYN, 0, 0, NULL);
    pkt_parse(&p, b, len, sizeof b, &why);
    CHECK(filter_eval(&c, CHAIN_FORWARD, SIDE_LAN, &p, ST_NEW, &ri) == ACT_REJECT && ri == 1);
    CHECK(filter_eval(&c, CHAIN_FORWARD, SIDE_LAN, &p, ST_ESTABLISHED, &ri) == ACT_ACCEPT && ri == 0);
    p.t.dport = 8050;
    CHECK(filter_eval(&c, CHAIN_FORWARD, SIDE_LAN, &p, ST_NEW, &ri) == ACT_ACCEPT && ri == 2);
    p.t.dport = 22;
    CHECK(filter_eval(&c, CHAIN_FORWARD, SIDE_LAN, &p, ST_NEW, &ri) == ACT_DROP && ri == -1);  /* policy */
    CHECK(filter_eval(&c, CHAIN_FORWARD, SIDE_WAN, &p, ST_NEW, &ri) == ACT_DROP && ri == -1);
    len = build_udp(b, "192.168.1.10", 5555, "10.1.1.1", 53, "q");
    pkt_parse(&p, b, len, sizeof b, &why);
    CHECK(filter_eval(&c, CHAIN_FORWARD, SIDE_LAN, &p, ST_NEW, &ri) == ACT_DROP);   /* negated dst excludes 10/8 */
    p.t.dst = A("9.9.9.9");
    CHECK(filter_eval(&c, CHAIN_FORWARD, SIDE_LAN, &p, ST_NEW, &ri) == ACT_ACCEPT && ri == 3);
    CHECK(c.rules[1].hits == 1);
    CHECK(config_find_forward(&c, PROTO_TCP, 8080) && !config_find_forward(&c, PROTO_UDP, 8080));
}

static void test_conntrack(void)
{
    SECTION("connection tracking");
    struct ct_table ct;
    CHECK(ct_init(&ct, 64, 4, 40000, 40031) == 0);
    struct tuple o = { A("192.168.1.10"), A("203.0.113.2"), 45000, 80, PROTO_TCP };
    uint16_t np = ct_port_alloc(&ct, PROTO_TCP, o.sport);
    CHECK(np == 40000);                       /* 45000 is outside the range -> first free port */
    struct tuple r = { o.dst, A("203.0.113.1"), o.dport, np, PROTO_TCP };
    struct conn *c = ct_create(&ct, &o, &r, NAT_SNAT, SIDE_LAN, PROTO_TCP, np, 0);
    CHECK(c != NULL);
    int dir = -1;
    CHECK(ct_lookup(&ct, &o, &dir) == c && dir == DIR_ORIG);
    CHECK(ct_lookup(&ct, &r, &dir) == c && dir == DIR_REPLY);
    CHECK(ct_create(&ct, &o, &r, NAT_SNAT, SIDE_LAN, PROTO_TCP, 0, 0) == NULL && ct.st_clash == 1);
    CHECK(!ct_port_free(&ct, PROTO_TCP, np));
    /* port preservation inside the range */
    CHECK(ct_port_alloc(&ct, PROTO_TCP, 40020) == 40020);
    CHECK(ct_port_alloc(&ct, PROTO_TCP, 40020) != 40020);              /* taken -> another one */
    /* exhaustion: 32 ports in range */
    int got = 0;
    while (ct_port_alloc(&ct, PROTO_TCP, 0)) got++;
    CHECK(got == 32 - 3);
    CHECK(ct_port_alloc(&ct, PROTO_UDP, 0) != 0);                      /* udp has its own space */

    /* TCP state machine and timeouts */
    struct config cfg;
    config_defaults(&cfg);
    struct pkt p = { .proto = PROTO_TCP, .len = 40 };
    p.tcp_flags = TCPF_SYN; ct_update(&ct, c, DIR_ORIG, &p, &cfg.to, 0);
    CHECK(c->tcp_state == TCS_SYN_SENT && c->expires == 120000);
    p.tcp_flags = TCPF_SYN | TCPF_ACK; ct_update(&ct, c, DIR_REPLY, &p, &cfg.to, 0);
    CHECK(c->tcp_state == TCS_SYN_RECV && (c->flags & CTF_SEEN_REPLY));
    p.tcp_flags = TCPF_ACK; ct_update(&ct, c, DIR_ORIG, &p, &cfg.to, 0);
    CHECK(c->tcp_state == TCS_ESTABLISHED && (c->flags & CTF_ASSURED) && c->expires == 7440000);
    p.tcp_flags = TCPF_FIN | TCPF_ACK; ct_update(&ct, c, DIR_ORIG, &p, &cfg.to, 0);
    CHECK(c->tcp_state == TCS_FIN_WAIT);
    p.tcp_flags = TCPF_FIN | TCPF_ACK; ct_update(&ct, c, DIR_REPLY, &p, &cfg.to, 0);
    CHECK(c->tcp_state == TCS_LAST_ACK);
    p.tcp_flags = TCPF_ACK; ct_update(&ct, c, DIR_ORIG, &p, &cfg.to, 1000);
    CHECK(c->tcp_state == TCS_TIME_WAIT && c->expires == 1000 + 120000);
    CHECK(c->pkts[0] == 4 && c->pkts[1] == 2);

    /* table limit (max 4) and expiry */
    for (int i = 0; i < 5; i++) {
        struct tuple o2 = { A("192.168.1.10"), A("8.8.8.8"), (uint16_t)(1000 + i), 53, PROTO_UDP };
        struct tuple r2 = { A("8.8.8.8"), A("203.0.113.1"), 53, (uint16_t)(50000 + i), PROTO_UDP };
        struct conn *u = ct_create(&ct, &o2, &r2, NAT_SNAT, SIDE_LAN, 0, 0, 0);
        if (i < 3) CHECK(u != NULL); else CHECK(u == NULL);
    }
    CHECK(ct.count == 4 && ct.st_full == 2);
    CHECK(ct_gc(&ct, 60000) == 3);                 /* the UDP entries (30 s default) */
    CHECK(ct.count == 1);
    CHECK(ct_gc(&ct, 200000) == 1 && ct.count == 0);
    CHECK(ct_port_free(&ct, PROTO_TCP, np));        /* released with the connection */

    /* expectations */
    uint16_t ep = ct_port_alloc(&ct, PROTO_TCP, 40005);
    struct expect e = { .proto = PROTO_TCP, .src = A("203.0.113.2"), .dst = A("203.0.113.1"), .dport = ep,
                        .to_ip = A("192.168.1.10"), .to_port = 40005, .expires = 5000 };
    CHECK(ct_expect_add(&ct, &e) != NULL);
    struct tuple in = { A("203.0.113.2"), A("203.0.113.1"), 20, ep, PROTO_TCP };
    CHECK(ct_expect_match(&ct, &in) != NULL);
    in.src = A("6.6.6.6");
    CHECK(ct_expect_match(&ct, &in) == NULL);       /* only the FTP server may use it */
    CHECK(ct_gc(&ct, 6000) == 1 && ct.nexpect == 0 && ct_port_free(&ct, PROTO_TCP, ep));
    ct_free(&ct);
}

static void test_seqadj(void)
{
    SECTION("tcp sequence adjustment");
    struct conn c;
    memset(&c, 0, sizeof c);
    uint8_t b[PKT_BUF_SIZE];
    struct pkt p;
    const char *why;
    /* client segment at seq 1000 grew by +3 bytes */
    seqadj_record(&c, DIR_ORIG, 1000, 3);
    seqadj_record(&c, DIR_ORIG, 1000, 3);            /* retransmission: recorded once */
    CHECK(c.seqadj[0].off_after == 3 && c.seqadj[0].off_before == 0);
    size_t len = build_tcp(b, "1.1.1.1", 1, "2.2.2.2", 2, TCPF_ACK, 1000, 5, "x");
    pkt_parse(&p, b, len, sizeof b, &why);
    seqadj_apply(&c, DIR_ORIG, &p);
    CHECK(ntohl(((struct tcphdr *)p.l4)->seq) == 1000);  /* the resized segment itself: offset before */
    len = build_tcp(b, "1.1.1.1", 1, "2.2.2.2", 2, TCPF_ACK, 1030, 5, "y");
    pkt_parse(&p, b, len, sizeof b, &why);
    CHECK(seqadj_apply(&c, DIR_ORIG, &p));
    CHECK(ntohl(((struct tcphdr *)p.l4)->seq) == 1033 && checksums_ok(b, len));
    /* the server acknowledges 1033 -> client must see 1030 */
    len = build_tcp(b, "2.2.2.2", 2, "1.1.1.1", 1, TCPF_ACK, 5, 1033, NULL);
    pkt_parse(&p, b, len, sizeof b, &why);
    CHECK(seqadj_apply(&c, DIR_REPLY, &p));
    CHECK(ntohl(((struct tcphdr *)p.l4)->ack_seq) == 1030 && checksums_ok(b, len));
    /* an ack for data before the resized segment is untouched */
    len = build_tcp(b, "2.2.2.2", 2, "1.1.1.1", 1, TCPF_ACK, 5, 1000, NULL);
    pkt_parse(&p, b, len, sizeof b, &why);
    CHECK(!seqadj_apply(&c, DIR_REPLY, &p));
    /* second resize (-2) further on accumulates */
    seqadj_record(&c, DIR_ORIG, 2000, -2);
    CHECK(c.seqadj[0].off_before == 3 && c.seqadj[0].off_after == 1);
    /* wrap-around */
    CHECK(seq_after(5, 0xfffffff0u) && !seq_after(0xfffffff0u, 5));
}

static void test_ftp(void)
{
    SECTION("ftp alg parser");
    struct ftp_match m;
    const char *s1 = "PORT 192,168,1,10,175,200\r\n";
    CHECK(ftp_parse((const uint8_t *)s1, strlen(s1), true, &m) == FTP_PORT);
    CHECK(m.ip == A("192.168.1.10") && m.port == 175 * 256 + 200 && m.start == 5 && m.end == 25);
    const char *s2 = "EPRT |1|192.168.1.10|45000|\r\n";
    CHECK(ftp_parse((const uint8_t *)s2, strlen(s2), true, &m) == FTP_EPRT);
    CHECK(m.ip == A("192.168.1.10") && m.port == 45000);
    const char *s3 = "227 Entering Passive Mode (192,168,1,10,195,80).\r\n";
    CHECK(ftp_parse((const uint8_t *)s3, strlen(s3), false, &m) == FTP_PASV227 && m.port == 50000);
    const char *s4 = "227 =192,168,1,10,195,80\r\n";                  /* no parentheses (RFC 1123) */
    CHECK(ftp_parse((const uint8_t *)s4, strlen(s4), false, &m) == FTP_PASV227);
    const char *bad[] = { "PORT 192,168,1,10,175\r\n", "PORT 300,1,1,1,1,1\r\n", "EPRT |2|::1|5|\r\n",
                          "RETR file\r\n", "PORTAL\r\n" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(ftp_parse((const uint8_t *)bad[i], strlen(bad[i]), true, &m) == 0);
    CHECK(ftp_parse((const uint8_t *)s1, strlen(s1), false, &m) == 0);     /* wrong direction */
    char out[64];
    ftp_format(FTP_PORT, A("203.0.113.1"), 40000, out, sizeof out);
    CHECK(!strcmp(out, "203,0,113,1,156,64"));
    ftp_format(FTP_EPRT, A("203.0.113.1"), 40000, out, sizeof out);
    CHECK(!strcmp(out, "|1|203.0.113.1|40000|"));

    uint8_t b[PKT_BUF_SIZE];
    struct pkt p;
    const char *why;
    size_t len = build_tcp(b, "192.168.1.10", 3000, "203.0.113.2", 21, TCPF_ACK | TCPF_PSH, 77, 1, s1);
    pkt_parse(&p, b, len, sizeof b, &why);
    ftp_parse(p.payload, p.payload_len, true, &m);
    int32_t d = pkt_replace_payload(&p, m.start, m.end, "203,0,113,1,156,64", 18);
    CHECK(d == -2 && p.len == len - 2 && ntohs(p.ip->tot_len) == len - 2);
    CHECK(!memcmp(p.payload, "PORT 203,0,113,1,156,64\r\n", p.payload_len));
    l4_csum_fix(&p);
    CHECK(checksums_ok(b, p.len));
}

/* ------------------------------------------------------------------ */
/* full packet path                                                    */
/* ------------------------------------------------------------------ */

struct cap { int side; size_t len; uint8_t data[PKT_BUF_SIZE]; int n; };
static struct cap g_cap;

static void cap_emit(struct gw *g, int side, const uint8_t *d, size_t len)
{
    g_cap.side = side;
    g_cap.len = len;
    memcpy(g_cap.data, d, len);
    g_cap.n++;
}

static bool sent(int side)
{
    return g_cap.n > 0 && g_cap.side == side;
}

static void process(struct gw *g, int side, uint8_t *b, size_t len)
{
    g_cap.n = 0;
    gw_process(g, side, b, len, PKT_BUF_SIZE);
}

static void test_gateway(void)
{
    SECTION("gateway packet path");
    struct config cfg;
    char err[256];
    config_defaults(&cfg);
    const char *lines[] = { "lan_ip 192.168.1.1", "lan_net 192.168.1.0/24", "wan_ip 203.0.113.1",
                            "port_range 40000-40999", "policy forward drop", "policy input drop",
                            "rule input accept proto icmp",
                            "rule forward accept state established,related",
                            "rule forward accept in lan", "rule forward accept in wan dst 192.168.1.20 dport 22",
                            "forward tcp 2222 192.168.1.20:22" };
    for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++) {
        char l[128];
        strcpy(l, lines[i]);
        config_parse_line(&cfg, l, (int)i, err, sizeof err);
    }
    struct gw g;
    gw_init(&g, &cfg, cap_emit, NULL);
    uint8_t b[PKT_BUF_SIZE];
    struct pkt p;
    const char *why;

    /* outbound SYN gets SNAT'ed with a port from the range */
    size_t len = build_tcp(b, "192.168.1.10", 33000, "93.184.215.14", 443, TCPF_SYN, 100, 0, NULL);
    process(&g, SIDE_LAN, b, len);
    CHECK(sent(SIDE_WAN));
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(p.t.src == A("203.0.113.1") && p.t.sport >= 40000 && p.t.sport <= 40999 && p.t.dport == 443);
    CHECK(p.ip->ttl == 63 && checksums_ok(g_cap.data, g_cap.len));
    uint16_t pub = p.t.sport;

    /* the SYN-ACK is translated back to the client */
    len = build_tcp(b, "93.184.215.14", 443, "203.0.113.1", pub, TCPF_SYN | TCPF_ACK, 900, 101, NULL);
    process(&g, SIDE_WAN, b, len);
    CHECK(sent(SIDE_LAN));
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(p.t.dst == A("192.168.1.10") && p.t.dport == 33000 && checksums_ok(g_cap.data, g_cap.len));

    /* a different remote cannot use that mapping (no full-cone NAT) */
    len = build_tcp(b, "6.6.6.6", 443, "203.0.113.1", pub, TCPF_SYN, 1, 0, NULL);
    process(&g, SIDE_WAN, b, len);
    CHECK(g_cap.n == 0);

    /* ICMP error about the outbound flow is RELATED and translated inside too */
    uint8_t orig[PKT_BUF_SIZE];
    size_t olen = build_udp(orig, "192.168.1.10", 5353, "9.9.9.9", 53, "dns?");
    process(&g, SIDE_LAN, orig, olen);
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    uint16_t upub = p.t.sport;
    size_t qlen = g_cap.len;
    uint8_t quoted[PKT_BUF_SIZE];
    memcpy(quoted, g_cap.data, qlen);                   /* what the remote received */
    len = build_ip(b, PROTO_ICMP, "9.9.9.9", "203.0.113.1", 8 + qlen);
    memset(b + 20, 0, 8);
    b[20] = ICMP_DEST_UNREACH;
    b[21] = ICMP_PORT_UNREACH;
    memcpy(b + 28, quoted, qlen);
    pkt_parse(&p, b, len, sizeof b, &why);
    l4_csum_fix(&p);
    process(&g, SIDE_WAN, b, len);
    CHECK(sent(SIDE_LAN));
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(p.icmp_is_error && p.t.dst == A("192.168.1.10") && checksums_ok(g_cap.data, g_cap.len));
    struct iphdr *iip;
    uint8_t *il4;
    size_t il4len;
    struct tuple it;
    CHECK(pkt_icmp_inner(&p, &iip, &il4, &il4len, &it) == 0);
    CHECK(it.src == A("192.168.1.10") && it.sport == 5353 && it.dst == A("9.9.9.9"));
    CHECK(csum_fold(csum_partial(iip, 20, 0)) == 0);
    CHECK(upub != 0);

    /* port forward: 2222 -> 192.168.1.20:22, source address preserved */
    len = build_tcp(b, "198.51.100.7", 60000, "203.0.113.1", 2222, TCPF_SYN, 5, 0, NULL);
    process(&g, SIDE_WAN, b, len);
    CHECK(sent(SIDE_LAN));
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(p.t.dst == A("192.168.1.20") && p.t.dport == 22 && p.t.src == A("198.51.100.7"));
    len = build_tcp(b, "192.168.1.20", 22, "198.51.100.7", 60000, TCPF_SYN | TCPF_ACK, 9, 6, NULL);
    process(&g, SIDE_LAN, b, len);
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(sent(SIDE_WAN) && p.t.src == A("203.0.113.1") && p.t.sport == 2222);

    /* unsolicited inbound, spoofed and invalid packets are dropped */
    len = build_tcp(b, "198.51.100.7", 1, "203.0.113.1", 23, TCPF_SYN, 1, 0, NULL);
    process(&g, SIDE_WAN, b, len);
    CHECK(g_cap.n == 0);
    len = build_tcp(b, "10.0.0.5", 1, "1.1.1.1", 80, TCPF_SYN, 1, 0, NULL);
    process(&g, SIDE_LAN, b, len);
    CHECK(g_cap.n == 0 && g.st.drop_spoof == 1);
    len = build_tcp(b, "192.168.1.10", 34000, "1.1.1.1", 80, TCPF_ACK, 1, 1, NULL);   /* ACK with no connection */
    process(&g, SIDE_LAN, b, len);
    CHECK(g_cap.n == 0 && g.st.drop_invalid == 1);

    /* ping the gateway, and TTL expiry */
    len = build_echo(b, "192.168.1.10", "192.168.1.1", 7);
    process(&g, SIDE_LAN, b, len);
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(sent(SIDE_LAN) && p.icmp_type == ICMP_ECHOREPLY && p.t.src == A("192.168.1.1"));
    len = build_udp(b, "192.168.1.10", 4000, "9.9.9.9", 33434, "probe");
    ((struct iphdr *)b)->ttl = 1;
    ip_csum_fix((struct iphdr *)b);
    process(&g, SIDE_LAN, b, len);
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(sent(SIDE_LAN) && p.icmp_type == ICMP_TIME_EXCEEDED && checksums_ok(g_cap.data, g_cap.len));

    /* FTP active mode: PORT rewritten, expectation admits the data connection */
    len = build_tcp(b, "192.168.1.10", 35000, "203.0.113.2", 21, TCPF_SYN, 500, 0, NULL);
    process(&g, SIDE_LAN, b, len);
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    uint16_t cpub = p.t.sport;
    len = build_tcp(b, "203.0.113.2", 21, "203.0.113.1", cpub, TCPF_SYN | TCPF_ACK, 7000, 501, NULL);
    process(&g, SIDE_WAN, b, len);
    len = build_tcp(b, "192.168.1.10", 35000, "203.0.113.2", 21, TCPF_ACK, 501, 7001, NULL);
    process(&g, SIDE_LAN, b, len);
    len = build_tcp(b, "192.168.1.10", 35000, "203.0.113.2", 21, TCPF_ACK | TCPF_PSH, 501, 7001,
                    "PORT 192,168,1,10,156,100\r\n");             /* port 40036 */
    process(&g, SIDE_LAN, b, len);
    CHECK(sent(SIDE_WAN));
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(p.payload_len == strlen("PORT 203,0,113,1,156,100\r\n"));
    CHECK(!memcmp(p.payload, "PORT 203,0,113,1,156,100\r\n", p.payload_len));
    CHECK(checksums_ok(g_cap.data, g_cap.len) && g.ct.nexpect == 1);
    /* following data is shifted by -1 (11 vs 12 address characters) */
    len = build_tcp(b, "192.168.1.10", 35000, "203.0.113.2", 21, TCPF_ACK | TCPF_PSH, 528, 7001, "RETR f\r\n");
    process(&g, SIDE_LAN, b, len);
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(ntohl(((struct tcphdr *)p.l4)->seq) == 527 && checksums_ok(g_cap.data, g_cap.len));
    /* server's ack is mapped back */
    len = build_tcp(b, "203.0.113.2", 21, "203.0.113.1", cpub, TCPF_ACK, 7001, 535, NULL);
    process(&g, SIDE_WAN, b, len);
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(ntohl(((struct tcphdr *)p.l4)->ack_seq) == 536);
    /* the data connection from port 20 */
    len = build_tcp(b, "203.0.113.2", 20, "203.0.113.1", 40036, TCPF_SYN, 1, 0, NULL);
    process(&g, SIDE_WAN, b, len);
    CHECK(sent(SIDE_LAN));
    pkt_parse(&p, g_cap.data, g_cap.len, PKT_BUF_SIZE, &why);
    CHECK(p.t.dst == A("192.168.1.10") && p.t.dport == 40036 && g.ct.nexpect == 0 && g.ct.st_expect_hit == 1);
    int dir;
    struct tuple dt = { A("203.0.113.2"), A("203.0.113.1"), 20, 40036, PROTO_TCP };
    struct conn *dc = ct_lookup(&g.ct, &dt, &dir);
    CHECK(dc && (dc->flags & CTF_RELATED));

    gw_free(&g);
}

int main(void)
{
    log_init(LOG_ERROR, NULL);
    test_checksums();
    test_parse();
    test_config();
    test_conntrack();
    test_seqadj();
    test_ftp();
    test_gateway();
    printf("%d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
