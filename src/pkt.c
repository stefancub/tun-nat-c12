/* pkt.c - IPv4/TCP/UDP/ICMP parsing, checksums and header rewriting */
#include "pkt.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* address helpers                                                     */
/* ------------------------------------------------------------------ */

const char *ip_str(uint32_t addr, char *buf)
{
    snprintf(buf, 16, "%u.%u.%u.%u", addr >> 24, (addr >> 16) & 0xff, (addr >> 8) & 0xff, addr & 0xff);
    return buf;
}

int ip_parse(const char *s, uint32_t *addr)
{
    struct in_addr in;
    if (inet_pton(AF_INET, s, &in) != 1)
        return -1;
    *addr = ntohl(in.s_addr);
    return 0;
}

int cidr_parse(const char *s, uint32_t *addr, uint32_t *mask)
{
    char tmp[64];
    if (strlen(s) >= sizeof tmp)
        return -1;
    strcpy(tmp, s);
    int prefix = 32;
    char *slash = strchr(tmp, '/');
    if (slash) {
        *slash = 0;
        char *end;
        long n = strtol(slash + 1, &end, 10);
        if (*end || n < 0 || n > 32)
            return -1;
        prefix = (int)n;
    }
    if (ip_parse(tmp, addr))
        return -1;
    *mask = prefix_to_mask(prefix);
    *addr &= *mask;
    return 0;
}

const char *proto_name(int proto)
{
    switch (proto) {
    case PROTO_TCP: return "tcp";
    case PROTO_UDP: return "udp";
    case PROTO_ICMP: return "icmp";
    default: return "?";
    }
}

char *tuple_str(const struct tuple *t, char *buf, size_t n)
{
    char a[16], b[16];
    if (t->proto == PROTO_ICMP)
        snprintf(buf, n, "icmp %s -> %s id=%u", ip_str(t->src, a), ip_str(t->dst, b), t->sport);
    else
        snprintf(buf, n, "%s %s:%u -> %s:%u", proto_name(t->proto), ip_str(t->src, a), t->sport,
                 ip_str(t->dst, b), t->dport);
    return buf;
}

void tuple_invert(const struct tuple *in, struct tuple *out)
{
    struct tuple t = { .src = in->dst, .dst = in->src, .sport = in->dport, .dport = in->sport, .proto = in->proto };
    *out = t;
}

bool tuple_eq(const struct tuple *a, const struct tuple *b)
{
    return a->src == b->src && a->dst == b->dst && a->sport == b->sport && a->dport == b->dport &&
           a->proto == b->proto;
}

/* ------------------------------------------------------------------ */
/* checksums                                                           */
/* ------------------------------------------------------------------ */

/* Sum of big-endian 16-bit words (host-order result, not folded). */
uint32_t csum_partial(const void *buf, size_t len, uint32_t sum)
{
    const uint8_t *b = buf;
    while (len > 1) {
        sum += (uint32_t)(b[0] << 8 | b[1]);
        b += 2;
        len -= 2;
    }
    if (len)
        sum += (uint32_t)(b[0] << 8);
    return sum;
}

/* Fold to 16 bits and complement: the value to store (host order). */
uint16_t csum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

/* RFC 1624, eqn. 3:  HC' = ~(~HC + ~m + m') */
void csum_replace2(uint16_t *sum, uint16_t old_h, uint16_t new_h)
{
    uint32_t s = (uint16_t)~ntohs(*sum);
    s += (uint16_t)~old_h;
    s += new_h;
    *sum = htons(csum_fold(s));
}

void csum_replace4(uint16_t *sum, uint32_t old_h, uint32_t new_h)
{
    csum_replace2(sum, (uint16_t)(old_h >> 16), (uint16_t)(new_h >> 16));
    csum_replace2(sum, (uint16_t)(old_h & 0xffff), (uint16_t)(new_h & 0xffff));
}

void ip_csum_fix(struct iphdr *ip)
{
    ip->check = 0;
    ip->check = htons(csum_fold(csum_partial(ip, ip->ihl * 4u, 0)));
}

static uint32_t pseudo_sum(const struct iphdr *ip, uint8_t proto, size_t l4len)
{
    uint32_t s = 0;
    uint32_t sa = ntohl(ip->saddr), da = ntohl(ip->daddr);
    s += sa >> 16;
    s += sa & 0xffff;
    s += da >> 16;
    s += da & 0xffff;
    s += proto;
    s += (uint32_t)l4len;
    return s;
}

void l4_csum_fix(struct pkt *p)
{
    if (p->proto == PROTO_TCP) {
        struct tcphdr *th = (struct tcphdr *)p->l4;
        th->check = 0;
        th->check = htons(csum_fold(csum_partial(p->l4, p->l4len, pseudo_sum(p->ip, PROTO_TCP, p->l4len))));
    } else if (p->proto == PROTO_UDP) {
        struct udphdr *uh = (struct udphdr *)p->l4;
        uh->check = 0;
        uint16_t c = csum_fold(csum_partial(p->l4, p->l4len, pseudo_sum(p->ip, PROTO_UDP, p->l4len)));
        uh->check = htons(c == 0 ? 0xffff : c);
    } else if (p->proto == PROTO_ICMP) {
        struct icmphdr *ih = (struct icmphdr *)p->l4;
        ih->checksum = 0;
        ih->checksum = htons(csum_fold(csum_partial(p->l4, p->l4len, 0)));
    }
}

/* ------------------------------------------------------------------ */
/* parsing                                                             */
/* ------------------------------------------------------------------ */

static bool icmp_type_is_error(uint8_t type)
{
    return type == ICMP_DEST_UNREACH || type == ICMP_TIME_EXCEEDED || type == ICMP_PARAMETERPROB;
}

int pkt_parse(struct pkt *p, uint8_t *data, size_t len, size_t cap, const char **why)
{
    memset(p, 0, sizeof *p);
    p->data = data;
    p->cap = cap;
    *why = NULL;

    if (len < sizeof(struct iphdr)) { *why = "short ip header"; return -1; }
    struct iphdr *ip = (struct iphdr *)data;
    if (ip->version != 4) { *why = "not ipv4"; return -1; }
    size_t ihl = ip->ihl * 4u;
    size_t tot = ntohs(ip->tot_len);
    if (ihl < 20 || ihl > len) { *why = "bad ihl"; return -1; }
    if (tot < ihl || tot > len) { *why = "bad total length"; return -1; }
    if (csum_fold(csum_partial(ip, ihl, 0)) != 0) { *why = "bad ip checksum"; return -1; }

    p->ip = ip;
    p->len = tot;
    p->ihl = ihl;
    p->proto = ip->protocol;
    p->l4 = data + ihl;
    p->l4len = tot - ihl;
    p->t.src = ntohl(ip->saddr);
    p->t.dst = ntohl(ip->daddr);
    p->t.proto = ip->protocol;

    uint16_t frag = ntohs(ip->frag_off);
    if (frag & (IP_MF | IP_OFFMASK)) {
        p->is_fragment = true;
        *why = "fragment";
        return -1;
    }

    switch (p->proto) {
    case PROTO_TCP: {
        if (p->l4len < sizeof(struct tcphdr)) { *why = "short tcp header"; return -1; }
        struct tcphdr *th = (struct tcphdr *)p->l4;
        size_t doff = th->doff * 4u;
        if (doff < 20 || doff > p->l4len) { *why = "bad tcp data offset"; return -1; }
        p->t.sport = ntohs(th->source);
        p->t.dport = ntohs(th->dest);
        p->tcp_flags = p->l4[13] & 0x3f;
        p->payload = p->l4 + doff;
        p->payload_len = p->l4len - doff;
        break;
    }
    case PROTO_UDP: {
        if (p->l4len < sizeof(struct udphdr)) { *why = "short udp header"; return -1; }
        struct udphdr *uh = (struct udphdr *)p->l4;
        size_t ulen = ntohs(uh->len);
        if (ulen < 8 || ulen > p->l4len) { *why = "bad udp length"; return -1; }
        p->t.sport = ntohs(uh->source);
        p->t.dport = ntohs(uh->dest);
        p->payload = p->l4 + 8;
        p->payload_len = ulen - 8;
        break;
    }
    case PROTO_ICMP: {
        if (p->l4len < 8) { *why = "short icmp header"; return -1; }
        struct icmphdr *ih = (struct icmphdr *)p->l4;
        p->icmp_type = ih->type;
        p->icmp_code = ih->code;
        if (ih->type == ICMP_ECHO || ih->type == ICMP_ECHOREPLY) {
            p->t.sport = p->t.dport = ntohs(ih->un.echo.id);
        } else if (icmp_type_is_error(ih->type)) {
            p->icmp_is_error = true;
        } else {
            *why = "unsupported icmp type";
            return -1;
        }
        break;
    }
    default:
        *why = "unsupported protocol";
        return -1;
    }
    return 0;
}

int pkt_icmp_inner(const struct pkt *p, struct iphdr **inner_ip, uint8_t **inner_l4, size_t *inner_l4len,
                   struct tuple *t)
{
    if (!p->icmp_is_error || p->l4len < 8 + 20)
        return -1;
    uint8_t *in = p->l4 + 8;
    size_t avail = p->l4len - 8;
    struct iphdr *ip = (struct iphdr *)in;
    size_t ihl = ip->ihl * 4u;
    if (ip->version != 4 || ihl < 20 || ihl + 8 > avail)
        return -1;
    memset(t, 0, sizeof *t);
    t->src = ntohl(ip->saddr);
    t->dst = ntohl(ip->daddr);
    t->proto = ip->protocol;
    uint8_t *l4 = in + ihl;
    switch (ip->protocol) {
    case PROTO_TCP:
    case PROTO_UDP:
        t->sport = (uint16_t)(l4[0] << 8 | l4[1]);
        t->dport = (uint16_t)(l4[2] << 8 | l4[3]);
        break;
    case PROTO_ICMP:
        if (l4[0] != ICMP_ECHO && l4[0] != ICMP_ECHOREPLY)
            return -1;  /* never answer an error with an error */
        t->sport = t->dport = (uint16_t)(l4[4] << 8 | l4[5]);
        break;
    default:
        return -1;
    }
    *inner_ip = ip;
    *inner_l4 = l4;
    *inner_l4len = avail - ihl;
    return 0;
}

/* ------------------------------------------------------------------ */
/* rewriting                                                           */
/* ------------------------------------------------------------------ */

static void l4_pseudo_update4(struct pkt *p, uint32_t old_h, uint32_t new_h)
{
    if (p->proto == PROTO_TCP) {
        csum_replace4(&((struct tcphdr *)p->l4)->check, old_h, new_h);
    } else if (p->proto == PROTO_UDP) {
        struct udphdr *uh = (struct udphdr *)p->l4;
        if (uh->check == 0)
            return; /* checksum not used */
        csum_replace4(&uh->check, old_h, new_h);
        if (uh->check == 0)
            uh->check = 0xffff;
    }
    /* ICMP has no pseudo header */
}

void pkt_set_saddr(struct pkt *p, uint32_t a)
{
    uint32_t old = ntohl(p->ip->saddr);
    if (old == a)
        return;
    csum_replace4(&p->ip->check, old, a);
    l4_pseudo_update4(p, old, a);
    p->ip->saddr = htonl(a);
    p->t.src = a;
}

void pkt_set_daddr(struct pkt *p, uint32_t a)
{
    uint32_t old = ntohl(p->ip->daddr);
    if (old == a)
        return;
    csum_replace4(&p->ip->check, old, a);
    l4_pseudo_update4(p, old, a);
    p->ip->daddr = htonl(a);
    p->t.dst = a;
}

static void set_port(struct pkt *p, uint16_t *field, uint16_t port)
{
    uint16_t old = ntohs(*field);
    if (old == port)
        return;
    if (p->proto == PROTO_TCP) {
        csum_replace2(&((struct tcphdr *)p->l4)->check, old, port);
    } else if (p->proto == PROTO_UDP) {
        struct udphdr *uh = (struct udphdr *)p->l4;
        if (uh->check) {
            csum_replace2(&uh->check, old, port);
            if (uh->check == 0)
                uh->check = 0xffff;
        }
    } else if (p->proto == PROTO_ICMP) {
        csum_replace2(&((struct icmphdr *)p->l4)->checksum, old, port);
    }
    *field = htons(port);
}

void pkt_set_sport(struct pkt *p, uint16_t port)
{
    if (p->proto == PROTO_ICMP) {
        if (p->icmp_is_error)
            return;
        set_port(p, &((struct icmphdr *)p->l4)->un.echo.id, port);
        p->t.sport = p->t.dport = port;
    } else {
        set_port(p, &((struct tcphdr *)p->l4)->source, port); /* udp source is at same offset */
        p->t.sport = port;
    }
}

void pkt_set_dport(struct pkt *p, uint16_t port)
{
    if (p->proto == PROTO_ICMP) {
        pkt_set_sport(p, port);  /* echo id is both "ports" */
    } else {
        set_port(p, &((struct tcphdr *)p->l4)->dest, port);
        p->t.dport = port;
    }
}

void pkt_rewrite(struct pkt *p, const struct tuple *to)
{
    if (p->t.src != to->src)
        pkt_set_saddr(p, to->src);
    if (p->t.dst != to->dst)
        pkt_set_daddr(p, to->dst);
    if (p->proto == PROTO_ICMP) {
        if (p->t.sport != to->sport)
            pkt_set_sport(p, to->sport);
        return;
    }
    if (p->t.sport != to->sport)
        pkt_set_sport(p, to->sport);
    if (p->t.dport != to->dport)
        pkt_set_dport(p, to->dport);
}

int pkt_dec_ttl(struct pkt *p)
{
    int ttl = p->ip->ttl;
    if (ttl == 0)
        return 0;
    uint16_t old = (uint16_t)(p->ip->ttl << 8 | p->ip->protocol);
    p->ip->ttl--;
    uint16_t neu = (uint16_t)(p->ip->ttl << 8 | p->ip->protocol);
    csum_replace2(&p->ip->check, old, neu);
    return ttl;
}
