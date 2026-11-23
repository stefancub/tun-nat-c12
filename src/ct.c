/* ct.c - connection tracking table
 *
 * Every connection is stored once and indexed twice in a hash table: by its
 * original-direction tuple and by its reply-direction tuple (the tuple that
 * replies will carry after NAT). A packet therefore finds its connection and
 * its direction with a single lookup, whichever side it comes from.
 *
 * The NAT rule is uniform: a packet travelling in direction d is rewritten so
 * that it looks like the inverse of the tuple of the other direction.
 */
#include "ct.h"
#include "log.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

int proto_index(uint8_t proto)
{
    switch (proto) {
    case PROTO_TCP: return 0;
    case PROTO_UDP: return 1;
    case PROTO_ICMP: return 2;
    default: return -1;
    }
}

static uint32_t mix(uint32_t h, uint32_t v)
{
    h ^= v;
    h *= 0x9e3779b1u;
    h ^= h >> 15;
    return h;
}

static size_t tuple_hash(const struct ct_table *ct, const struct tuple *t)
{
    uint32_t h = ct->seed;
    h = mix(h, t->src);
    h = mix(h, t->dst);
    h = mix(h, (uint32_t)t->sport << 16 | t->dport);
    h = mix(h, t->proto);
    return h % ct->nbuckets;
}

int ct_init(struct ct_table *ct, size_t nbuckets, size_t max, uint16_t port_lo, uint16_t port_hi)
{
    memset(ct, 0, sizeof *ct);
    ct->nbuckets = nbuckets;
    ct->buckets = calloc(nbuckets, sizeof *ct->buckets);
    if (!ct->buckets)
        return -1;
    for (int i = 0; i < 3; i++) {
        ct->portref[i] = calloc(65536, sizeof(uint16_t));
        if (!ct->portref[i])
            return -1;
        ct->cursor[i] = port_lo;
    }
    ct->max = max;
    ct->port_lo = port_lo;
    ct->port_hi = port_hi;
    ct->next_id = 1;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ct->seed = (uint32_t)(ts.tv_nsec ^ ts.tv_sec ^ (uintptr_t)ct);
    return 0;
}

void ct_free(struct ct_table *ct)
{
    ct_flush(ct);
    while (ct->expects)
        ct_expect_remove(ct, ct->expects, true);
    free(ct->buckets);
    for (int i = 0; i < 3; i++)
        free(ct->portref[i]);
    memset(ct, 0, sizeof *ct);
}

/* ------------------------------------------------------------------ */
/* ports                                                               */
/* ------------------------------------------------------------------ */

bool ct_port_free(struct ct_table *ct, uint8_t proto, uint16_t port)
{
    int i = proto_index(proto);
    return i >= 0 && port != 0 && ct->portref[i][port] == 0;
}

void ct_port_ref(struct ct_table *ct, uint8_t proto, uint16_t port)
{
    int i = proto_index(proto);
    if (i >= 0 && port)
        ct->portref[i][port]++;
}

void ct_port_unref(struct ct_table *ct, uint8_t proto, uint16_t port)
{
    int i = proto_index(proto);
    if (i >= 0 && port && ct->portref[i][port])
        ct->portref[i][port]--;
}

uint16_t ct_port_alloc(struct ct_table *ct, uint8_t proto, uint16_t preferred)
{
    int i = proto_index(proto);
    if (i < 0)
        return 0;
    /* Port preservation: keep the client's port if it is in range and free
     * (ICMP identifiers may be anything). */
    bool pref_ok = proto == PROTO_ICMP ? preferred != 0
                                       : (preferred >= ct->port_lo && preferred <= ct->port_hi);
    if (pref_ok && ct->portref[i][preferred] == 0) {
        ct->portref[i][preferred]++;
        return preferred;
    }
    uint32_t span = (uint32_t)ct->port_hi - ct->port_lo + 1;
    for (uint32_t k = 0; k < span; k++) {
        uint32_t p = ct->port_lo + (ct->cursor[i] - ct->port_lo + k) % span;
        if (ct->portref[i][p] == 0) {
            ct->portref[i][p]++;
            ct->cursor[i] = p + 1 > ct->port_hi ? ct->port_lo : p + 1;
            return (uint16_t)p;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* table                                                               */
/* ------------------------------------------------------------------ */

struct conn *ct_lookup(struct ct_table *ct, const struct tuple *t, int *dir)
{
    for (struct ct_node *n = ct->buckets[tuple_hash(ct, t)]; n; n = n->next) {
        if (tuple_eq(&n->c->t[n->dir], t)) {
            if (dir)
                *dir = n->dir;
            return n->c;
        }
    }
    return NULL;
}

static void hash_insert(struct ct_table *ct, struct conn *c, int dir)
{
    size_t h = tuple_hash(ct, &c->t[dir]);
    c->hn[dir].c = c;
    c->hn[dir].dir = (uint8_t)dir;
    c->hn[dir].next = ct->buckets[h];
    ct->buckets[h] = &c->hn[dir];
}

static void hash_remove(struct ct_table *ct, struct conn *c, int dir)
{
    struct ct_node **pp = &ct->buckets[tuple_hash(ct, &c->t[dir])];
    while (*pp) {
        if (*pp == &c->hn[dir]) {
            *pp = c->hn[dir].next;
            return;
        }
        pp = &(*pp)->next;
    }
}

struct conn *ct_create(struct ct_table *ct, const struct tuple *orig, const struct tuple *reply,
                       uint8_t nat, int origin, uint8_t nat_proto, uint16_t nat_port, int64_t now)
{
    if (ct->count >= ct->max) {
        ct->st_full++;
        return NULL;
    }
    if (ct_lookup(ct, orig, NULL) || ct_lookup(ct, reply, NULL)) {
        ct->st_clash++;
        return NULL;
    }
    struct conn *c = calloc(1, sizeof *c);
    if (!c)
        return NULL;
    c->id = ct->next_id++;
    c->t[DIR_ORIG] = *orig;
    c->t[DIR_REPLY] = *reply;
    c->nat = nat;
    c->origin = (uint8_t)origin;
    c->nat_proto = nat_proto;
    c->nat_port = nat_port;
    c->created = c->last_seen = now;
    c->expires = now + 30000;
    hash_insert(ct, c, DIR_ORIG);
    hash_insert(ct, c, DIR_REPLY);
    c->next = ct->head;
    if (ct->head)
        ct->head->prev = c;
    ct->head = c;
    ct->count++;
    ct->st_created++;
    return c;
}

void ct_destroy(struct ct_table *ct, struct conn *c)
{
    hash_remove(ct, c, DIR_ORIG);
    hash_remove(ct, c, DIR_REPLY);
    if (c->prev)
        c->prev->next = c->next;
    else
        ct->head = c->next;
    if (c->next)
        c->next->prev = c->prev;
    if (c->nat_port)
        ct_port_unref(ct, c->nat_proto, c->nat_port);
    ct->count--;
    free(c);
}

void ct_flush(struct ct_table *ct)
{
    while (ct->head)
        ct_destroy(ct, ct->head);
}

int ct_gc(struct ct_table *ct, int64_t now)
{
    int n = 0;
    struct conn *c = ct->head;
    while (c) {
        struct conn *next = c->next;
        if (c->expires <= now) {
            char buf[96];
            LOGD("conntrack: expire #%llu %s state=%s", (unsigned long long)c->id,
                 tuple_str(&c->t[DIR_ORIG], buf, sizeof buf), tcp_state_name(c->tcp_state));
            ct_destroy(ct, c);
            ct->st_expired++;
            n++;
        }
        c = next;
    }
    struct expect **pp = &ct->expects;
    while (*pp) {
        struct expect *e = *pp;
        if (e->expires <= now) {
            ct_expect_remove(ct, e, true);
            n++;
            continue; /* *pp now points to the next element */
        }
        pp = &e->next;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* state machine                                                       */
/* ------------------------------------------------------------------ */

bool ct_can_create(const struct pkt *p)
{
    switch (p->proto) {
    case PROTO_TCP: return (p->tcp_flags & (TCPF_SYN | TCPF_ACK | TCPF_RST | TCPF_FIN)) == TCPF_SYN;
    case PROTO_UDP: return true;
    case PROTO_ICMP: return p->icmp_type == ICMP_ECHO;
    default: return false;
    }
}

static void tcp_track(struct conn *c, int dir, uint8_t fl)
{
    if (fl & TCPF_RST) {
        c->tcp_state = TCS_CLOSE;
        return;
    }
    bool syn = fl & TCPF_SYN, ack = fl & TCPF_ACK, fin = fl & TCPF_FIN;
    switch (c->tcp_state) {
    case TCS_NONE:
        if (syn && !ack && dir == DIR_ORIG)
            c->tcp_state = TCS_SYN_SENT;
        break;
    case TCS_SYN_SENT:
        if (syn && ack && dir == DIR_REPLY)
            c->tcp_state = TCS_SYN_RECV;
        break;
    case TCS_SYN_RECV:
        if (!(ack && !syn && dir == DIR_ORIG))
            break;
        c->tcp_state = TCS_ESTABLISHED;
        /* the handshake ACK may already carry a FIN */
        __attribute__((fallthrough));
    case TCS_ESTABLISHED:
    case TCS_FIN_WAIT:
    case TCS_CLOSE_WAIT:
        if (fin) {
            c->fin_seen |= (uint8_t)(1u << dir);
            if (c->fin_seen == 3)
                c->tcp_state = TCS_LAST_ACK;
            else
                c->tcp_state = (c->fin_seen & 1) ? TCS_FIN_WAIT : TCS_CLOSE_WAIT;
        }
        break;
    case TCS_LAST_ACK:
        if (ack && !fin)
            c->tcp_state = TCS_TIME_WAIT;
        break;
    case TCS_TIME_WAIT:
    case TCS_CLOSE:
        if (syn && !ack && dir == DIR_ORIG) { /* port reuse by the same client */
            c->tcp_state = TCS_SYN_SENT;
            c->fin_seen = 0;
        }
        break;
    }
}

static int tcp_timeout(const struct conn *c, const struct timeouts *to)
{
    switch (c->tcp_state) {
    case TCS_SYN_SENT: return to->tcp_syn_sent;
    case TCS_SYN_RECV: return to->tcp_syn_recv;
    case TCS_ESTABLISHED: return to->tcp_established;
    case TCS_FIN_WAIT: return to->tcp_fin_wait;
    case TCS_CLOSE_WAIT: return to->tcp_close_wait;
    case TCS_LAST_ACK: return to->tcp_last_ack;
    case TCS_TIME_WAIT: return to->tcp_time_wait;
    case TCS_CLOSE: return to->tcp_close;
    default: return to->tcp_syn_sent;
    }
}

void ct_update(struct ct_table *ct, struct conn *c, int dir, const struct pkt *p, const struct timeouts *to,
               int64_t now)
{
    (void)ct;
    c->pkts[dir]++;
    c->bytes[dir] += p->len;
    c->last_seen = now;
    if (dir == DIR_REPLY)
        c->flags |= CTF_SEEN_REPLY;
    int secs;
    switch (p->proto) {
    case PROTO_TCP:
        tcp_track(c, dir, p->tcp_flags);
        if (c->tcp_state == TCS_ESTABLISHED)
            c->flags |= CTF_ASSURED;
        secs = tcp_timeout(c, to);
        break;
    case PROTO_UDP:
        if ((c->flags & CTF_SEEN_REPLY) && dir == DIR_ORIG)
            c->flags |= CTF_ASSURED;
        secs = (c->flags & CTF_SEEN_REPLY) ? to->udp_replied : to->udp_unreplied;
        break;
    default:
        secs = to->icmp;
        break;
    }
    c->expires = now + (int64_t)secs * 1000;
}

/* ------------------------------------------------------------------ */
/* expectations                                                        */
/* ------------------------------------------------------------------ */

struct expect *ct_expect_add(struct ct_table *ct, const struct expect *tmpl)
{
    struct expect *e = malloc(sizeof *e);
    if (!e)
        return NULL;
    *e = *tmpl;
    e->id = ct->next_id++;
    e->next = ct->expects;
    ct->expects = e;
    ct->nexpect++;
    return e;
}

struct expect *ct_expect_match(struct ct_table *ct, const struct tuple *t)
{
    for (struct expect *e = ct->expects; e; e = e->next)
        if (e->proto == t->proto && e->dst == t->dst && e->dport == t->dport && (!e->src || e->src == t->src))
            return e;
    return NULL;
}

void ct_expect_remove(struct ct_table *ct, struct expect *e, bool release_port)
{
    for (struct expect **pp = &ct->expects; *pp; pp = &(*pp)->next) {
        if (*pp == e) {
            *pp = e->next;
            if (release_port)
                ct_port_unref(ct, e->proto, e->dport);
            ct->nexpect--;
            free(e);
            return;
        }
    }
}

/* ------------------------------------------------------------------ */
/* TCP sequence adjustment                                             */
/* ------------------------------------------------------------------ */

void seqadj_record(struct conn *c, int dir, uint32_t raw_seq, int32_t delta)
{
    struct seqadj *s = &c->seqadj[dir];
    if (s->active && s->corr_pos == raw_seq)
        return;                       /* retransmission of the segment already resized */
    if (!s->active || seq_after(raw_seq, s->corr_pos)) {
        s->corr_pos = raw_seq;
        s->off_before = s->off_after;
        s->off_after += delta;
        s->active = true;
    }
}

bool seqadj_apply(struct conn *c, int dir, struct pkt *p)
{
    if (p->proto != PROTO_TCP)
        return false;
    struct tcphdr *th = (struct tcphdr *)p->l4;
    struct seqadj *me = &c->seqadj[dir], *other = &c->seqadj[!dir];
    bool changed = false;
    if (me->active) {
        uint32_t seq = ntohl(th->seq);
        int32_t off = seq_after(seq, me->corr_pos) ? me->off_after : me->off_before;
        if (off) {
            uint32_t ns = seq + (uint32_t)off;
            csum_replace4(&th->check, seq, ns);
            th->seq = htonl(ns);
            changed = true;
        }
    }
    if (other->active && (p->tcp_flags & TCPF_ACK)) {
        uint32_t ack = ntohl(th->ack_seq);
        int32_t off = seq_after(ack - (uint32_t)other->off_before, other->corr_pos) ? other->off_after
                                                                                    : other->off_before;
        if (off) {
            uint32_t na = ack - (uint32_t)off;
            csum_replace4(&th->check, ack, na);
            th->ack_seq = htonl(na);
            changed = true;
        }
    }
    return changed;
}

/* ------------------------------------------------------------------ */
/* dumping                                                             */
/* ------------------------------------------------------------------ */

const char *tcp_state_name(int s)
{
    static const char *n[] = { "NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT",
                               "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE" };
    return (s >= 0 && s <= TCS_CLOSE) ? n[s] : "?";
}

static void dump_tuple(FILE *f, const struct tuple *t)
{
    char a[16], b[16];
    if (t->proto == PROTO_ICMP)
        fprintf(f, "src=%s dst=%s id=%u", ip_str(t->src, a), ip_str(t->dst, b), t->sport);
    else
        fprintf(f, "src=%s dst=%s sport=%u dport=%u", ip_str(t->src, a), ip_str(t->dst, b), t->sport, t->dport);
}

void ct_dump(struct ct_table *ct, FILE *f, int64_t now)
{
    fprintf(f, "%-5s %-11s %6s  %s\n", "PROTO", "STATE", "TTL", "ORIGINAL  |  REPLY  [NAT] counters flags");
    for (struct conn *c = ct->head; c; c = c->next) {
        const char *st = c->t[0].proto == PROTO_TCP ? tcp_state_name(c->tcp_state)
                         : (c->flags & CTF_SEEN_REPLY) ? "REPLIED" : "UNREPLIED";
        long ttl = (long)((c->expires - now + 999) / 1000);
        fprintf(f, "%-5s %-11s %5lds  ", proto_name(c->t[0].proto), st, ttl < 0 ? 0 : ttl);
        dump_tuple(f, &c->t[DIR_ORIG]);
        fprintf(f, "  |  ");
        dump_tuple(f, &c->t[DIR_REPLY]);
        fprintf(f, "  [%s%s%s]", (c->nat & NAT_SNAT) ? "SNAT" : "", (c->nat == (NAT_SNAT | NAT_DNAT)) ? "+" : "",
                (c->nat & NAT_DNAT) ? "DNAT" : "");
        fprintf(f, " pkts=%llu/%llu bytes=%llu/%llu", (unsigned long long)c->pkts[0], (unsigned long long)c->pkts[1],
                (unsigned long long)c->bytes[0], (unsigned long long)c->bytes[1]);
        if (c->flags & CTF_ASSURED) fprintf(f, " [ASSURED]");
        if (c->flags & CTF_RELATED) fprintf(f, " [RELATED master=%llu]", (unsigned long long)c->master_id);
        if (c->flags & CTF_FTP) fprintf(f, " [FTP-ALG]");
        if (c->seqadj[0].active || c->seqadj[1].active)
            fprintf(f, " [SEQADJ %+d/%+d]", c->seqadj[0].off_after, c->seqadj[1].off_after);
        fprintf(f, " id=%llu\n", (unsigned long long)c->id);
    }
    fprintf(f, "%zu connection(s)\n", ct->count);
}

void ct_dump_expect(struct ct_table *ct, FILE *f, int64_t now)
{
    char a[16], b[16], d[16];
    for (struct expect *e = ct->expects; e; e = e->next) {
        fprintf(f, "%-4s %5llds  %s from=%s to=%s:%u -> %s:%u master=%llu\n", proto_name(e->proto),
                (long long)((e->expires - now + 999) / 1000), e->what, e->src ? ip_str(e->src, a) : "any",
                ip_str(e->dst, b), e->dport, ip_str(e->to_ip, d), e->to_port, (unsigned long long)e->master_id);
    }
    fprintf(f, "%zu expectation(s)\n", ct->nexpect);
}
