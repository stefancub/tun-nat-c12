/* gw.c - packet processing: conntrack lookup, filtering, NAT, ALG, ICMP
 *
 * Packet path (compare with netfilter):
 *
 *   read from side S
 *     -> parse / sanity checks / anti-spoofing
 *     -> ICMP error?  -> find the connection it refers to (RELATED), translate
 *                       outer and embedded headers, forward
 *     -> conntrack lookup (one hash lookup gives connection + direction)
 *          miss: packet for the gateway itself -> input chain (answers ping)
 *                from WAN: expectation (ALG) or port forward -> DNAT
 *                from LAN: SNAT (masquerade) with a newly allocated port
 *     -> forward chain, evaluated on the post-DNAT view, with the
 *        packet state NEW / ESTABLISHED / RELATED / INVALID
 *     -> TTL check (ICMP time exceeded), conntrack state update
 *     -> FTP ALG, TCP sequence adjustment, header rewrite, checksum
 *     -> write to the other side
 */
#include "gw.h"
#include "ftp.h"
#include "log.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

int gw_init(struct gw *g, const struct config *cfg, gw_emit_fn emit, void *user)
{
    memset(g, 0, sizeof *g);
    g->cfg = *cfg;
    g->emit = emit;
    g->user = user;
    g->started = now_ms();
    size_t buckets = 1;
    while (buckets < (size_t)cfg->max_conns)
        buckets <<= 1;
    return ct_init(&g->ct, buckets, (size_t)cfg->max_conns, cfg->port_lo, cfg->port_hi);
}

void gw_free(struct gw *g)
{
    ct_free(&g->ct);
}

int gw_reload(struct gw *g, const struct config *n, char *err, size_t errlen)
{
    struct config *c = &g->cfg;
    if (strcmp(c->lan_if, n->lan_if) || strcmp(c->wan_if, n->wan_if) || c->lan_ip != n->lan_ip ||
        c->wan_ip != n->wan_ip || c->lan_net != n->lan_net || c->lan_mask != n->lan_mask ||
        c->port_lo != n->port_lo || c->port_hi != n->port_hi || c->max_conns != n->max_conns) {
        snprintf(err, errlen, "interfaces, addresses, port_range and max_conns cannot change on reload");
        return -1;
    }
    char ctl[sizeof c->ctl_path];
    strcpy(ctl, c->ctl_path);
    *c = *n;
    strcpy(c->ctl_path, ctl);
    return 0;
}

void gw_tick(struct gw *g)
{
    ct_gc(&g->ct, now_ms());
}

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static uint32_t side_addr(const struct gw *g, int side)
{
    return side == SIDE_LAN ? g->cfg.lan_ip : g->cfg.wan_ip;
}

static void emit(struct gw *g, int side, const uint8_t *data, size_t len)
{
    g->st.tx[side]++;
    g->emit(g, side, data, len);
}

static void log_packet(struct gw *g, int level, const char *verdict, int side, const struct pkt *p, unsigned state,
                       int chain, int rule_idx)
{
    char t[96], st[48], rule[32];
    if (rule_idx >= 0)
        snprintf(rule, sizeof rule, "rule@line%d", g->cfg.rules[rule_idx].line);
    else
        snprintf(rule, sizeof rule, "policy");
    log_msg(level, "%s %s IN=%s %s state=%s by %s", verdict, chain_name(chain), side_name(side),
            tuple_str(&p->t, t, sizeof t), states_str(state, st, sizeof st), rule);
}

/* Build and send an ICMP error about packet p (as received on 'side') back
 * to its sender. Must be called before p is modified. */
static void send_icmp_error(struct gw *g, int side, const struct pkt *p, uint8_t type, uint8_t code)
{
    if (!g->cfg.icmp_errors)
        return;
    if (p->proto == PROTO_ICMP && p->icmp_is_error)
        return;                                   /* never an error about an error */
    if (p->t.src == 0 || p->t.src == 0xffffffffu)
        return;
    uint8_t out[576];
    size_t quote = p->len;
    if (quote > sizeof out - 28)
        quote = sizeof out - 28;
    struct iphdr *ip = (struct iphdr *)out;
    memset(out, 0, 28);
    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = htons((uint16_t)(28 + quote));
    ip->id = htons((uint16_t)rand());
    ip->ttl = 64;
    ip->protocol = PROTO_ICMP;
    ip->saddr = htonl(side_addr(g, side));
    ip->daddr = htonl(p->t.src);
    ip_csum_fix(ip);
    struct icmphdr *ih = (struct icmphdr *)(out + 20);
    ih->type = type;
    ih->code = code;
    memcpy(out + 28, p->data, quote);
    ih->checksum = htons(csum_fold(csum_partial(ih, 8 + quote, 0)));
    g->st.icmp_sent++;
    emit(g, side, out, 28 + quote);
}

/* Packet addressed to the gateway itself. Only ICMP echo is served. */
static void local_input(struct gw *g, int side, struct pkt *p)
{
    g->st.local_in++;
    unsigned state = ct_can_create(p) ? ST_NEW : ST_INVALID;
    int ri;
    int act = filter_eval(&g->cfg, CHAIN_INPUT, side, p, state, &ri);
    if (ri >= 0 && g->cfg.rules[ri].log)
        log_packet(g, LOG_INFO, action_name(act), side, p, state, CHAIN_INPUT, ri);
    if (act == ACT_REJECT) {
        send_icmp_error(g, side, p, ICMP_DEST_UNREACH, ICMP_PKT_FILTERED);
        g->st.rejected++;
        return;
    }
    if (act != ACT_ACCEPT) {
        g->st.drop_filter++;
        return;
    }
    if (p->proto == PROTO_ICMP && p->icmp_type == ICMP_ECHO) {
        uint32_t s = p->t.src, d = p->t.dst;
        p->ip->saddr = htonl(d);
        p->ip->daddr = htonl(s);
        p->ip->ttl = 64;
        ip_csum_fix(p->ip);
        ((struct icmphdr *)p->l4)->type = ICMP_ECHOREPLY;
        l4_csum_fix(p);
        emit(g, side, p->data, p->len);
        return;
    }
    if (p->proto == PROTO_UDP)
        send_icmp_error(g, side, p, ICMP_DEST_UNREACH, ICMP_PORT_UNREACH);
    g->st.local_unhandled++;
}

/* The forward chain sees packets after DNAT and before SNAT. */
static struct pkt filter_view(const struct pkt *p, const struct tuple *target)
{
    struct pkt v = *p;
    v.t.dst = target->dst;
    v.t.dport = target->dport;
    return v;
}

static int side_of_dir(const struct conn *c, int dir)
{
    return dir == DIR_ORIG ? c->origin : !c->origin;
}

/* ------------------------------------------------------------------ */
/* FTP ALG                                                             */
/* ------------------------------------------------------------------ */

static bool ftp_alg(struct gw *g, struct conn *c, int dir, struct pkt *p, int64_t now)
{
    /* Internal client (LAN -> FTP server outside): watch its PORT/EPRT.
     * Internal server (port-forwarded): watch its 227 replies. */
    bool internal_client = (c->nat & NAT_SNAT) && c->origin == SIDE_LAN && dir == DIR_ORIG;
    bool internal_server = (c->nat & NAT_DNAT) && c->origin == SIDE_WAN && dir == DIR_REPLY;
    if (!internal_client && !internal_server)
        return false;
    struct ftp_match m;
    int kind = ftp_parse(p->payload, p->payload_len, internal_client, &m);
    if (!kind)
        return false;

    char a[16], b[16];
    uint32_t internal_ip = internal_client ? c->t[DIR_ORIG].src : c->t[DIR_REPLY].src;
    if (m.ip != internal_ip) {
        LOGW("ftp-alg: conn #%llu announces %s, not the internal host %s; left unchanged",
             (unsigned long long)c->id, ip_str(m.ip, a), ip_str(internal_ip, b));
        return false;
    }
    struct tcphdr *th = (struct tcphdr *)p->l4;
    uint32_t raw_seq = ntohl(th->seq);
    uint16_t pub;
    if (c->alg_valid && c->alg_seq == raw_seq) {
        pub = c->alg_port;           /* retransmission: rewrite identically */
    } else {
        pub = ct_port_alloc(&g->ct, PROTO_TCP, m.port);
        if (!pub) {
            LOGW("ftp-alg: no free public port for data connection");
            return false;
        }
        struct expect e;
        memset(&e, 0, sizeof e);
        e.proto = PROTO_TCP;
        e.src = internal_client ? c->t[DIR_ORIG].dst : c->t[DIR_ORIG].src;  /* the outside peer */
        e.dst = g->cfg.wan_ip;
        e.dport = pub;
        e.to_ip = m.ip;
        e.to_port = m.port;
        e.expires = now + (int64_t)g->cfg.to.expect * 1000;
        e.master_id = c->id;
        snprintf(e.what, sizeof e.what, "ftp-data/%s", kind == FTP_PASV227 ? "pasv" : "active");
        if (!ct_expect_add(&g->ct, &e)) {
            ct_port_unref(&g->ct, PROTO_TCP, pub);
            return false;
        }
        c->alg_valid = true;
        c->alg_seq = raw_seq;
        c->alg_port = pub;
    }
    char repl[64];
    size_t n = ftp_format(kind, g->cfg.wan_ip, pub, repl, sizeof repl);
    int32_t delta = pkt_replace_payload(p, m.start, m.end, repl, n);
    if (delta == INT32_MIN) {
        LOGW("ftp-alg: rewrite does not fit in the packet buffer");
        return false;
    }
    if (delta)
        seqadj_record(c, dir, raw_seq, delta);
    g->st.alg_rewrites++;
    const char *kn = kind == FTP_PORT ? "PORT" : kind == FTP_EPRT ? "EPRT" : "227";
    LOGI("ftp-alg: conn #%llu %s %s:%u rewritten to %s:%u (length %+d); expecting data connection",
         (unsigned long long)c->id, kn, ip_str(m.ip, a), m.port, ip_str(g->cfg.wan_ip, b), pub, delta);
    return true;
}

/* ------------------------------------------------------------------ */
/* ICMP errors (RELATED)                                               */
/* ------------------------------------------------------------------ */

static void inner_set_addr(uint8_t *l4, size_t l4len, uint8_t proto, uint32_t *field_n, uint32_t newa)
{
    uint32_t old = ntohl(*field_n);
    if (old == newa)
        return;
    if (proto == PROTO_UDP && l4len >= 8) {
        uint16_t *ck = (uint16_t *)(l4 + 6);
        if (*ck) {
            csum_replace4(ck, old, newa);
            if (*ck == 0) *ck = 0xffff;
        }
    }
    *field_n = htonl(newa);
}

static void inner_set_port(uint8_t *l4, size_t l4len, uint8_t proto, int off, uint16_t port)
{
    uint16_t *f = (uint16_t *)(l4 + off);
    uint16_t old = ntohs(*f);
    if (old == port)
        return;
    if (proto == PROTO_UDP && l4len >= 8) {
        uint16_t *ck = (uint16_t *)(l4 + 6);
        if (*ck) {
            csum_replace2(ck, old, port);
            if (*ck == 0) *ck = 0xffff;
        }
    } else if (proto == PROTO_ICMP && l4len >= 4) {
        csum_replace2((uint16_t *)(l4 + 2), old, port);
    }
    *f = htons(port);
}

static void handle_icmp_error(struct gw *g, int side, struct pkt *p)
{
    struct iphdr *iip;
    uint8_t *il4;
    size_t il4len;
    struct tuple it, look;
    if (pkt_icmp_inner(p, &iip, &il4, &il4len, &it)) {
        g->st.drop_invalid++;
        return;
    }
    /* The embedded datagram was sent towards the error's sender; inverting it
     * gives the tuple of the error's own direction. */
    tuple_invert(&it, &look);
    int dir;
    struct conn *c = ct_lookup(&g->ct, &look, &dir);
    if (!c || side_of_dir(c, dir) != side) {
        g->st.drop_nomatch++;
        LOGD("icmp error from %s matches no connection", side_name(side));
        return;
    }
    struct tuple target;
    tuple_invert(&c->t[!dir], &target);
    struct pkt v = *p;
    v.t.dst = target.dst;
    int ri;
    int act = filter_eval(&g->cfg, CHAIN_FORWARD, side, &v, ST_RELATED, &ri);
    if (ri >= 0 && g->cfg.rules[ri].log)
        log_packet(g, LOG_INFO, action_name(act), side, p, ST_RELATED, CHAIN_FORWARD, ri);
    if (act != ACT_ACCEPT) {
        g->st.drop_filter++;
        return;
    }
    if (p->ip->ttl <= 1) {
        g->st.drop_ttl++;
        return;
    }
    /* Embedded datagram: restore it to the form its sender used. */
    const struct tuple *orig = &c->t[!dir];
    inner_set_addr(il4, il4len, iip->protocol, &iip->saddr, orig->src);
    inner_set_addr(il4, il4len, iip->protocol, &iip->daddr, orig->dst);
    if (iip->protocol == PROTO_ICMP) {
        inner_set_port(il4, il4len, PROTO_ICMP, 4, orig->sport);
    } else {
        inner_set_port(il4, il4len, iip->protocol, 0, orig->sport);
        inner_set_port(il4, il4len, iip->protocol, 2, orig->dport);
    }
    ip_csum_fix(iip);
    /* Outer header. */
    if (p->t.src == c->t[dir].src)
        pkt_set_saddr(p, target.src);
    pkt_set_daddr(p, target.dst);
    pkt_dec_ttl(p);
    l4_csum_fix(p);
    g->st.icmp_related++;
    c->last_seen = now_ms();
    char t[96];
    LOGD("icmp type %u code %u related to conn #%llu (%s)", p->icmp_type, p->icmp_code,
         (unsigned long long)c->id, tuple_str(&c->t[DIR_ORIG], t, sizeof t));
    emit(g, !side, p->data, p->len);
}

/* ------------------------------------------------------------------ */
/* main path                                                           */
/* ------------------------------------------------------------------ */

void gw_process(struct gw *g, int side, uint8_t *buf, size_t len, size_t cap)
{
    struct config *cfg = &g->cfg;
    int64_t now = now_ms();
    g->st.rx[side]++;

    struct pkt p;
    const char *why;
    if (pkt_parse(&p, buf, len, cap, &why)) {
        if (p.is_fragment)
            g->st.drop_frag++;
        else
            g->st.drop_invalid++;
        LOGD("drop from %s: %s", side_name(side), why);
        return;
    }
    /* Anti-spoofing: LAN packets must come from lan_net, WAN packets must not. */
    bool src_in_lan = (p.t.src & cfg->lan_mask) == cfg->lan_net;
    if ((side == SIDE_LAN) != src_in_lan) {
        g->st.drop_spoof++;
        char a[16];
        LOGD("drop spoofed source %s on %s", ip_str(p.t.src, a), side_name(side));
        return;
    }

    if (p.proto == PROTO_ICMP && p.icmp_is_error) {
        handle_icmp_error(g, side, &p);
        return;
    }

    int dir = DIR_ORIG;
    struct conn *c = ct_lookup(&g->ct, &p.t, &dir);
    unsigned state;
    int ri;
    char tb[96];

    if (c) {
        if (side_of_dir(c, dir) != side) {
            g->st.drop_invalid++;
            return;
        }
        state = ST_ESTABLISHED;
        struct tuple target;
        tuple_invert(&c->t[!dir], &target);
        struct pkt v = filter_view(&p, &target);
        int act = filter_eval(cfg, CHAIN_FORWARD, side, &v, state, &ri);
        if (ri >= 0 && cfg->rules[ri].log)
            log_packet(g, LOG_INFO, action_name(act), side, &v, state, CHAIN_FORWARD, ri);
        if (act != ACT_ACCEPT) {
            if (act == ACT_REJECT) {
                send_icmp_error(g, side, &p, ICMP_DEST_UNREACH, ICMP_PKT_FILTERED);
                g->st.rejected++;
            } else {
                g->st.drop_filter++;
            }
            return;
        }
    } else {
        /* No connection yet. */
        struct expect *e = NULL;
        const struct port_forward *f = NULL;
        bool to_gw = (side == SIDE_LAN) ? (p.t.dst == cfg->lan_ip || p.t.dst == cfg->wan_ip)
                                        : (p.t.dst == cfg->wan_ip);
        if (side == SIDE_WAN && p.t.dst == cfg->wan_ip && (p.proto == PROTO_TCP || p.proto == PROTO_UDP)) {
            e = ct_expect_match(&g->ct, &p.t);
            if (!e)
                f = config_find_forward(cfg, p.proto, p.t.dport);
            if (e || f)
                to_gw = false;
        }
        if (to_gw) {
            local_input(g, side, &p);
            return;
        }
        if (side == SIDE_LAN && (p.t.dst & cfg->lan_mask) == cfg->lan_net) {
            g->st.drop_nomatch++;     /* LAN-to-LAN traffic never crosses the gateway */
            return;
        }
        if (side == SIDE_WAN && !e && !f) {
            g->st.drop_nomatch++;
            LOGD("drop unsolicited %s", tuple_str(&p.t, tb, sizeof tb));
            return;
        }

        state = ct_can_create(&p) ? (e ? ST_RELATED : ST_NEW) : ST_INVALID;
        struct tuple reply = { .proto = p.proto };
        uint8_t nat;
        uint16_t np = 0;
        if (side == SIDE_LAN) {
            reply.src = p.t.dst;
            reply.dst = cfg->wan_ip;
            reply.sport = p.t.dport;
            nat = NAT_SNAT;
        } else {
            reply.src = e ? e->to_ip : f->to_ip;
            reply.sport = e ? e->to_port : f->to_port;
            reply.dst = p.t.src;
            reply.dport = p.t.sport;
            nat = NAT_DNAT;
        }
        struct tuple target;
        tuple_invert(&reply, &target);
        struct pkt v = filter_view(&p, &target);
        int act = filter_eval(cfg, CHAIN_FORWARD, side, &v, state, &ri);
        if (state == ST_INVALID) {
            /* Without a connection there is no NAT mapping: an INVALID packet
             * is never forwarded, whatever the rules say. */
            if (ri >= 0 && cfg->rules[ri].log)
                log_packet(g, LOG_INFO, "DROP(invalid)", side, &v, state, CHAIN_FORWARD, ri);
            g->st.drop_invalid++;
            return;
        }
        if (act != ACT_ACCEPT) {
            if ((ri >= 0 && cfg->rules[ri].log) || log_get_level() >= LOG_DEBUG)
                log_packet(g, LOG_INFO, action_name(act), side, &v, state, CHAIN_FORWARD, ri);
            if (act == ACT_REJECT) {
                send_icmp_error(g, side, &p, ICMP_DEST_UNREACH, ICMP_PKT_FILTERED);
                g->st.rejected++;
            } else {
                g->st.drop_filter++;
            }
            return;
        }
        if (ri >= 0 && cfg->rules[ri].log)
            log_packet(g, LOG_INFO, "ACCEPT", side, &v, state, CHAIN_FORWARD, ri);

        if (side == SIDE_LAN) {
            np = ct_port_alloc(&g->ct, p.proto, p.t.sport);
            if (!np) {
                g->st.drop_full++;
                LOGW("SNAT port range exhausted for %s", proto_name(p.proto));
                return;
            }
            reply.dport = np;
            if (p.proto == PROTO_ICMP)
                reply.sport = np;
        } else if (e) {
            np = e->dport;           /* reservation moves from the expectation to the connection */
        }
        c = ct_create(&g->ct, &p.t, &reply, nat, side, p.proto, np, now);
        if (!c) {
            if (side == SIDE_LAN)
                ct_port_unref(&g->ct, p.proto, np);
            g->st.drop_full++;
            LOGW("cannot create connection for %s (table full or tuple clash)", tuple_str(&p.t, tb, sizeof tb));
            return;
        }
        if (e) {
            c->flags |= CTF_RELATED;
            c->master_id = e->master_id;
            ct_expect_remove(&g->ct, e, false);
            g->ct.st_expect_hit++;
        }
        if (f)
            ((struct port_forward *)f)->hits++;
        if (cfg->ftp_alg && p.proto == PROTO_TCP &&
            ((side == SIDE_LAN && p.t.dport == 21) || (f && f->to_port == 21)))
            c->flags |= CTF_FTP;
        dir = DIR_ORIG;
        char rb[96];
        LOGI("conntrack: new #%llu %s%s => %s%s", (unsigned long long)c->id, tuple_str(&c->t[DIR_ORIG], tb, sizeof tb),
             nat == NAT_SNAT ? " [SNAT]" : " [DNAT]", tuple_str(&c->t[DIR_REPLY], rb, sizeof rb),
             (c->flags & CTF_RELATED) ? " RELATED" : "");
    }

    if (p.ip->ttl <= 1) {
        send_icmp_error(g, side, &p, ICMP_TIME_EXCEEDED, ICMP_EXC_TTL);
        g->st.drop_ttl++;
        return;
    }

    ct_update(&g->ct, c, dir, &p, &cfg->to, now);

    bool mangled = false;
    if ((c->flags & CTF_FTP) && p.payload_len)
        mangled = ftp_alg(g, c, dir, &p, now);
    seqadj_apply(c, dir, &p);
    pkt_dec_ttl(&p);
    struct tuple target;
    tuple_invert(&c->t[!dir], &target);
    pkt_rewrite(&p, &target);
    if (mangled)
        l4_csum_fix(&p);
    emit(g, !side, p.data, p.len);
}

/* ------------------------------------------------------------------ */
/* reporting                                                           */
/* ------------------------------------------------------------------ */

void gw_dump_stats(struct gw *g, FILE *f)
{
    struct gw_stats *s = &g->st;
    long up = (long)((now_ms() - g->started) / 1000);
    fprintf(f, "uptime            %lds\n", up);
    fprintf(f, "packets rx        lan=%llu wan=%llu\n", (unsigned long long)s->rx[0], (unsigned long long)s->rx[1]);
    fprintf(f, "packets tx        lan=%llu wan=%llu (errors %llu)\n", (unsigned long long)s->tx[0],
            (unsigned long long)s->tx[1], (unsigned long long)s->tx_errors);
    fprintf(f, "dropped           invalid=%llu spoof=%llu filter=%llu nomatch=%llu ttl=%llu full=%llu frag=%llu\n",
            (unsigned long long)s->drop_invalid, (unsigned long long)s->drop_spoof,
            (unsigned long long)s->drop_filter, (unsigned long long)s->drop_nomatch,
            (unsigned long long)s->drop_ttl, (unsigned long long)s->drop_full, (unsigned long long)s->drop_frag);
    fprintf(f, "rejected          %llu\n", (unsigned long long)s->rejected);
    fprintf(f, "local             in=%llu unhandled=%llu\n", (unsigned long long)s->local_in,
            (unsigned long long)s->local_unhandled);
    fprintf(f, "icmp              sent=%llu related-forwarded=%llu\n", (unsigned long long)s->icmp_sent,
            (unsigned long long)s->icmp_related);
    fprintf(f, "ftp alg rewrites  %llu (expectations used %llu)\n", (unsigned long long)s->alg_rewrites,
            (unsigned long long)g->ct.st_expect_hit);
    fprintf(f, "conntrack         current=%zu created=%llu expired=%llu full=%llu clash=%llu expectations=%zu\n",
            g->ct.count, (unsigned long long)g->ct.st_created, (unsigned long long)g->ct.st_expired,
            (unsigned long long)g->ct.st_full, (unsigned long long)g->ct.st_clash, g->ct.nexpect);
}

void gw_dump_rules(struct gw *g, FILE *f)
{
    struct config *c = &g->cfg;
    char a[16], b[16];
    fprintf(f, "lan %s %s/%d  wan %s %s  snat ports %u-%u  ftp_alg %s\n", c->lan_if, ip_str(c->lan_ip, a),
            __builtin_popcount(c->lan_mask), c->wan_if, ip_str(c->wan_ip, b), c->port_lo, c->port_hi,
            c->ftp_alg ? "on" : "off");
    for (int ch = 0; ch < 2; ch++) {
        fprintf(f, "\nchain %s (policy %s)\n", chain_name(ch), action_name(c->policy[ch]));
        for (int i = 0; i < c->nrules; i++)
            if (c->rules[i].chain == ch)
                fprintf(f, "  %8llu hits  line %-3d %s\n", (unsigned long long)c->rules[i].hits, c->rules[i].line,
                        c->rules[i].text);
    }
    fprintf(f, "\nport forwards\n");
    for (int i = 0; i < c->nfwd; i++)
        fprintf(f, "  %8llu conns %s %s:%u -> %s:%u\n", (unsigned long long)c->fwd[i].hits, proto_name(c->fwd[i].proto),
                ip_str(c->wan_ip, a), c->fwd[i].port, ip_str(c->fwd[i].to_ip, b), c->fwd[i].to_port);
}
