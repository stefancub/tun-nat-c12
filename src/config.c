/* config.c - configuration file parser and the rule engine
 *
 * Syntax (one directive per line, '#' starts a comment):
 *
 *   lan_if tun-lan               wan_if tun-wan
 *   lan_netns /run/netns/lan     wan_netns /run/netns/wan      (optional)
 *   lan_ip 192.168.1.1           lan_net 192.168.1.0/24        wan_ip 203.0.113.1
 *   port_range 40000-60999       max_conns 16384
 *   log_level info               log_file /var/log/tunnat.log  ctl_socket /run/tunnat.sock
 *   ftp_alg on                   icmp_errors on
 *   timeout tcp_established 7440
 *   policy forward drop
 *   rule forward accept state established,related
 *   rule forward accept in lan proto tcp dport 80,443,8000-8100 log
 *   rule forward reject in lan proto tcp dport 25
 *   forward tcp 8080 192.168.1.10:80
 *
 * Rules are evaluated top to bottom; the first match decides. The forward
 * chain sees packets after destination NAT (like netfilter's FORWARD chain),
 * so a rule for port-forwarded traffic matches the internal address/port.
 */
#include "config.h"
#include "log.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void config_defaults(struct config *c)
{
    memset(c, 0, sizeof *c);
    strcpy(c->lan_if, "tun-lan");
    strcpy(c->wan_if, "tun-wan");
    c->port_lo = 40000;
    c->port_hi = 60999;
    c->log_level = LOG_INFO;
    strcpy(c->ctl_path, "/run/tunnat.sock");
    c->ftp_alg = true;
    c->icmp_errors = true;
    c->max_conns = 16384;
    c->policy[CHAIN_INPUT] = ACT_ACCEPT;
    c->policy[CHAIN_FORWARD] = ACT_ACCEPT;
    /* Defaults modelled on Linux nf_conntrack, shortened where Linux is very long. */
    c->to.tcp_syn_sent = 120;
    c->to.tcp_syn_recv = 60;
    c->to.tcp_established = 7440;
    c->to.tcp_fin_wait = 120;
    c->to.tcp_close_wait = 60;
    c->to.tcp_last_ack = 30;
    c->to.tcp_time_wait = 120;
    c->to.tcp_close = 10;
    c->to.udp_unreplied = 30;
    c->to.udp_replied = 180;
    c->to.icmp = 30;
    c->to.expect = 60;
}

static int fail(char *err, size_t n, int line, const char *fmt, ...)
{
    char msg[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    snprintf(err, n, "line %d: %s", line, msg);
    return -1;
}

static int parse_bool(const char *s, bool *b)
{
    if (!strcasecmp(s, "on") || !strcasecmp(s, "yes") || !strcmp(s, "1") || !strcasecmp(s, "true")) { *b = true; return 0; }
    if (!strcasecmp(s, "off") || !strcasecmp(s, "no") || !strcmp(s, "0") || !strcasecmp(s, "false")) { *b = false; return 0; }
    return -1;
}

static int parse_u16(const char *s, uint16_t *v)
{
    char *end;
    errno = 0;
    long n = strtol(s, &end, 10);
    if (errno || *end || n < 0 || n > 65535)
        return -1;
    *v = (uint16_t)n;
    return 0;
}

static int parse_portspec(char *s, struct portspec *ps)
{
    ps->n = 0;
    for (char *save = NULL, *tok = strtok_r(s, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (ps->n >= MAX_PORTSPEC)
            return -1;
        char *dash = strchr(tok, '-');
        uint16_t lo, hi;
        if (dash) {
            *dash = 0;
            if (parse_u16(tok, &lo) || parse_u16(dash + 1, &hi) || lo > hi)
                return -1;
        } else {
            if (parse_u16(tok, &lo))
                return -1;
            hi = lo;
        }
        ps->lo[ps->n] = lo;
        ps->hi[ps->n] = hi;
        ps->n++;
    }
    return ps->n ? 0 : -1;
}

static int parse_proto(const char *s)
{
    if (!strcasecmp(s, "tcp")) return PROTO_TCP;
    if (!strcasecmp(s, "udp")) return PROTO_UDP;
    if (!strcasecmp(s, "icmp")) return PROTO_ICMP;
    if (!strcasecmp(s, "any") || !strcasecmp(s, "all")) return 0;
    return -1;
}

static int parse_states(char *s, unsigned *st)
{
    *st = 0;
    for (char *save = NULL, *tok = strtok_r(s, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (!strcasecmp(tok, "new")) *st |= ST_NEW;
        else if (!strcasecmp(tok, "established")) *st |= ST_ESTABLISHED;
        else if (!strcasecmp(tok, "related")) *st |= ST_RELATED;
        else if (!strcasecmp(tok, "invalid")) *st |= ST_INVALID;
        else return -1;
    }
    return 0;
}

static int parse_action(const char *s)
{
    if (!strcasecmp(s, "accept")) return ACT_ACCEPT;
    if (!strcasecmp(s, "drop")) return ACT_DROP;
    if (!strcasecmp(s, "reject")) return ACT_REJECT;
    return -1;
}

static int parse_chain(const char *s)
{
    if (!strcasecmp(s, "input")) return CHAIN_INPUT;
    if (!strcasecmp(s, "forward")) return CHAIN_FORWARD;
    return -1;
}

static int set_timeout(struct config *c, const char *name, int v)
{
    static const struct { const char *n; size_t off; } map[] = {
        { "tcp_syn_sent", offsetof(struct timeouts, tcp_syn_sent) },
        { "tcp_syn_recv", offsetof(struct timeouts, tcp_syn_recv) },
        { "tcp_established", offsetof(struct timeouts, tcp_established) },
        { "tcp_fin_wait", offsetof(struct timeouts, tcp_fin_wait) },
        { "tcp_close_wait", offsetof(struct timeouts, tcp_close_wait) },
        { "tcp_last_ack", offsetof(struct timeouts, tcp_last_ack) },
        { "tcp_time_wait", offsetof(struct timeouts, tcp_time_wait) },
        { "tcp_close", offsetof(struct timeouts, tcp_close) },
        { "udp_unreplied", offsetof(struct timeouts, udp_unreplied) },
        { "udp_replied", offsetof(struct timeouts, udp_replied) },
        { "icmp", offsetof(struct timeouts, icmp) },
        { "expect", offsetof(struct timeouts, expect) },
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
        if (!strcmp(map[i].n, name)) {
            *(int *)((char *)&c->to + map[i].off) = v;
            return 0;
        }
    return -1;
}

#define MAXTOK 32

static int parse_rule(struct config *c, char **tok, int ntok, int line, const char *raw, char *err, size_t errlen)
{
    if (c->nrules >= MAX_RULES)
        return fail(err, errlen, line, "too many rules (max %d)", MAX_RULES);
    if (ntok < 3)
        return fail(err, errlen, line, "usage: rule <input|forward> <accept|drop|reject> [matches...]");
    struct rule r;
    memset(&r, 0, sizeof r);
    r.in = -1;
    r.line = line;
    snprintf(r.text, sizeof r.text, "%s", raw);
    if ((r.chain = parse_chain(tok[1])) < 0)
        return fail(err, errlen, line, "unknown chain '%s'", tok[1]);
    if ((r.action = parse_action(tok[2])) < 0)
        return fail(err, errlen, line, "unknown action '%s'", tok[2]);

    for (int i = 3; i < ntok; i++) {
        const char *k = tok[i];
        if (!strcmp(k, "log")) { r.log = true; continue; }
        if (i + 1 >= ntok)
            return fail(err, errlen, line, "'%s' needs a value", k);
        char *v = tok[++i];
        if (!strcmp(k, "in")) {
            if (!strcmp(v, "lan")) r.in = SIDE_LAN;
            else if (!strcmp(v, "wan")) r.in = SIDE_WAN;
            else return fail(err, errlen, line, "in must be lan or wan");
        } else if (!strcmp(k, "proto")) {
            if ((r.proto = parse_proto(v)) < 0)
                return fail(err, errlen, line, "unknown protocol '%s'", v);
        } else if (!strcmp(k, "src") || !strcmp(k, "dst")) {
            bool neg = (*v == '!');
            uint32_t a, m;
            if (cidr_parse(v + neg, &a, &m))
                return fail(err, errlen, line, "bad address '%s'", v);
            if (k[0] == 's') { r.has_src = true; r.neg_src = neg; r.src = a; r.src_mask = m; }
            else { r.has_dst = true; r.neg_dst = neg; r.dst = a; r.dst_mask = m; }
        } else if (!strcmp(k, "sport") || !strcmp(k, "dport")) {
            if (parse_portspec(v, k[0] == 's' ? &r.sport : &r.dport))
                return fail(err, errlen, line, "bad port list '%s'", v);
        } else if (!strcmp(k, "state")) {
            if (parse_states(v, &r.states))
                return fail(err, errlen, line, "bad state list '%s'", v);
        } else {
            return fail(err, errlen, line, "unknown match '%s'", k);
        }
    }
    if ((r.sport.n || r.dport.n) && r.proto == PROTO_ICMP)
        return fail(err, errlen, line, "port matches need proto tcp or udp");
    c->rules[c->nrules++] = r;
    return 0;
}

static int parse_forward(struct config *c, char **tok, int ntok, int line, char *err, size_t errlen)
{
    if (ntok != 4)
        return fail(err, errlen, line, "usage: forward <tcp|udp> <public-port> <ip>:<port>");
    if (c->nfwd >= MAX_FWDS)
        return fail(err, errlen, line, "too many forwards");
    struct port_forward f = { .line = line };
    int pr = parse_proto(tok[1]);
    if (pr != PROTO_TCP && pr != PROTO_UDP)
        return fail(err, errlen, line, "forward supports tcp or udp");
    f.proto = (uint8_t)pr;
    if (parse_u16(tok[2], &f.port) || f.port == 0)
        return fail(err, errlen, line, "bad public port");
    char *colon = strrchr(tok[3], ':');
    if (!colon)
        return fail(err, errlen, line, "target must be ip:port");
    *colon = 0;
    if (ip_parse(tok[3], &f.to_ip) || parse_u16(colon + 1, &f.to_port) || f.to_port == 0)
        return fail(err, errlen, line, "bad target");
    if (config_find_forward(c, f.proto, f.port))
        return fail(err, errlen, line, "duplicate forward for %s/%u", proto_name(f.proto), f.port);
    c->fwd[c->nfwd++] = f;
    return 0;
}

int config_parse_line(struct config *c, char *line, int lineno, char *err, size_t errlen)
{
    char *hash = strchr(line, '#');
    if (hash)
        *hash = 0;
    /* keep a trimmed copy for rule text */
    char raw[200];
    char *s = line;
    while (isspace((unsigned char)*s)) s++;
    size_t l = strlen(s);
    while (l && isspace((unsigned char)s[l - 1])) s[--l] = 0;
    if (!*s)
        return 0;
    snprintf(raw, sizeof raw, "%s", s);

    char *tok[MAXTOK];
    int n = 0;
    for (char *save = NULL, *t = strtok_r(s, " \t", &save); t; t = strtok_r(NULL, " \t", &save)) {
        if (n >= MAXTOK)
            return fail(err, errlen, lineno, "too many tokens");
        tok[n++] = t;
    }
    const char *k = tok[0];

    if (!strcmp(k, "rule"))
        return parse_rule(c, tok, n, lineno, raw, err, errlen);
    if (!strcmp(k, "forward"))
        return parse_forward(c, tok, n, lineno, err, errlen);
    if (!strcmp(k, "timeout")) {
        if (n != 3)
            return fail(err, errlen, lineno, "usage: timeout <name> <seconds>");
        char *end;
        long v = strtol(tok[2], &end, 10);
        if (*end || v <= 0 || v > 864000)
            return fail(err, errlen, lineno, "bad timeout value");
        if (set_timeout(c, tok[1], (int)v))
            return fail(err, errlen, lineno, "unknown timeout '%s'", tok[1]);
        return 0;
    }
    if (n != 2 && strcmp(k, "policy"))
        return fail(err, errlen, lineno, "'%s' takes exactly one value", k);

    if (!strcmp(k, "lan_if") || !strcmp(k, "wan_if")) {
        if (strlen(tok[1]) >= 16)
            return fail(err, errlen, lineno, "interface name too long");
        strcpy(k[0] == 'l' ? c->lan_if : c->wan_if, tok[1]);
    } else if (!strcmp(k, "lan_netns") || !strcmp(k, "wan_netns")) {
        snprintf(k[0] == 'l' ? c->lan_netns : c->wan_netns, 256, "%s", tok[1]);
    } else if (!strcmp(k, "lan_ip")) {
        if (ip_parse(tok[1], &c->lan_ip)) return fail(err, errlen, lineno, "bad lan_ip");
    } else if (!strcmp(k, "wan_ip")) {
        if (ip_parse(tok[1], &c->wan_ip)) return fail(err, errlen, lineno, "bad wan_ip");
    } else if (!strcmp(k, "lan_net")) {
        if (cidr_parse(tok[1], &c->lan_net, &c->lan_mask)) return fail(err, errlen, lineno, "bad lan_net");
    } else if (!strcmp(k, "port_range")) {
        struct portspec ps;
        if (parse_portspec(tok[1], &ps) || ps.n != 1 || ps.lo[0] < 1024 || ps.hi[0] - ps.lo[0] < 16)
            return fail(err, errlen, lineno, "port_range must be LO-HI above 1023, at least 16 ports");
        c->port_lo = ps.lo[0];
        c->port_hi = ps.hi[0];
    } else if (!strcmp(k, "log_level")) {
        if ((c->log_level = log_level_parse(tok[1])) < 0)
            return fail(err, errlen, lineno, "log_level is error|warn|info|debug");
    } else if (!strcmp(k, "log_file")) {
        snprintf(c->log_file, sizeof c->log_file, "%s", tok[1]);
    } else if (!strcmp(k, "ctl_socket")) {
        if (strlen(tok[1]) >= sizeof c->ctl_path)
            return fail(err, errlen, lineno, "ctl_socket path too long");
        strcpy(c->ctl_path, tok[1]);
    } else if (!strcmp(k, "ftp_alg")) {
        if (parse_bool(tok[1], &c->ftp_alg)) return fail(err, errlen, lineno, "ftp_alg is on|off");
    } else if (!strcmp(k, "icmp_errors")) {
        if (parse_bool(tok[1], &c->icmp_errors)) return fail(err, errlen, lineno, "icmp_errors is on|off");
    } else if (!strcmp(k, "max_conns")) {
        long v = strtol(tok[1], NULL, 10);
        if (v < 16 || v > 1000000) return fail(err, errlen, lineno, "max_conns out of range");
        c->max_conns = (int)v;
    } else if (!strcmp(k, "policy")) {
        int ch, a;
        if (n != 3 || (ch = parse_chain(tok[1])) < 0 || (a = parse_action(tok[2])) < 0 || a == ACT_REJECT)
            return fail(err, errlen, lineno, "usage: policy <input|forward> <accept|drop>");
        c->policy[ch] = a;
    } else {
        return fail(err, errlen, lineno, "unknown directive '%s'", k);
    }
    return 0;
}

int config_load(const char *path, struct config *c, char *err, size_t errlen)
{
    config_defaults(c);
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(err, errlen, "%s: %s", path, strerror(errno));
        return -1;
    }
    char line[512];
    int lineno = 0;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        if (config_parse_line(c, line, lineno, err, errlen)) {
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    if (!c->lan_ip || !c->wan_ip || !c->lan_mask) {
        snprintf(err, errlen, "lan_ip, lan_net and wan_ip are required");
        return -1;
    }
    if ((c->lan_ip & c->lan_mask) != c->lan_net) {
        snprintf(err, errlen, "lan_ip is not inside lan_net");
        return -1;
    }
    for (int i = 0; i < c->nfwd; i++)
        if (c->fwd[i].port >= c->port_lo && c->fwd[i].port <= c->port_hi) {
            snprintf(err, errlen, "line %d: forwarded port %u lies inside port_range", c->fwd[i].line, c->fwd[i].port);
            return -1;
        }
    return 0;
}

/* ------------------------------------------------------------------ */
/* rule engine                                                         */
/* ------------------------------------------------------------------ */

static bool port_match(const struct portspec *ps, uint16_t port)
{
    if (ps->n == 0)
        return true;
    for (int i = 0; i < ps->n; i++)
        if (port >= ps->lo[i] && port <= ps->hi[i])
            return true;
    return false;
}

static bool rule_match(const struct rule *r, int in_side, const struct pkt *p, unsigned state)
{
    if (r->in >= 0 && r->in != in_side) return false;
    if (r->proto && r->proto != p->proto) return false;
    if (r->has_src && (((p->t.src & r->src_mask) == r->src) == r->neg_src)) return false;
    if (r->has_dst && (((p->t.dst & r->dst_mask) == r->dst) == r->neg_dst)) return false;
    if (r->sport.n || r->dport.n) {
        if (p->proto != PROTO_TCP && p->proto != PROTO_UDP) return false;
        if (!port_match(&r->sport, p->t.sport)) return false;
        if (!port_match(&r->dport, p->t.dport)) return false;
    }
    if (r->states && !(r->states & state)) return false;
    return true;
}

int filter_eval(struct config *c, int chain, int in_side, const struct pkt *p, unsigned state, int *rule_idx)
{
    for (int i = 0; i < c->nrules; i++) {
        struct rule *r = &c->rules[i];
        if (r->chain == chain && rule_match(r, in_side, p, state)) {
            r->hits++;
            *rule_idx = i;
            return r->action;
        }
    }
    *rule_idx = -1;
    return c->policy[chain];
}

const struct port_forward *config_find_forward(const struct config *c, uint8_t proto, uint16_t port)
{
    for (int i = 0; i < c->nfwd; i++)
        if (c->fwd[i].proto == proto && c->fwd[i].port == port)
            return &c->fwd[i];
    return NULL;
}

const char *action_name(int a)
{
    return a == ACT_ACCEPT ? "ACCEPT" : a == ACT_DROP ? "DROP" : "REJECT";
}

const char *chain_name(int c) { return c == CHAIN_INPUT ? "input" : "forward"; }

char *states_str(unsigned st, char *buf, size_t n)
{
    buf[0] = 0;
    const char *names[] = { "NEW", "ESTABLISHED", "RELATED", "INVALID" };
    for (int i = 0; i < 4; i++)
        if (st & (1u << i)) {
            if (buf[0]) strncat(buf, ",", n - strlen(buf) - 1);
            strncat(buf, names[i], n - strlen(buf) - 1);
        }
    if (!buf[0])
        snprintf(buf, n, "-");
    return buf;
}
