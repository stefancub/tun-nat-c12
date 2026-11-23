/* ftp.c - FTP ALG parsing/formatting and in-place payload rewriting */
#include "ftp.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* Parse "h1,h2,h3,h4,p1,p2" starting at pos. */
static bool parse6(const uint8_t *d, size_t len, size_t pos, uint32_t *ip, uint16_t *port, size_t *endpos)
{
    unsigned v[6];
    for (int i = 0; i < 6; i++) {
        if (pos >= len || !isdigit(d[pos]))
            return false;
        unsigned n = 0;
        int digits = 0;
        while (pos < len && isdigit(d[pos]) && digits < 4) {
            n = n * 10 + (d[pos] - '0');
            pos++;
            digits++;
        }
        if (n > 255 || digits > 3)
            return false;
        v[i] = n;
        if (i < 5) {
            if (pos >= len || d[pos] != ',')
                return false;
            pos++;
        }
    }
    *ip = v[0] << 24 | v[1] << 16 | v[2] << 8 | v[3];
    *port = (uint16_t)(v[4] << 8 | v[5]);
    *endpos = pos;
    return true;
}

static bool prefix_ci(const uint8_t *d, size_t len, const char *s)
{
    size_t n = strlen(s);
    return len >= n && strncasecmp((const char *)d, s, n) == 0;
}

static int parse_eprt(const uint8_t *d, size_t len, struct ftp_match *m)
{
    size_t pos = 5;
    if (pos >= len)
        return 0;
    uint8_t delim = d[pos];
    if (delim < 33 || delim > 126 || isdigit(delim))
        return 0;
    m->start = pos;
    pos++;
    if (pos + 2 > len || d[pos] != '1' || d[pos + 1] != delim)
        return 0;  /* only IPv4 (af=1) */
    pos += 2;
    char addr[16];
    size_t a = 0;
    while (pos < len && d[pos] != delim && a < sizeof addr - 1)
        addr[a++] = (char)d[pos++];
    addr[a] = 0;
    if (pos >= len || d[pos] != delim || ip_parse(addr, &m->ip))
        return 0;
    pos++;
    unsigned port = 0;
    int digits = 0;
    while (pos < len && isdigit(d[pos]) && digits < 6) {
        port = port * 10 + (d[pos++] - '0');
        digits++;
    }
    if (!digits || port == 0 || port > 65535 || pos >= len || d[pos] != delim)
        return 0;
    pos++;
    m->port = (uint16_t)port;
    m->end = pos;
    m->kind = FTP_EPRT;
    return FTP_EPRT;
}

int ftp_parse(const uint8_t *d, size_t len, bool from_client, struct ftp_match *m)
{
    memset(m, 0, sizeof *m);
    if (from_client) {
        if (prefix_ci(d, len, "PORT ")) {
            size_t endpos;
            if (!parse6(d, len, 5, &m->ip, &m->port, &endpos))
                return 0;
            m->start = 5;
            m->end = endpos;
            m->kind = FTP_PORT;
            return FTP_PORT;
        }
        if (prefix_ci(d, len, "EPRT "))
            return parse_eprt(d, len, m);
        return 0;
    }
    if (!prefix_ci(d, len, "227"))
        return 0;
    /* RFC 1123 4.1.2.6: scan for the first digit that starts h1,h2,... */
    size_t lineend = 0;
    while (lineend < len && d[lineend] != '\n')
        lineend++;
    for (size_t i = 3; i < lineend; i++) {
        if (!isdigit(d[i]) || isdigit(d[i - 1]))
            continue;
        size_t endpos;
        if (parse6(d, lineend, i, &m->ip, &m->port, &endpos)) {
            m->start = i;
            m->end = endpos;
            m->kind = FTP_PASV227;
            return FTP_PASV227;
        }
    }
    return 0;
}

size_t ftp_format(int kind, uint32_t ip, uint16_t port, char *buf, size_t n)
{
    int r;
    if (kind == FTP_EPRT) {
        char a[16];
        r = snprintf(buf, n, "|1|%s|%u|", ip_str(ip, a), port);
    } else {
        r = snprintf(buf, n, "%u,%u,%u,%u,%u,%u", ip >> 24, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff,
                     port >> 8, port & 0xff);
    }
    return r < 0 ? 0 : (size_t)r;
}

int32_t pkt_replace_payload(struct pkt *p, size_t start, size_t end, const char *repl, size_t repl_len)
{
    if (start > end || end > p->payload_len)
        return INT32_MIN;
    int32_t delta = (int32_t)repl_len - (int32_t)(end - start);
    if (p->len + (size_t)(delta > 0 ? delta : 0) > p->cap || (int64_t)p->len + delta > 65535)
        return INT32_MIN;
    uint8_t *s = p->payload + start;
    size_t tail = p->payload_len - end;
    memmove(s + repl_len, p->payload + end, tail);
    memcpy(s, repl, repl_len);
    p->len = (size_t)((int64_t)p->len + delta);
    p->l4len = (size_t)((int64_t)p->l4len + delta);
    p->payload_len = (size_t)((int64_t)p->payload_len + delta);
    p->ip->tot_len = htons((uint16_t)p->len);
    ip_csum_fix(p->ip);
    return delta;
}
