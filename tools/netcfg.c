/* netcfg - minimal interface configuration via ioctl, for test beds on
 * systems without iproute2. Run it inside the target namespace (nsenter).
 *
 *   netcfg up    <if>
 *   netcfg addr  <if> <a.b.c.d/n>
 *   netcfg route <if> <net/n>        (0.0.0.0/0 = default route, on-link via <if>)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <net/route.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int parse_cidr(const char *s, struct in_addr *a, int *prefix)
{
    char tmp[64];
    snprintf(tmp, sizeof tmp, "%s", s);
    char *slash = strchr(tmp, '/');
    *prefix = 32;
    if (slash) {
        *slash = 0;
        *prefix = atoi(slash + 1);
    }
    return inet_pton(AF_INET, tmp, a) == 1 && *prefix >= 0 && *prefix <= 32 ? 0 : -1;
}

static void set_sin(struct sockaddr *sa, uint32_t addr_n)
{
    struct sockaddr_in *sin = (struct sockaddr_in *)sa;
    memset(sin, 0, sizeof *sin);
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = addr_n;
}

static int die(const char *what)
{
    fprintf(stderr, "netcfg: %s: %s\n", what, strerror(errno));
    return 1;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: netcfg up <if> | addr <if> <a/n> | route <if> <net/n>\n");
        return 2;
    }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return die("socket");
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", argv[2]);

    if (!strcmp(argv[1], "up")) {
        if (ioctl(s, SIOCGIFFLAGS, &ifr)) return die("SIOCGIFFLAGS");
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        if (ioctl(s, SIOCSIFFLAGS, &ifr)) return die("SIOCSIFFLAGS");
        return 0;
    }
    if (argc < 4) {
        fprintf(stderr, "netcfg: missing address\n");
        return 2;
    }
    struct in_addr a;
    int prefix;
    if (parse_cidr(argv[3], &a, &prefix)) {
        fprintf(stderr, "netcfg: bad address %s\n", argv[3]);
        return 2;
    }
    uint32_t mask = prefix ? htonl(~((1u << (32 - prefix)) - 1)) : 0;
    if (prefix == 32) mask = 0xffffffffu;

    if (!strcmp(argv[1], "addr")) {
        set_sin(&ifr.ifr_addr, a.s_addr);
        if (ioctl(s, SIOCSIFADDR, &ifr)) return die("SIOCSIFADDR");
        set_sin(&ifr.ifr_netmask, mask);
        if (ioctl(s, SIOCSIFNETMASK, &ifr)) return die("SIOCSIFNETMASK");
        memset(&ifr.ifr_addr, 0, sizeof ifr.ifr_addr);
        if (ioctl(s, SIOCGIFFLAGS, &ifr)) return die("SIOCGIFFLAGS");
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        if (ioctl(s, SIOCSIFFLAGS, &ifr)) return die("SIOCSIFFLAGS");
        return 0;
    }
    if (!strcmp(argv[1], "route")) {
        struct rtentry rt;
        memset(&rt, 0, sizeof rt);
        set_sin(&rt.rt_dst, a.s_addr & mask);
        set_sin(&rt.rt_genmask, mask);
        set_sin(&rt.rt_gateway, 0);
        rt.rt_flags = RTF_UP;
        rt.rt_dev = argv[2];
        if (ioctl(s, SIOCADDRT, &rt) && errno != EEXIST) return die("SIOCADDRT");
        return 0;
    }
    fprintf(stderr, "netcfg: unknown command %s\n", argv[1]);
    return 2;
}
