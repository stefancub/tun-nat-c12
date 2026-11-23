/* natctl - query and control a running tunnat gateway
 *
 * usage: natctl [-s socket] [-w seconds] <conntrack|expect|stats|rules|flush|reload|help>
 *   -w N   watch mode: refresh every N seconds (like `watch conntrack -L`)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int query(const char *path, const char *cmd)
{
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof sa)) {
        fprintf(stderr, "natctl: cannot connect to %s: %s\n", path, strerror(errno));
        if (s >= 0) close(s);
        return 1;
    }
    char line[160];
    int n = snprintf(line, sizeof line, "%s\n", cmd);
    if (write(s, line, (size_t)n) != n) {
        close(s);
        return 1;
    }
    char buf[8192];
    ssize_t r;
    while ((r = read(s, buf, sizeof buf)) > 0)
        fwrite(buf, 1, (size_t)r, stdout);
    fflush(stdout);
    close(s);
    return 0;
}

int main(int argc, char **argv)
{
    const char *path = "/run/tunnat.sock";
    int watch = 0, opt;
    while ((opt = getopt(argc, argv, "s:w:h")) != -1) {
        if (opt == 's') path = optarg;
        else if (opt == 'w') watch = atoi(optarg);
        else {
            fprintf(stderr, "usage: natctl [-s socket] [-w seconds] <conntrack|expect|stats|rules|flush|reload>\n");
            return 2;
        }
    }
    const char *cmd = optind < argc ? argv[optind] : "conntrack";
    if (!watch)
        return query(path, cmd);
    for (;;) {
        printf("\033[H\033[2J");
        if (query(path, cmd))
            return 1;
        sleep((unsigned)watch);
    }
}
