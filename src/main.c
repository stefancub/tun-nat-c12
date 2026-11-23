/* main.c - tunnat daemon: TUN I/O event loop, control socket, signals
 *
 * usage: tunnat -c <config> [-d] [-p pidfile] [-v] [-t]
 *   -d  daemonize       -p  write pid file      -v  debug logging   -t  check config and exit
 *
 * Control socket commands (see natctl): conntrack, expect, stats, rules,
 * flush, reload, help.   Signals: SIGHUP reloads rules, SIGUSR1 logs the
 * connection table, SIGINT/SIGTERM stop the gateway.
 */
#include "common.h"
#include "config.h"
#include "gw.h"
#include "log.h"
#include "tun.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop, g_reload, g_dump;
static int g_tun[2] = { -1, -1 };
static const char *g_cfg_path;

static void on_signal(int sig)
{
    if (sig == SIGHUP) g_reload = 1;
    else if (sig == SIGUSR1) g_dump = 1;
    else g_stop = 1;
}

static void tun_emit(struct gw *g, int side, const uint8_t *data, size_t len)
{
    ssize_t n = write(g_tun[side], data, len);
    if (n != (ssize_t)len) {
        g->st.tx_errors++;
        LOGD("write to %s failed: %s", side_name(side), n < 0 ? strerror(errno) : "short write");
    }
}

static int ctl_listen(const char *path)
{
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (s < 0)
        return -1;
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    unlink(path);
    mode_t old = umask(0077);                 /* only root may control the gateway */
    int r = bind(s, (struct sockaddr *)&sa, sizeof sa);
    umask(old);
    if (r || listen(s, 8)) {
        close(s);
        return -1;
    }
    return s;
}

static int do_reload(struct gw *g, char *msg, size_t n)
{
    struct config nc;
    char err[256];
    if (config_load(g_cfg_path, &nc, err, sizeof err)) {
        snprintf(msg, n, "reload failed: %s", err);
        return -1;
    }
    if (gw_reload(g, &nc, err, sizeof err)) {
        snprintf(msg, n, "reload failed: %s", err);
        return -1;
    }
    log_set_level(nc.log_level);
    snprintf(msg, n, "reloaded %d rules, %d forwards", nc.nrules, nc.nfwd);
    return 0;
}

static void ctl_handle(struct gw *g, int ls)
{
    int c = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
    if (c < 0)
        return;
    struct timeval tv = { .tv_sec = 1 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    char cmd[128];
    ssize_t n = read(c, cmd, sizeof cmd - 1);
    if (n <= 0) {
        close(c);
        return;
    }
    cmd[n] = 0;
    cmd[strcspn(cmd, "\r\n")] = 0;

    char *out = NULL;
    size_t outlen = 0;
    FILE *f = open_memstream(&out, &outlen);
    int64_t now = now_ms();
    if (!strcmp(cmd, "conntrack") || !strcmp(cmd, "ct")) {
        ct_dump(&g->ct, f, now);
    } else if (!strcmp(cmd, "expect")) {
        ct_dump_expect(&g->ct, f, now);
    } else if (!strcmp(cmd, "stats")) {
        gw_dump_stats(g, f);
    } else if (!strcmp(cmd, "rules")) {
        gw_dump_rules(g, f);
    } else if (!strcmp(cmd, "flush")) {
        size_t cnt = g->ct.count;
        ct_flush(&g->ct);
        fprintf(f, "flushed %zu connection(s)\n", cnt);
    } else if (!strcmp(cmd, "reload")) {
        char msg[300];
        do_reload(g, msg, sizeof msg);
        fprintf(f, "%s\n", msg);
        LOGI("%s (via control socket)", msg);
    } else {
        fprintf(f, "commands: conntrack | expect | stats | rules | flush | reload | help\n");
    }
    fclose(f);
    size_t off = 0;
    while (off < outlen) {
        ssize_t w = write(c, out + off, outlen - off);
        if (w <= 0)
            break;
        off += (size_t)w;
    }
    free(out);
    close(c);
}

static void usage(void)
{
    fprintf(stderr, "tunnat %s - user-space NAT gateway and stateful firewall on TUN\n"
                    "usage: tunnat -c <config> [-d] [-p pidfile] [-v] [-t]\n", TUNNAT_VERSION);
}

int main(int argc, char **argv)
{
    const char *pidfile = NULL;
    bool daemonize = false, verbose = false, check = false;
    int opt;
    while ((opt = getopt(argc, argv, "c:dp:vth")) != -1) {
        switch (opt) {
        case 'c': g_cfg_path = optarg; break;
        case 'd': daemonize = true; break;
        case 'p': pidfile = optarg; break;
        case 'v': verbose = true; break;
        case 't': check = true; break;
        default: usage(); return 2;
        }
    }
    if (!g_cfg_path) {
        usage();
        return 2;
    }
    struct config cfg;
    char err[256];
    if (config_load(g_cfg_path, &cfg, err, sizeof err)) {
        fprintf(stderr, "tunnat: %s: %s\n", g_cfg_path, err);
        return 1;
    }
    if (verbose)
        cfg.log_level = LOG_DEBUG;
    if (check) {
        printf("configuration OK: %d rules, %d port forwards\n", cfg.nrules, cfg.nfwd);
        return 0;
    }
    if (log_init(cfg.log_level, cfg.log_file)) {
        fprintf(stderr, "tunnat: cannot open log file %s: %s\n", cfg.log_file, strerror(errno));
        return 1;
    }

    static struct gw g;
    if (gw_init(&g, &cfg, tun_emit, NULL)) {
        LOGE("out of memory");
        return 1;
    }
    g_tun[SIDE_LAN] = tun_open(cfg.lan_if, cfg.lan_netns);
    g_tun[SIDE_WAN] = tun_open(cfg.wan_if, cfg.wan_netns);
    if (g_tun[0] < 0 || g_tun[1] < 0)
        return 1;
    int ctl = ctl_listen(cfg.ctl_path);
    if (ctl < 0)
        LOGW("control socket %s unavailable: %s", cfg.ctl_path, strerror(errno));

    if (daemonize && daemon(0, 0)) {
        LOGE("daemon: %s", strerror(errno));
        return 1;
    }
    if (pidfile) {
        FILE *pf = fopen(pidfile, "w");
        if (pf) {
            fprintf(pf, "%d\n", (int)getpid());
            fclose(pf);
        }
    }

    struct sigaction sa = { .sa_handler = on_signal };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    char a[16], b[16];
    LOGI("tunnat %s running: lan %s (%s), wan %s (%s), %d rules, %d forwards, ftp_alg %s", TUNNAT_VERSION,
         cfg.lan_if, ip_str(cfg.lan_ip, a), cfg.wan_if, ip_str(cfg.wan_ip, b), cfg.nrules, cfg.nfwd,
         cfg.ftp_alg ? "on" : "off");

    static uint8_t buf[PKT_BUF_SIZE];
    struct pollfd pfd[3] = {
        { .fd = g_tun[SIDE_LAN], .events = POLLIN },
        { .fd = g_tun[SIDE_WAN], .events = POLLIN },
        { .fd = ctl, .events = POLLIN },
    };
    int64_t last_gc = now_ms();
    while (!g_stop) {
        int r = poll(pfd, ctl >= 0 ? 3 : 2, 500);
        if (r < 0 && errno != EINTR) {
            LOGE("poll: %s", strerror(errno));
            break;
        }
        for (int side = 0; side < 2; side++) {
            if (!(pfd[side].revents & POLLIN))
                continue;
            for (int k = 0; k < 64; k++) {      /* batch, but stay fair between sides */
                ssize_t n = read(g_tun[side], buf, 65535);
                if (n <= 0)
                    break;
                gw_process(&g, side, buf, (size_t)n, sizeof buf);
            }
        }
        if (ctl >= 0 && (pfd[2].revents & POLLIN))
            ctl_handle(&g, ctl);
        if (g_reload) {
            g_reload = 0;
            char msg[300];
            do_reload(&g, msg, sizeof msg);
            LOGI("%s (SIGHUP)", msg);
        }
        if (g_dump) {
            g_dump = 0;
            char *out = NULL;
            size_t len = 0;
            FILE *f = open_memstream(&out, &len);
            ct_dump(&g.ct, f, now_ms());
            fclose(f);
            LOGI("connection table:\n%s", out);
            free(out);
        }
        int64_t now = now_ms();
        if (now - last_gc >= 1000) {
            gw_tick(&g);
            last_gc = now;
        }
    }
    LOGI("shutting down (%zu connections dropped)", g.ct.count);
    if (ctl >= 0) {
        close(ctl);
        unlink(cfg.ctl_path);
    }
    if (pidfile)
        unlink(pidfile);
    gw_free(&g);
    close(g_tun[0]);
    close(g_tun[1]);
    log_close();
    return 0;
}
