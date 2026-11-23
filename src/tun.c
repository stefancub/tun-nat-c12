/* tun.c - TUN device creation, optionally inside another network namespace */
#include "common.h"
#include "tun.h"
#include "log.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sched.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int link_up(const char *name)
{
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    int r = ioctl(s, SIOCGIFFLAGS, &ifr);
    if (r == 0) {
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        r = ioctl(s, SIOCSIFFLAGS, &ifr);
    }
    close(s);
    return r;
}

int tun_open(const char *name, const char *netns_path)
{
    int self_ns = -1, fd = -1;
    bool switched = false;

    if (netns_path && *netns_path) {
        self_ns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
        int target = open(netns_path, O_RDONLY | O_CLOEXEC);
        if (self_ns < 0 || target < 0) {
            LOGE("tun %s: cannot open netns %s: %s", name, netns_path, strerror(errno));
            if (target >= 0) close(target);
            goto fail;
        }
        if (setns(target, CLONE_NEWNET)) {
            LOGE("tun %s: setns(%s): %s", name, netns_path, strerror(errno));
            close(target);
            goto fail;
        }
        close(target);
        switched = true;
    }

    fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        LOGE("open /dev/net/tun: %s", strerror(errno));
        goto fail;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        LOGE("TUNSETIFF %s: %s", name, strerror(errno));
        goto fail;
    }
    if (link_up(name))
        LOGW("could not bring %s up: %s", name, strerror(errno));

    if (switched && setns(self_ns, CLONE_NEWNET)) {
        LOGE("returning to own netns: %s", strerror(errno));
        goto fail;
    }
    if (self_ns >= 0)
        close(self_ns);
    LOGI("interface %s ready%s%s", name, switched ? " in netns " : "", switched ? netns_path : "");
    return fd;

fail:
    if (fd >= 0)
        close(fd);
    if (switched)
        setns(self_ns, CLONE_NEWNET);
    if (self_ns >= 0)
        close(self_ns);
    return -1;
}
