/* tun.h - TUN device creation (optionally inside another network namespace) */
#ifndef TUNNAT_TUN_H
#define TUNNAT_TUN_H

/* Create (or attach to) TUN interface 'name' without packet info header,
 * bring it up, and return a non-blocking fd. If netns_path is non-empty the
 * interface is created inside that network namespace (e.g. /run/netns/lan);
 * the process returns to its own namespace afterwards. -1 on error. */
int tun_open(const char *name, const char *netns_path);

#endif
