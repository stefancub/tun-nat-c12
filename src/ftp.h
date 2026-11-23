/* ftp.h - FTP application-level gateway (ALG) helpers
 *
 * FTP carries IP addresses inside the payload of its control connection:
 *   active mode : client -> server   "PORT h1,h2,h3,h4,p1,p2"  or  "EPRT |1|a.b.c.d|port|"
 *   passive mode: server -> client   "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)"
 * Behind NAT these private addresses are useless to the peer, so the gateway
 * rewrites them to its public address and opens an "expectation" for the data
 * connection that will arrive from outside.
 */
#ifndef TUNNAT_FTP_H
#define TUNNAT_FTP_H

#include "common.h"
#include "pkt.h"

enum ftp_kind { FTP_NONE = 0, FTP_PORT, FTP_EPRT, FTP_PASV227 };

struct ftp_match {
    int kind;
    size_t start, end;          /* byte range in payload to replace */
    uint32_t ip;                /* host order */
    uint16_t port;
};

/* Look for a PORT/EPRT command (client side) or a 227 reply (server side)
 * at the start of an FTP control-connection segment. Returns kind or 0. */
int ftp_parse(const uint8_t *data, size_t len, bool from_client, struct ftp_match *m);

/* Format the replacement text for a match with a new address/port. */
size_t ftp_format(int kind, uint32_t ip, uint16_t port, char *buf, size_t n);

/* Replace payload bytes [start,end) with repl (in place, growing/shrinking
 * the datagram). Updates IP total length and header checksum; the caller
 * must recompute the TCP checksum. Returns the length delta, or INT32_MIN
 * if the buffer is too small. */
int32_t pkt_replace_payload(struct pkt *p, size_t start, size_t end, const char *repl, size_t repl_len);

#endif
