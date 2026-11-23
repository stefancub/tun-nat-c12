#!/usr/bin/env python3
"""Small network probes used by the integration tests (run inside a netns).

  ping HOST [COUNT] [TTL]           ICMP echo; prints RTTs; exit 0 if all answered
  udp-echo-server BIND PORT LOG     echo datagrams, log "src_ip:src_port" of each
  udp-echo HOST PORT                send one datagram, expect it back
  udp-refused HOST PORT             expect ECONNREFUSED (ICMP port unreachable)
  ttl-exceeded HOST PORT            send with TTL 1, expect ICMP time exceeded
  tcp-connect HOST PORT TIMEOUT     prints: ok|refused|unreachable|timeout <seconds>
  ftp-get HOST PORT FILE MODE [trust]   MODE=active|passive; prints sha256 of file
  connect-rate HOST PORT N          TCP connections per second (connect + reset)
  tcp-sink BIND PORT                accept and close connections
  rtt HOST COUNT                    ICMP echo round-trip times in ms, one per line
"""
import ftplib
import hashlib
import os
import socket
import struct
import sys
import time


def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def ping(host, count=3, ttl=64):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    s.settimeout(2)
    ident = os.getpid() & 0xFFFF
    ok = 0
    for seq in range(count):
        payload = b"tunnat-ping-%d" % seq
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        pkt = struct.pack("!BBHHH", 8, 0, checksum(hdr + payload), ident, seq) + payload
        t0 = time.time()
        s.sendto(pkt, (host, 0))
        while True:
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                print(f"seq={seq} timeout")
                break
            ihl = (data[0] & 0xF) * 4
            typ, code, _, rid, rseq = struct.unpack("!BBHHH", data[ihl:ihl + 8])
            if typ == 0 and rid == ident and rseq == seq:
                print(f"reply from {addr[0]} seq={seq} time={(time.time() - t0) * 1000:.3f} ms")
                ok += 1
                break
    return 0 if ok == count else 1


def udp_echo_server(bind, port, log):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((bind, int(port)))
    with open(log, "a", buffering=1) as f:
        while True:
            data, addr = s.recvfrom(65535)
            f.write(f"{addr[0]}:{addr[1]}\n")
            s.sendto(data, addr)


def udp_echo(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    msg = b"hello through tunnat %f" % time.time()
    s.sendto(msg, (host, int(port)))
    data, addr = s.recvfrom(65535)
    print(f"echo from {addr[0]}:{addr[1]} ok={data == msg}")
    return 0 if data == msg else 1


def udp_refused(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.connect((host, int(port)))
    s.send(b"anyone there?")
    try:
        s.recv(100)
    except ConnectionRefusedError:
        print("refused (ICMP port unreachable came back through the NAT)")
        return 0
    except socket.timeout:
        print("timeout")
        return 1
    return 1


IP_RECVERR = 11
SO_EE_ORIGIN_ICMP = 2


def ttl_exceeded(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
    s.connect((host, int(port)))
    s.send(b"short-lived")
    deadline = time.time() + 2
    while time.time() < deadline:
        try:
            _, anc, _, _ = s.recvmsg(512, 512, socket.MSG_ERRQUEUE | socket.MSG_DONTWAIT)
        except BlockingIOError:
            time.sleep(0.05)
            continue
        for level, typ, data in anc:
            if level == socket.IPPROTO_IP and typ == IP_RECVERR:
                errno_, origin, icmp_type, icmp_code = struct.unpack("=IBBB", data[:7])
                offender = socket.inet_ntoa(data[20:24])
                print(f"icmp type={icmp_type} code={icmp_code} from {offender}")
                return 0 if origin == SO_EE_ORIGIN_ICMP and icmp_type == 11 else 1
    print("no error received")
    return 1


def tcp_connect(host, port, timeout):
    s = socket.socket()
    s.settimeout(float(timeout))
    t0 = time.time()
    try:
        s.connect((host, int(port)))
        res = "ok"
    except ConnectionRefusedError:
        res = "refused"
    except OSError as e:
        res = "timeout" if isinstance(e, socket.timeout) else "unreachable"
    print(f"{res} {time.time() - t0:.2f}")
    return 0


def connect_rate(host, port, n):
    n = int(n)
    t0 = time.time()
    for _ in range(n):
        s = socket.create_connection((host, int(port)), timeout=3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # RST: no TIME_WAIT
        s.close()
    dt = time.time() - t0
    print(f"{n / dt:.0f}")
    return 0


def tcp_sink(bind, port):
    """Accept and immediately close connections (for connect-rate)."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, int(port)))
    s.listen(1024)
    while True:
        c, _ = s.accept()
        c.close()


def rtt(host, count):
    """ICMP echo RTTs in ms, one per line."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(2)
    ident = os.getpid() & 0xFFFF
    for seq in range(int(count)):
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        pkt = struct.pack("!BBHHH", 8, 0, checksum(hdr + b"x" * 56), ident, seq) + b"x" * 56
        t0 = time.perf_counter()
        s.sendto(pkt, (host, 0))
        while True:
            data, _ = s.recvfrom(2048)
            ihl = (data[0] & 0xF) * 4
            typ, _, _, rid, rseq = struct.unpack("!BBHHH", data[ihl:ihl + 8])
            if typ == 0 and rid == ident and rseq == seq:
                print(f"{(time.perf_counter() - t0) * 1000:.4f}")
                break
        time.sleep(0.01)
    return 0


def ftp_get(host, port, name, mode, trust=False):
    ftp = ftplib.FTP()
    ftp.connect(host, int(port), timeout=10)
    ftp.login("test", "test")
    ftp.set_pasv(mode == "passive")
    if trust:
        ftp.trust_server_pasv_ipv4_address = True
    h = hashlib.sha256()
    ftp.retrbinary("RETR " + name, h.update)
    ftp.quit()
    print(h.hexdigest())
    return 0


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "ping":
        return ping(args[0], int(args[1]) if len(args) > 1 else 3, int(args[2]) if len(args) > 2 else 64)
    if cmd == "udp-echo-server":
        return udp_echo_server(*args)
    if cmd == "udp-echo":
        return udp_echo(*args)
    if cmd == "udp-refused":
        return udp_refused(*args)
    if cmd == "ttl-exceeded":
        return ttl_exceeded(*args)
    if cmd == "tcp-connect":
        return tcp_connect(*args)
    if cmd == "connect-rate":
        return connect_rate(*args)
    if cmd == "tcp-sink":
        return tcp_sink(*args)
    if cmd == "rtt":
        return rtt(*args)
    if cmd == "ftp-get":
        return ftp_get(args[0], args[1], args[2], args[3], len(args) > 4 and args[4] == "trust")
    print("unknown command", cmd, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # report, don't trace back, in test output
        print(f"error: {type(e).__name__}: {e}")
        sys.exit(1)
