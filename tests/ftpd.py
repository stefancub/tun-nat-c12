#!/usr/bin/env python3
"""Minimal FTP server for the tunnat test bed (RFC 959 subset).

Supports USER, PASS, SYST, TYPE, PWD, CWD, NOOP, PORT, EPRT, PASV, LIST,
NLST, RETR, QUIT. Active-mode data connections are opened from port 20,
as real servers do. Passive mode announces the address of the control
connection's local end - behind NAT that is a private address, which is
exactly what the ALG has to rewrite.

usage: ftpd.py --bind 0.0.0.0 --port 21 --root DIR [--pasv-ports 50000-50100]
"""
import argparse
import os
import socket
import threading


def handle(conn, root, pasv_lo, pasv_hi, log):
    f = conn.makefile("rwb", buffering=0)

    def reply(line):
        f.write((line + "\r\n").encode())

    data_target = None      # ("active", (ip, port)) or ("passive", listening socket)
    reply("220 tunnat test ftpd ready")
    while True:
        raw = f.readline()
        if not raw:
            break
        line = raw.decode(errors="replace").strip()
        log(f"<- {line}")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()

        def open_data():
            nonlocal data_target
            if data_target is None:
                return None
            kind, val = data_target
            data_target = None
            try:
                if kind == "active":
                    s = socket.socket()
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        s.bind((conn.getsockname()[0], 20))
                    except OSError:
                        pass
                    s.settimeout(5)
                    s.connect(val)
                    return s
                val.settimeout(5)
                s, _ = val.accept()
                val.close()
                return s
            except OSError as e:
                log(f"data connection failed: {e}")
                return None

        if cmd == "USER":
            reply("331 Password required")
        elif cmd == "PASS":
            reply("230 Logged in")
        elif cmd == "SYST":
            reply("215 UNIX Type: L8")
        elif cmd == "TYPE":
            reply("200 Type set")
        elif cmd == "PWD":
            reply('257 "/"')
        elif cmd == "CWD":
            reply("250 OK")
        elif cmd == "NOOP":
            reply("200 OK")
        elif cmd == "PORT":
            try:
                n = [int(x) for x in arg.split(",")]
                data_target = ("active", (".".join(map(str, n[:4])), n[4] * 256 + n[5]))
                reply("200 PORT command successful")
            except (ValueError, IndexError):
                reply("501 Bad PORT")
        elif cmd == "EPRT":
            try:
                d = arg[0]
                _, af, ip, port, _ = arg.split(d)
                data_target = ("active", (ip, int(port)))
                reply("200 EPRT command successful")
            except ValueError:
                reply("501 Bad EPRT")
        elif cmd == "PASV":
            ls = None
            for p in range(pasv_lo, pasv_hi + 1):
                try:
                    ls = socket.socket()
                    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    ls.bind((conn.getsockname()[0], p))
                    ls.listen(1)
                    break
                except OSError:
                    ls.close()
                    ls = None
            if ls is None:
                reply("425 No passive port")
                continue
            ip = conn.getsockname()[0]
            port = ls.getsockname()[1]
            data_target = ("passive", ls)
            reply("227 Entering Passive Mode (%s,%d,%d)." % (ip.replace(".", ","), port >> 8, port & 255))
        elif cmd in ("LIST", "NLST", "RETR"):
            if cmd == "RETR":
                path = os.path.join(root, os.path.basename(arg))
                if not os.path.isfile(path):
                    reply("550 No such file")
                    continue
            ds = open_data()
            if ds is None:
                reply("425 Can't open data connection")
                continue
            reply("150 Opening data connection")
            try:
                if cmd == "RETR":
                    with open(path, "rb") as fh:
                        while chunk := fh.read(65536):
                            ds.sendall(chunk)
                else:
                    names = sorted(os.listdir(root))
                    ds.sendall(("\r\n".join(names) + "\r\n").encode())
                ds.close()
                reply("226 Transfer complete")
            except OSError as e:
                log(f"transfer failed: {e}")
                reply("426 Transfer aborted")
        elif cmd == "QUIT":
            reply("221 Bye")
            break
        else:
            reply("502 Command not implemented")
    conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=21)
    ap.add_argument("--root", required=True)
    ap.add_argument("--pasv-ports", default="50000-50100")
    ap.add_argument("--log", default=None)
    a = ap.parse_args()
    lo, hi = (int(x) for x in a.pasv_ports.split("-"))
    logf = open(a.log, "a", buffering=1) if a.log else None

    def log(msg):
        if logf:
            logf.write(msg + "\n")

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.port))
    srv.listen(16)
    while True:
        c, addr = srv.accept()
        log(f"connection from {addr[0]}:{addr[1]}")
        threading.Thread(target=handle, args=(c, a.root, lo, hi, log), daemon=True).start()


if __name__ == "__main__":
    main()
