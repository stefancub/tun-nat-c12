#!/usr/bin/env python3
"""Static HTTP server for the test bed. Unlike `python3 -m http.server` it
does no reverse-DNS lookup at start-up (which would hang behind the NAT).
Logs one line per request beginning with the client address.

usage: httpd.py BIND PORT DIRECTORY
"""
import functools
import socketserver
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class Server(ThreadingHTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


if __name__ == "__main__":
    bind, port, root = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    handler = functools.partial(SimpleHTTPRequestHandler, directory=root)
    Server.allow_reuse_address = True
    Server((bind, port), handler).serve_forever()
