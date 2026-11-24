# tunnat - user-space NAT gateway and stateful firewall on TUN
CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=gnu11 -Wall -Wextra -Wshadow -Wno-unused-parameter -D_GNU_SOURCE
PREFIX  ?= /usr/local

CORE    = src/log.o src/pkt.o src/config.o src/ct.o src/ftp.o src/gw.o
BINS    = tunnat natctl netcfg

all: $(BINS)

tunnat: $(CORE) src/tun.o src/main.o
	$(CC) $(CFLAGS) -o $@ $^

natctl: tools/natctl.c
	$(CC) $(CFLAGS) -o $@ $<

netcfg: tools/netcfg.c
	$(CC) $(CFLAGS) -o $@ $<

tests/unit_tests: tests/unit_tests.c $(CORE)
	$(CC) $(CFLAGS) -Isrc -o $@ $^

src/%.o: src/%.c src/*.h
	$(CC) $(CFLAGS) -c -o $@ $<

# Unit tests: no privileges needed.
test: tests/unit_tests
	./tests/unit_tests

# Integration tests: real traffic through the gateway in network namespaces (root).
SUDO = $(if $(filter 0,$(shell id -u)),,sudo)

integration: all
	$(SUDO) ./tests/integration.sh

install: all
	install -d $(DESTDIR)$(PREFIX)/sbin $(DESTDIR)$(PREFIX)/bin
	install -m 0755 tunnat $(DESTDIR)$(PREFIX)/sbin/tunnat
	install -m 0755 natctl $(DESTDIR)$(PREFIX)/bin/natctl

clean:
	rm -f src/*.o $(BINS) tests/unit_tests ctbench

.PHONY: all test integration install clean

ctbench: tools/ctbench.c $(CORE)
	$(CC) $(CFLAGS) -Isrc -o $@ $^
