#!/usr/bin/env bash
# demo.sh - guided live demonstration for the project defence (about 6 minutes).
#
# Each step prints what it is about to show, runs it, and waits for Enter.
# Open a second terminal with   ./natctl -s /run/tunnat-demo.sock -w 1 conntrack
# after step 1 to show the connection table changing live.
#
# usage: sudo scripts/demo.sh          (NOPAUSE=1 runs straight through)
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
export RUN=/tmp/tunnat-demo
CONF=$RUN/tunnat.conf
SOCK=/run/tunnat-demo.sock
H="python3 $ROOT/tests/helpers.py"
L() { nsenter --net=/run/netns/tnat-lan "$@"; }
W() { nsenter --net=/run/netns/tnat-wan "$@"; }
ctl() { ./natctl -s $SOCK "$@"; }
B=$(tput bold 2>/dev/null || true); N=$(tput sgr0 2>/dev/null || true)

step() { echo; echo "${B}=== $*${N}"; }
run() { echo "${B}\$ $*${N}"; "$@"; }
pause() { [ "${NOPAUSE:-0}" = 1 ] || read -r -p "-- Enter pentru pasul următor --" _; }

cleanup() {
    pkill -f "tests/httpd.py" 2>/dev/null
    pkill -f "tests/ftpd.py" 2>/dev/null
    scripts/testbed.sh down >/dev/null 2>&1
}
trap cleanup EXIT

scripts/testbed.sh down >/dev/null 2>&1
rm -rf "$RUN" && mkdir -p "$RUN/www-wan" "$RUN/www-lan" "$RUN/ftp"
make -s all || exit 1
sed "s|^ctl_socket .*|ctl_socket $SOCK|; s|^log_level .*|log_level info|; s|^log_file .*|log_file $RUN/tunnat.log|" \
    tests/integration.conf >"$CONF"
grep -q '^log_file' "$CONF" || echo "log_file $RUN/tunnat.log" >>"$CONF"
echo "salut din Internet (server 203.0.113.2)" >"$RUN/www-wan/index.html"
echo "salut din LAN (server 192.168.1.10, publicat prin port forwarding)" >"$RUN/www-lan/index.html"
dd if=/dev/urandom of="$RUN/ftp/fisier.bin" bs=1024 count=512 2>/dev/null

step "1. Topologia: LAN 192.168.1.0/24 <-> tunnat <-> WAN 203.0.113.0/24 (TEST-NET-3, RFC 5737)"
sed -n '4,6p' scripts/testbed.sh
run scripts/testbed.sh up "$CONF"
W python3 tests/httpd.py 203.0.113.2 80 "$RUN/www-wan" >"$RUN/http-wan.log" 2>&1 &
L python3 tests/httpd.py 192.168.1.10 80 "$RUN/www-lan" >"$RUN/http-lan.log" 2>&1 &
W python3 tests/ftpd.py --bind 203.0.113.2 --root "$RUN/ftp" --log "$RUN/ftpd.log" >/dev/null 2>&1 &
for svc in "W 203.0.113.2 80" "L 192.168.1.10 80" "W 203.0.113.2 21"; do
    set -- $svc
    for _ in $(seq 50); do $1 $H tcp-connect "$2" "$3" 0.2 | grep -q '^ok' && break; sleep 0.1; done
done
echo "Al doilea terminal:  ./natctl -s $SOCK -w 1 conntrack"
pause

step "2. SNAT: clientul din LAN accesează serverul web din Internet"
run L curl -s http://203.0.113.2/index.html
echo "Ce adresă vede serverul (log-ul serverului web):"
tail -1 "$RUN/http-wan.log"
run ctl conntrack
pause

step "3. ICMP prin NAT: identificatorul echo este translatat"
run L $H ping 203.0.113.2 3
pause

step "4. Port forwarding (DNAT): din Internet, 203.0.113.1:8080 -> 192.168.1.10:80"
run W curl -s http://203.0.113.1:8080/index.html
echo "Serverul din LAN vede clientul extern real:"
tail -1 "$RUN/http-lan.log"
pause

step "5. Firewall: SMTP -> reject (ICMP admin prohibited), telnet -> drop, conexiune nesolicitată din WAN -> drop"
run L $H tcp-connect 203.0.113.2 25 2
run L $H tcp-connect 203.0.113.2 23 2
run W $H tcp-connect 203.0.113.1 22 2
echo "Log-ul regulilor:"
grep -E "REJECT|DROP" "$RUN/tunnat.log" | tail -3
pause

step "6a. FTP activ FĂRĂ ALG: serverul primește adresa privată și răspunde 425"
sed -i 's/^ftp_alg .*/ftp_alg off/' "$CONF"
run ctl reload
run L $H ftp-get 203.0.113.2 21 fisier.bin active
grep "PORT" "$RUN/ftpd.log" | tail -1
pause

step "6b. FTP activ CU ALG: PORT rescris, conexiunea de date admisă ca RELATED"
sed -i 's/^ftp_alg .*/ftp_alg on/' "$CONF"
run ctl reload
echo "sha256 original: $(sha256sum "$RUN/ftp/fisier.bin" | cut -d' ' -f1)"
run L $H ftp-get 203.0.113.2 21 fisier.bin active
grep "PORT" "$RUN/ftpd.log" | tail -1
grep "ftp-alg" "$RUN/tunnat.log" | tail -1
run ctl conntrack
pause

step "7. Statistici și regulile cu contoare"
run ctl stats
run ctl rules
pause

step "8. Testele unitare"
run make -s test
echo; echo "Demo terminat."
