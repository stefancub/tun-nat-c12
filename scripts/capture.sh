#!/usr/bin/env bash
# capture.sh - packet captures on both sides of tunnat, used as evidence in the report.
#
# For each scenario, dumpcap/tcpdump listens on tun-lan (inside tnat-lan) and on
# tun-wan (inside tnat-wan) at the same time, so every packet is seen before and
# after translation. Output: captures/<scenario>-lan.pcapng and -wan.pcapng,
# plus captures/summary.txt with a one-line decode of each packet.
#
#   01-snat-http      HTTP GET from the LAN: source 192.168.1.10 becomes 203.0.113.1
#   02-icmp-echo      ping through NAT: ICMP echo identifier translated
#   03-portforward    WAN client -> 203.0.113.1:8080 -> 192.168.1.10:80 (DNAT)
#   04-firewall       SMTP rejected (ICMP admin prohibited), telnet silently dropped
#   05-ftp-active-alg active FTP with the ALG on: PORT rewritten, data connection admitted
#   06-ftp-active-noalg  same with the ALG off: server gets the private address, 425
#
# usage: sudo scripts/capture.sh       needs tcpdump (and editcap for pcapng output)
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
OUT=${OUT:-captures}
export RUN=/tmp/tunnat-capture
CONF=$RUN/tunnat.conf
SOCK=/run/tunnat-capture.sock
H="python3 $ROOT/tests/helpers.py"
L() { nsenter --net=/run/netns/tnat-lan "$@"; }
W() { nsenter --net=/run/netns/tnat-wan "$@"; }
die() { echo "capture: $*" >&2; exit 1; }
command -v tcpdump >/dev/null || die "tcpdump is required"

cleanup() {
    pkill -f "tests/httpd.py" 2>/dev/null
    pkill -f "tests/ftpd.py" 2>/dev/null
    pkill -f "tcpdump -U -i tun-" 2>/dev/null
    scripts/testbed.sh down >/dev/null 2>&1
}
trap cleanup EXIT

scripts/testbed.sh down >/dev/null 2>&1
rm -rf "$RUN" "$OUT" && mkdir -p "$RUN/www-wan" "$RUN/www-lan" "$RUN/ftp" "$OUT"
make -s all || die "build failed"
# integration.conf = testbed.conf plus an explicit telnet drop rule (used in 04-firewall)
sed "s|^ctl_socket .*|ctl_socket $SOCK|; s|^log_level .*|log_level info|" tests/integration.conf >"$CONF"
echo "hello from the internet" >"$RUN/www-wan/index.html"
echo "hello from inside the lan" >"$RUN/www-lan/index.html"
echo "tunnat ftp test file" >"$RUN/ftp/file.txt"

scripts/testbed.sh up "$CONF" >/dev/null || die "test bed did not start"
W python3 tests/httpd.py 203.0.113.2 80 "$RUN/www-wan" >/dev/null 2>&1 &
L python3 tests/httpd.py 192.168.1.10 80 "$RUN/www-lan" >/dev/null 2>&1 &
W python3 tests/ftpd.py --bind 203.0.113.2 --root "$RUN/ftp" --log "$RUN/ftpd.log" >/dev/null 2>&1 &
for svc in "W 203.0.113.2 80" "L 192.168.1.10 80" "W 203.0.113.2 21"; do
    set -- $svc
    for _ in $(seq 50); do $1 $H tcp-connect "$2" "$3" 0.2 | grep -q '^ok' && break; sleep 0.1; done
done

# scenario NAME CMD... : capture both interfaces while CMD runs
scenario() {
    local name=$1; shift
    nsenter --net=/run/netns/tnat-lan tcpdump -U -i tun-lan -s 0 -w "$RUN/$name-lan.pcap" >/dev/null 2>&1 &
    local pl=$!
    nsenter --net=/run/netns/tnat-wan tcpdump -U -i tun-wan -s 0 -w "$RUN/$name-wan.pcap" >/dev/null 2>&1 &
    local pw=$!
    sleep 1
    "$@" >"$RUN/$name.out" 2>&1
    sleep 1
    kill -INT $pl $pw; wait $pl $pw 2>/dev/null
    for side in lan wan; do
        if command -v editcap >/dev/null; then
            editcap -F pcapng "$RUN/$name-$side.pcap" "$OUT/$name-$side.pcapng"
        else
            cp "$RUN/$name-$side.pcap" "$OUT/$name-$side.pcap"
        fi
        {
            echo "=== $name ($side side: tun-$side)"
            tcpdump -nn -r "$RUN/$name-$side.pcap" 'ip' 2>/dev/null
            echo
        } >>"$OUT/summary.txt"
    done
    echo "captured $name: $(sed -n 1p "$RUN/$name.out")"
}

ftp_active() { L $H ftp-get 203.0.113.2 21 file.txt active; }

scenario 01-snat-http L curl -s http://203.0.113.2/index.html
scenario 02-icmp-echo L $H ping 203.0.113.2 3
scenario 03-portforward W curl -s http://203.0.113.1:8080/index.html
scenario 04-firewall L sh -c "$H tcp-connect 203.0.113.2 25 2; $H tcp-connect 203.0.113.2 23 2"
scenario 05-ftp-active-alg ftp_active
sed -i 's/^ftp_alg .*/ftp_alg off/' "$CONF"
./natctl -s $SOCK reload >/dev/null
scenario 06-ftp-active-noalg ftp_active
./natctl -s $SOCK conntrack >"$OUT/conntrack.txt" 2>&1
cp "$RUN/ftpd.log" "$OUT/ftpd-server.log"
echo "captures in $OUT/ (decoded summary: $OUT/summary.txt)"
