#!/usr/bin/env bash
# integration.sh - real traffic through tunnat between two network namespaces.
# Run as root from the project directory:  sudo tests/integration.sh
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
export RUN=/tmp/tunnat-test
SOCK=/run/tunnat-test.sock
CONF=$RUN/tunnat.conf
H="python3 $ROOT/tests/helpers.py"
L() { nsenter --net=/run/netns/tnat-lan "$@"; }
W() { nsenter --net=/run/netns/tnat-wan "$@"; }
ctl() { ./natctl -s $SOCK "$@"; }

PASS=0
FAIL=0
RESULTS=()
ok()   { PASS=$((PASS + 1)); RESULTS+=("PASS  $1"); echo "PASS  $1"; }
bad()  { FAIL=$((FAIL + 1)); RESULTS+=("FAIL  $1  ($2)"); echo "FAIL  $1  ($2)"; }
expect() { local name=$1; shift; local out; if out=$("$@" 2>&1); then ok "$name"; else bad "$name" "$(echo "$out" | tail -1)"; fi; }

cleanup() {
    pkill -f "$ROOT/tests/helpers.py udp-echo-server" 2>/dev/null
    pkill -f "tests/httpd.py" 2>/dev/null
    pkill -f "tests/ftpd.py" 2>/dev/null
    scripts/testbed.sh down >/dev/null 2>&1
}
trap cleanup EXIT

scripts/testbed.sh down >/dev/null 2>&1
rm -rf "$RUN" && mkdir -p "$RUN/www-wan" "$RUN/www-lan" "$RUN/ftp"
make -s all || exit 1
cp tests/integration.conf "$CONF"

# test content
echo "hello from the internet" >"$RUN/www-wan/index.html"
echo "hello from inside the lan" >"$RUN/www-lan/index.html"
dd if=/dev/urandom of="$RUN/www-wan/big.bin" bs=1048576 count=50 2>/dev/null
dd if=/dev/urandom of="$RUN/ftp/file.bin" bs=1048576 count=3 2>/dev/null
BIG_SHA=$(sha256sum "$RUN/www-wan/big.bin" | cut -d' ' -f1)
FTP_SHA=$(sha256sum "$RUN/ftp/file.bin" | cut -d' ' -f1)

scripts/testbed.sh up "$CONF" || exit 1

# servers
W python3 tests/httpd.py 203.0.113.2 80 "$RUN/www-wan" >"$RUN/http-wan.log" 2>&1 &
L python3 tests/httpd.py 192.168.1.10 80 "$RUN/www-lan" >"$RUN/http-lan.log" 2>&1 &
W $H udp-echo-server 203.0.113.2 9999 "$RUN/udp.log" >/dev/null 2>&1 &
W python3 tests/ftpd.py --bind 203.0.113.2 --root "$RUN/ftp" --log "$RUN/ftpd-wan.log" >/dev/null 2>&1 &
L python3 tests/ftpd.py --bind 192.168.1.10 --root "$RUN/ftp" --pasv-ports 50000-50100 --log "$RUN/ftpd-lan.log" >/dev/null 2>&1 &
# wait until every TCP server accepts connections (checked from inside its own namespace)
for svc in "W 203.0.113.2 80" "L 192.168.1.10 80" "W 203.0.113.2 21" "L 192.168.1.10 21"; do
    set -- $svc
    for _ in $(seq 50); do
        $1 $H tcp-connect "$2" "$3" 0.2 | grep -q '^ok' && break
        sleep 0.1
    done
done

echo "== basic connectivity"
expect "ping the gateway's LAN address" L $H ping 192.168.1.1 2
expect "ping an Internet host through NAT (ICMP echo id translated)" L $H ping 203.0.113.2 3

echo "== source NAT"
code=$(L curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://203.0.113.2/index.html)
if [ "$code" = 200 ] && grep -q '^203.0.113.1 ' "$RUN/http-wan.log"; then
    ok "HTTP from the LAN; the server sees the public address 203.0.113.1"
else
    bad "HTTP through SNAT" "code=$code"
fi
read -r sha speed < <(L curl -s --max-time 60 -w '%{speed_download}\n' -o "$RUN/big.dl" http://203.0.113.2/big.bin \
    | { read -r sp; echo "$(sha256sum "$RUN/big.dl" | cut -d' ' -f1) $sp"; })
if [ "$sha" = "$BIG_SHA" ]; then
    ok "50 MB download intact (checksums and TCP correct); $(awk -v s="$speed" 'BEGIN{printf "%.1f MB/s", s/1e6}')"
    echo "$speed" >"$RUN/throughput.txt"
else
    bad "50 MB download intact" "sha mismatch"
fi
out=$(L $H udp-echo 203.0.113.2 9999)
if echo "$out" | grep -q "ok=True" && grep -q '^203.0.113.1:' "$RUN/udp.log"; then
    ok "UDP request/response through NAT"
else
    bad "UDP through NAT" "$out"
fi

echo "== ICMP handling"
expect "ICMP port unreachable from the server reaches the LAN client (RELATED)" L $H udp-refused 203.0.113.2 9
out=$(L $H ttl-exceeded 203.0.113.2 9999)
if echo "$out" | grep -q "type=11 .*from 192.168.1.1"; then ok "TTL 1 -> gateway answers ICMP time exceeded"; else bad "TTL exceeded" "$out"; fi

echo "== firewall"
out=$(L $H tcp-connect 203.0.113.2 25 3)
case $out in unreachable\ 0.*) ok "reject rule: SMTP refused at once with ICMP admin-prohibited ($out)";; *) bad "reject rule" "$out";; esac
out=$(L $H tcp-connect 203.0.113.2 23 2)
case $out in timeout*) ok "drop rule: telnet silently dropped ($out)";; *) bad "drop rule" "$out";; esac
out=$(W $H tcp-connect 203.0.113.1 22 2)
case $out in timeout*) ok "unsolicited inbound connection to the public address is dropped";; *) bad "inbound default drop" "$out";; esac
if grep -q "DROP forward IN=lan tcp 192.168.1.10:[0-9]* -> 203.0.113.2:23" "$RUN/tunnat.log"; then
    ok "rule logging writes the dropped packet to the log"
else
    bad "rule logging" "no log line"
fi

echo "== port forwarding (DNAT)"
code=$(W curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://203.0.113.1:8080/index.html)
if [ "$code" = 200 ] && grep -q '^203.0.113.2 ' "$RUN/http-lan.log"; then
    ok "WAN client reaches the LAN web server via 203.0.113.1:8080"
else
    bad "port forward" "code=$code"
fi

echo "== FTP through the gateway"
out=$(L $H ftp-get 203.0.113.2 21 file.bin active)
[ "$out" = "$FTP_SHA" ] && ok "FTP active mode (ALG rewrote PORT, expectation admitted data connection)" || bad "FTP active" "$out"
out=$(L $H ftp-get 203.0.113.2 21 file.bin passive)
[ "$out" = "$FTP_SHA" ] && ok "FTP passive mode from the LAN" || bad "FTP passive" "$out"
out=$(W $H ftp-get 203.0.113.1 2121 file.bin passive trust)
[ "$out" = "$FTP_SHA" ] && ok "FTP server behind NAT: 227 reply rewritten, client trusts the address" || bad "FTP server behind NAT" "$out"
grep -q "PORT 192.168.1.10" "$RUN/tunnat.log" && grep -q "rewritten to 203.0.113.1" "$RUN/tunnat.log" \
    && ok "ALG rewrites are logged" || bad "ALG log" "missing"
if grep -q "^<- PORT 203,0,113,1," "$RUN/ftpd-wan.log" && ! grep -q "^<- PORT 192,168" "$RUN/ftpd-wan.log"; then
    ok "the FTP server only ever saw the public address in PORT"
else
    bad "server-side PORT" "$(grep PORT "$RUN/ftpd-wan.log" | head -1)"
fi

sed -i 's/^ftp_alg .*/ftp_alg off/' "$CONF"
ctl reload >/dev/null
out=$(L $H ftp-get 203.0.113.2 21 file.bin active)
case $out in *425*) ok "with the ALG off, active FTP fails (425: server cannot reach 192.168.1.10)";; *) bad "ALG off" "$out";; esac
grep -q "^<- PORT 192,168,1,10," "$RUN/ftpd-wan.log" && ok "...because the server received the private address" || bad "ALG off: PORT" "not seen"
out=$(L $H ftp-get 203.0.113.2 21 file.bin passive)
[ "$out" = "$FTP_SHA" ] && ok "with the ALG off, passive FTP from the LAN still works" || bad "passive without ALG" "$out"
sed -i 's/^ftp_alg .*/ftp_alg on/' "$CONF"
kill -HUP "$(cat $RUN/tunnat.pid)"
sleep 0.5
grep -q "(SIGHUP)" "$RUN/tunnat.log" && ok "SIGHUP reloads the configuration" || bad "SIGHUP reload" "no log"

echo "== connection tracking"
ct=$(ctl conntrack)
echo "$ct" | grep -q "src=192.168.1.10 dst=203.0.113.2 sport=[0-9]* dport=80 .*TIME_WAIT\|TIME_WAIT.*dport=80" \
    && ok "natctl shows finished HTTP connections in TIME_WAIT" || bad "conntrack TIME_WAIT" "$(echo "$ct" | head -3)"
echo "$ct" | grep -q "RELATED master=" && ok "natctl shows FTP data connections as RELATED to their control connection" \
    || bad "conntrack RELATED" "none"
echo "$ct" | grep -q "SEQADJ" && ok "natctl shows the TCP sequence adjustment on the FTP control connection" \
    || bad "conntrack SEQADJ" "none"
L $H udp-refused 203.0.113.2 7777 >/dev/null
if ctl conntrack | grep -q "dport=7777"; then
    sleep 6
    ctl conntrack | grep -q "dport=7777" && bad "UDP timeout" "entry still present" \
        || ok "unreplied UDP entry expires after its timeout (4 s)"
else
    bad "UDP timeout" "entry never created"
fi
okc=0
for i in $(seq 1 200); do
    L curl -s -o /dev/null --max-time 3 http://203.0.113.2/index.html && okc=$((okc + 1))
done
n=$(ctl conntrack | tail -1 | awk '{print $1}')
[ "$okc" -eq 200 ] && ok "200 sequential HTTP connections through the NAT ($n entries tracked)" || bad "many connections" "$okc/200 succeeded"
# A client port still in TIME_WAIT may be reused by the client kernel; the gateway then
# reuses that entry, so entries can be fewer than connections. What must hold is that no
# public port is mapped to two different connections towards the same server.
dups=$(ctl conntrack | grep -o "dst=203.0.113.1 sport=80 dport=[0-9]*" | sort | uniq -d | wc -l)
[ "$dups" -eq 0 ] && ok "no public port is shared by two connections" || bad "unique ports" "$dups duplicates"

echo "== statistics"
ctl stats | tee "$RUN/stats.txt" | sed 's/^/      /'
ctl rules >"$RUN/rules.txt"
grep -q "ftp alg rewrites  [1-9]" "$RUN/stats.txt" && ok "statistics count ALG rewrites" || bad "stats" "no alg count"

echo
printf '%s\n' "${RESULTS[@]}" >"$RUN/results.txt"
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]
