#!/usr/bin/env bash
# bench.sh - performance measurements through tunnat (run as root).
# Writes CSV files to results/ for the report's graphs:
#   throughput.csv  run,MB_per_s         (200 MB HTTP download, LAN <- WAN)
#   rtt.csv         path,ms              (ICMP echo: to the gateway itself vs. through NAT)
#   connrate.csv    run,conns_per_s      (TCP connect+reset, each one a new conntrack entry)
#   ctbench.csv     conns,lookup_ns,insert_ns   (connection table micro-benchmark)
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
export RUN=/tmp/tunnat-bench
OUT=${OUT:-results}
H="python3 $ROOT/tests/helpers.py"
L() { nsenter --net=/run/netns/tnat-lan "$@"; }
W() { nsenter --net=/run/netns/tnat-wan "$@"; }
RUNS=${RUNS:-5}

cleanup() { pkill -f "tests/httpd.py" 2>/dev/null; pkill -f "helpers.py tcp-sink" 2>/dev/null; scripts/testbed.sh down >/dev/null 2>&1; }
trap cleanup EXIT
scripts/testbed.sh down >/dev/null 2>&1
make -s all ctbench || exit 1
mkdir -p "$OUT" "$RUN/www"
dd if=/dev/zero of="$RUN/www/200M.bin" bs=1048576 count=200 2>/dev/null
sed 's|^log_level .*|log_level warn|; s|^ctl_socket .*|ctl_socket /run/tunnat-bench.sock|' conf/testbed.conf >"$RUN/bench.conf"
scripts/testbed.sh up "$RUN/bench.conf" >/dev/null || exit 1
W python3 tests/httpd.py 203.0.113.2 80 "$RUN/www" >/dev/null 2>&1 &
W $H tcp-sink 203.0.113.2 7000 >/dev/null 2>&1 &
for _ in $(seq 50); do W $H tcp-connect 203.0.113.2 80 0.2 | grep -q ^ok && break; sleep 0.1; done

echo "run,MB_per_s" >"$OUT/throughput.csv"
for i in $(seq "$RUNS"); do
    s=$(L curl -s -o /dev/null -w '%{speed_download}' http://203.0.113.2/200M.bin)
    mb=$(awk -v s="$s" 'BEGIN{printf "%.1f", s/1e6}')
    echo "$i,$mb" >>"$OUT/throughput.csv"
    echo "throughput run $i: $mb MB/s"
done

echo "path,ms" >"$OUT/rtt.csv"
L $H rtt 192.168.1.1 200 | sed 's/^/gateway,/' >>"$OUT/rtt.csv"
L $H rtt 203.0.113.2 200 | sed 's/^/through-nat,/' >>"$OUT/rtt.csv"
awk -F, 'NR>1{s[$1]+=$2;n[$1]++} END{for(k in s) printf "rtt %-12s mean %.3f ms over %d\n", k, s[k]/n[k], n[k]}' "$OUT/rtt.csv"

echo "run,conns_per_s" >"$OUT/connrate.csv"
direct=$(W $H connect-rate 203.0.113.2 7000 3000)
echo "connection rate without the gateway (same namespace): $direct conn/s"
for i in $(seq "$RUNS"); do
    r=$(L $H connect-rate 203.0.113.2 7000 3000)
    echo "$i,$r" >>"$OUT/connrate.csv"
    echo "connection rate run $i: $r conn/s"
done

./ctbench >"$OUT/ctbench.csv"
cat "$OUT/ctbench.csv"
echo "results in $OUT/"
