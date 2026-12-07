#!/usr/bin/env bash
# compare.sh - tunnat versus the Linux kernel NAT, with the same measurements.
#
# Three configurations, identical addresses and identical traffic:
#   direct   LAN host and server on one veth link, no router         (upper bound)
#   kernel   LAN -- veth -- router netns -- veth -- WAN, with
#            iptables MASQUERADE and a stateful FORWARD chain          (netfilter)
#   tunnat   the TUN test bed from scripts/testbed.sh                  (this project)
#
# Measured for each: TCP throughput (HTTP download), ICMP round-trip time,
# and new TCP connections per second (each one a new conntrack entry).
#
# usage: sudo scripts/compare.sh            (RUNS=5 SIZE_MB=200 CONNS=3000 PINGS=200 by default)
# output: results/compare.csv  (config,metric,run,value)  and  results/compare-summary.txt
#
# Needs: iproute2 (or the bundled tests/mkveth.py + ./netcfg), iptables, curl, python3.
# Network namespaces are held open by a sleeping process (no bind mount), so the
# script also runs inside LXC containers where `ip netns add` is not permitted.
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
OUT=${OUT:-results}
RUNS=${RUNS:-5}
SIZE_MB=${SIZE_MB:-200}
CONNS=${CONNS:-3000}
PINGS=${PINGS:-200}
export RUN=/tmp/tunnat-compare
H="python3 $ROOT/tests/helpers.py"
have_ip() { command -v ip >/dev/null 2>&1; }
die() { echo "compare: $*" >&2; exit 1; }

declare -A NSPID
mkns() {
    unshare -n sleep 1000000000 &
    NSPID[$1]=$!
    for _ in $(seq 50); do
        [ "$(readlink /proc/${NSPID[$1]}/ns/net 2>/dev/null)" != "$(readlink /proc/self/ns/net)" ] && break
        sleep 0.05
    done
    inns "$1" sh -c 'echo 1 >/dev/null' || die "cannot create namespace $1"
    lo_up "$1"
}
nsf() { echo "/proc/${NSPID[$1]}/ns/net"; }
inns() { local n=$1; shift; nsenter --net="$(nsf "$n")" "$@"; }
lo_up() { if have_ip; then inns "$1" ip link set lo up; else inns "$1" ./netcfg up lo; fi; }

veth() { # nameA nsA nameB nsB
    if have_ip; then
        ip link add "$1" netns "${NSPID[$2]}" type veth peer name "$3" netns "${NSPID[$4]}"
    else
        python3 tests/mkveth.py "$1" "$(nsf "$2")" "$3" "$(nsf "$4")"
    fi
}
addr() { # ns if a/n
    if have_ip; then inns "$1" ip addr add "$3" dev "$2" && inns "$1" ip link set "$2" up
    else inns "$1" ./netcfg addr "$2" "$3"; fi
}
defroute() { # ns if gw
    if have_ip; then inns "$1" ip route add default via "$3" dev "$2"
    else inns "$1" ./netcfg route "$2" 0.0.0.0/0 "$3"; fi
}

cleanup() {
    pkill -f "tests/httpd.py 203.0.113.2" 2>/dev/null
    pkill -f "helpers.py tcp-sink" 2>/dev/null
    for p in "${NSPID[@]}"; do kill "$p" 2>/dev/null; done
    scripts/testbed.sh down >/dev/null 2>&1
}
trap cleanup EXIT

# --- measurement, identical for every configuration -------------------------
measure() { # config lan-ns-file wan-ns-file
    local cfg=$1 lan=$2 wan=$3
    L() { nsenter --net="$lan" "$@"; }
    W() { nsenter --net="$wan" "$@"; }
    W python3 tests/httpd.py 203.0.113.2 80 "$RUN/www" >/dev/null 2>&1 &
    W $H tcp-sink 203.0.113.2 7000 >/dev/null 2>&1 &
    for _ in $(seq 50); do L $H tcp-connect 203.0.113.2 80 0.3 | grep -q ^ok && break; sleep 0.1; done
    L $H tcp-connect 203.0.113.2 80 1 | grep -q ^ok || { echo "  $cfg: server not reachable, skipped" >&2; return 1; }
    echo "== $cfg"
    for i in $(seq "$RUNS"); do
        s=$(L curl -s -o /dev/null -w '%{speed_download}' "http://203.0.113.2/$SIZE_MB.bin")
        mb=$(awk -v s="$s" 'BEGIN{printf "%.1f", s/1e6}')
        echo "$cfg,throughput_MBps,$i,$mb" >>"$OUT/compare.csv"
        echo "  throughput run $i: $mb MB/s"
    done
    L $H rtt 203.0.113.2 "$PINGS" | awk -v c="$cfg" '{print c ",rtt_ms," NR "," $1}' >>"$OUT/compare.csv"
    awk -F, -v c="$cfg" '$1==c && $2=="rtt_ms"{s+=$4;n++} END{printf "  rtt: mean %.3f ms over %d probes\n", s/n, n}' "$OUT/compare.csv"
    for i in $(seq "$RUNS"); do
        r=$(L $H connect-rate 203.0.113.2 7000 "$CONNS")
        echo "$cfg,conn_per_s,$i,$r" >>"$OUT/compare.csv"
        echo "  connections run $i: $r /s"
    done
    pkill -f "tests/httpd.py 203.0.113.2" 2>/dev/null
    pkill -f "helpers.py tcp-sink" 2>/dev/null
    sleep 0.5
}

# --- setup --------------------------------------------------------------------
command -v iptables >/dev/null || die "iptables is required"
command -v curl >/dev/null || die "curl is required"
make -s all || die "build failed"
mkdir -p "$OUT" "$RUN/www"
dd if=/dev/zero of="$RUN/www/$SIZE_MB.bin" bs=1048576 count="$SIZE_MB" 2>/dev/null
echo "config,metric,run,value" >"$OUT/compare.csv"

# 1. direct: one veth link, no router
mkns d-lan
mkns d-wan
veth eth0 d-lan eth0 d-wan || die "cannot create veth pair"
addr d-lan eth0 203.0.113.10/24
addr d-wan eth0 203.0.113.2/24
measure direct "$(nsf d-lan)" "$(nsf d-wan)"

# 2. kernel: router namespace with netfilter NAT and an equivalent stateful firewall
mkns k-lan
mkns k-rtr
mkns k-wan
veth eth0 k-lan r-lan k-rtr || die "cannot create veth pair"
veth r-wan k-rtr eth0 k-wan || die "cannot create veth pair"
addr k-lan eth0 192.168.1.10/24
addr k-rtr r-lan 192.168.1.1/24
addr k-rtr r-wan 203.0.113.1/24
addr k-wan eth0 203.0.113.2/24
defroute k-lan eth0 192.168.1.1
inns k-rtr sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward' || die "cannot enable forwarding in the router namespace"
ipt() { inns k-rtr iptables "$@" || die "iptables $* failed (NAT modules missing on the host? try: modprobe nf_nat nf_conntrack iptable_nat  or the nft equivalents)"; }
ipt -P FORWARD DROP
ipt -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ipt -A FORWARD -m conntrack --ctstate INVALID -j DROP
ipt -A FORWARD -i r-lan -j ACCEPT
ipt -t nat -A POSTROUTING -o r-wan -j MASQUERADE
measure kernel "$(nsf k-lan)" "$(nsf k-wan)"
for p in "${NSPID[@]}"; do kill "$p" 2>/dev/null; done
NSPID=()

# 3. tunnat: the TUN test bed with the same firewall policy
sed 's|^log_level .*|log_level warn|; s|^ctl_socket .*|ctl_socket /run/tunnat-compare.sock|; s|^max_conns .*|max_conns 65536|' \
    conf/testbed.conf >"$RUN/tunnat.conf"
scripts/testbed.sh up "$RUN/tunnat.conf" >/dev/null || die "tunnat test bed did not start"
measure tunnat /run/netns/tnat-lan /run/netns/tnat-wan
scripts/testbed.sh down >/dev/null 2>&1

# --- summary --------------------------------------------------------------------
awk -F, 'NR>1 { k=$1 SUBSEP $2; n[k]++; s[k]+=$4; q[k]+=$4*$4; cfg[$1]=1; met[$2]=1 }
END {
    split("direct kernel tunnat", order, " ")
    printf "%-8s %22s %22s %22s\n", "config", "throughput MB/s", "RTT ms", "connections/s"
    for (i = 1; i <= 3; i++) {
        c = order[i]; if (!(c in cfg)) continue
        printf "%-8s", c
        split("throughput_MBps rtt_ms conn_per_s", ms, " ")
        for (j = 1; j <= 3; j++) {
            k = c SUBSEP ms[j]; m = s[k]/n[k]; v = q[k]/n[k] - m*m; if (v < 0) v = 0
            printf " %13.3f ± %-6.3f", m, sqrt(v)
        }
        printf "\n"
    }
}' "$OUT/compare.csv" | tee "$OUT/compare-summary.txt"
echo "(mean ± standard deviation; raw data in $OUT/compare.csv)"
