#!/usr/bin/env bash
# testbed.sh - two network namespaces joined by the tunnat gateway
#
#   [ tnat-lan ]  192.168.1.10/24 --tun-lan--> ( tunnat ) --tun-wan--> 203.0.113.2/24  [ tnat-wan ]
#                 default route via tun-lan     lan 192.168.1.1          "the Internet"
#                                               wan 203.0.113.1
#
# usage: sudo scripts/testbed.sh up [config]    create namespaces, start tunnat, configure hosts
#        sudo scripts/testbed.sh down           stop tunnat, remove namespaces
#        sudo scripts/testbed.sh lan|wan CMD... run a command inside a namespace
#
# Uses iproute2 when present, otherwise the bundled ./netcfg helper.
set -euo pipefail
cd "$(dirname "$0")/.."

NSL=tnat-lan
NSW=tnat-wan
RUN=${RUN:-/tmp/tunnat-test}
LAN_HOST=192.168.1.10/24
WAN_HOST=203.0.113.2/24
have_ip() { command -v ip >/dev/null 2>&1; }

mkns() {
    if have_ip; then
        ip netns add "$1"
    else
        mkdir -p /run/netns
        touch "/run/netns/$1"
        unshare --net="/run/netns/$1" true
    fi
}

delns() {
    [ -e "/run/netns/$1" ] || return 0
    if have_ip; then ip netns del "$1"; else umount "/run/netns/$1" 2>/dev/null || true; rm -f "/run/netns/$1"; fi
}

inns() { local ns=$1; shift; nsenter --net="/run/netns/$ns" "$@"; }

nscfg() { # ns cmd if [arg]
    local ns=$1 cmd=$2 ifc=$3 arg=${4:-}
    if have_ip; then
        case $cmd in
            up) ip -n "$ns" link set "$ifc" up ;;
            addr) ip -n "$ns" addr add "$arg" dev "$ifc"; ip -n "$ns" link set "$ifc" up ;;
            route) ip -n "$ns" route add "$arg" dev "$ifc" ;;
        esac
    else
        inns "$ns" ./netcfg "$cmd" "$ifc" ${arg:+"$arg"}
    fi
}

wait_if() { # ns ifname
    for _ in $(seq 50); do
        inns "$1" cat /proc/net/dev | grep -q "$2:" && return 0
        sleep 0.1
    done
    echo "interface $2 did not appear in $1" >&2
    return 1
}

up() {
    local conf=${1:-conf/testbed.conf}
    [ -x ./tunnat ] || make >/dev/null
    mkdir -p "$RUN"
    mkns $NSL
    mkns $NSW
    nscfg $NSL up lo
    nscfg $NSW up lo
    ./tunnat -c "$conf" -p "$RUN/tunnat.pid" >"$RUN/tunnat.out" 2>&1 &
    wait_if $NSL tun-lan
    wait_if $NSW tun-wan
    nscfg $NSL addr tun-lan $LAN_HOST
    nscfg $NSL route tun-lan 0.0.0.0/0
    nscfg $NSW addr tun-wan $WAN_HOST
    echo "testbed up: lan host ${LAN_HOST%/*} in $NSL, internet host ${WAN_HOST%/*} in $NSW (tunnat pid $(cat "$RUN/tunnat.pid"))"
}

down() {
    if [ -f "$RUN/tunnat.pid" ]; then
        kill "$(cat "$RUN/tunnat.pid")" 2>/dev/null || true
        sleep 0.3
    fi
    pkill -f "nsenter --net=/run/netns/$NSL" 2>/dev/null || true
    pkill -f "nsenter --net=/run/netns/$NSW" 2>/dev/null || true
    delns $NSL
    delns $NSW
    echo "testbed down"
}

case ${1:-} in
    up) up "${2:-}" ;;
    down) down ;;
    lan) shift; inns $NSL "$@" ;;
    wan) shift; inns $NSW "$@" ;;
    *) sed -n '2,13p' "$0"; exit 2 ;;
esac
