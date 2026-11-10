#!/bin/bash
# Week 12 captures on the GRFICSv2 plant (run ON the ids-sensor VM as root,
# repo shared at /media/sf_ids). Same capture discipline as
# grfics_harder_capture.sh: one tcpdump window per session, and each waits for
# its window to close before the next starts (overlapping windows merged runs
# in the first GRFICS experiment).
#
#   sudo bash tools/grfics_capture.sh base 5 10     # attack_test5..10 (original attacks)
#   sudo bash tools/grfics_capture.sh normal 6 60   # drift/normal_01..06, 3 min each, 60 s apart
set -u
REPO=${REPO:-/media/sf_ids}
DATA=$REPO/data/grfics
IFACE=${IFACE:-eth1}
TARGET=${TARGET:-192.168.95.11}
mkdir -p "$DATA/drift"
ip addr show "$IFACE" | grep -q 192.168.95.50 || ip addr add 192.168.95.50/24 dev "$IFACE"

capture() {   # capture <pcap path> <command...>
    local out=$1; shift
    tcpdump -i "$IFACE" -nn -s 0 -w "$out" port 502 >/dev/null 2>&1 &
    local TPID=$!
    sleep 3
    "$@"
    sleep 3
    kill -INT $TPID
    wait $TPID 2>/dev/null
}

case ${1:-} in
    base)
        for i in $(seq "${2:-5}" "${3:-10}"); do
            echo "base attack session $i"
            capture "$DATA/attack_test$i.pcap" python3 "$REPO/tools/grfics_attack.py" "$TARGET"
        done ;;
    normal)
        n=${2:-6}; gap=${3:-60}
        for i in $(seq -f "%02g" 1 "$n"); do
            echo "normal session $i"
            capture "$DATA/drift/normal_$i.pcap" sleep 180
            [ "$i" -lt "$n" ] && sleep "$gap"
        done ;;
    *) echo "usage: $0 base FIRST LAST | normal N GAP_S" >&2; exit 2 ;;
esac
echo "capture done"
