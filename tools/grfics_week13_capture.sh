#!/bin/bash
# Week 13 captures on the GRFICSv2 plant (run ON the ids-sensor VM as root, repo
# shared at /media/sf_ids). One tcpdump window per session, and each session
# waits for its window to close before the next starts. Output goes to a NEW
# directory (data/grfics/week13) so none of the earlier sessions are touched.
#
#   sudo bash tools/grfics_week13_capture.sh normal 6 60   # F: 6 attack-free x 3 min
#   sudo bash tools/grfics_week13_capture.sh base 10       # O: original attacks
#   sudo bash tools/grfics_week13_capture.sh harder 10     # H: 0.3 s txid replay + injection
#   sudo bash tools/grfics_week13_capture.sh paced 10      # P: PLC-paced replay + injection
#   sudo bash tools/grfics_week13_capture.sh wide 10       # W: wide attack on all six devices
#   sudo bash tools/grfics_week13_capture.sh load 3        # L: 3 CPU-load + 3 sensor-traffic
set -u
REPO=${REPO:-/media/sf_ids}
OUT=$REPO/data/grfics/week13
IFACE=${IFACE:-eth1}
TARGET=${TARGET:-192.168.95.11}
mkdir -p "$OUT"
ip addr show "$IFACE" | grep -q 192.168.95.50 || ip addr add 192.168.95.50/24 dev "$IFACE"

capture() {   # capture <name> <command...>
    local name=$1; shift
    # The sensor's plant address was lost once mid-run (the first Week 13 base
    # attacks then left from the NAT address and never reached the plant), so
    # it is re-asserted before every session and every session is checked.
    ip addr show "$IFACE" | grep -q 192.168.95.50 || {
        ip addr add 192.168.95.50/24 dev "$IFACE"; echo "WARNING: 192.168.95.50 was missing, re-added"; }
    tcpdump -i "$IFACE" -nn -s 0 -w "$OUT/$name.pcap" port 502 >/dev/null 2>&1 &
    local TPID=$!
    sleep 3
    "$@"
    sleep 3
    kill -INT $TPID
    wait $TPID 2>/dev/null
    local n
    n=$(tcpdump -nn -r "$OUT/$name.pcap" src host 192.168.95.50 2>/dev/null | wc -l)
    echo "  $name: $n packets from the sensor address"
    case $name in
        normal_*|load_cpu_*) ;;                       # these sessions send nothing
        *) [ "$n" -gt 0 ] || echo "WARNING: no packets from 192.168.95.50 in $name (attack did not reach the plant)" ;;
    esac
}

cpu_load() {   # two busy loops (no network) for 180 s
    timeout 180 python3 -c 'while True: pass' &
    local P1=$!
    timeout 180 python3 -c 'while True: pass' &
    local P2=$!
    wait $P1 $P2          # not a bare "wait": that would also wait for tcpdump
}

sensor_traffic() {   # harmless reads from the sensor's own address, about 20 per second, 180 s
    python3 - "$TARGET" <<'EOF'
import socket, struct, sys, time
s = socket.create_connection((sys.argv[1], 502))
end = time.time() + 180
tid = 1
while time.time() < end:
    pdu = struct.pack(">BHH", 0x04, 1, 2)
    s.sendall(struct.pack(">HHHB", tid & 0xFFFF, 0, len(pdu) + 1, 247) + pdu)
    tid += 1
    try:
        s.settimeout(1.0); s.recv(256)
    except OSError:
        pass
    time.sleep(0.05)
EOF
}

case ${1:-} in
    normal)
        n=${2:-6}; gap=${3:-60}
        for i in $(seq -f "%02g" 1 "$n"); do
            echo "normal session $i"
            capture "normal_$i" sleep 180
            [ "$i" -lt "$n" ] && sleep "$gap"
        done ;;
    base)
        for i in $(seq -f "%02g" 1 "${2:-10}"); do
            echo "original-attack session $i"
            capture "attack_$i" python3 "$REPO/tools/grfics_attack.py" "$TARGET"
        done ;;
    harder|paced)
        mode=""; [ "$1" = paced ] && mode=paced
        for i in $(seq -f "%02g" 1 "${2:-10}"); do
            echo "$1 session $i"
            capture "${1}_$i" python3 "$REPO/tools/grfics_harder_attack.py" "$TARGET" \
                "$OUT/${1}_$i.json" "$((2000 + 10#$i))" $mode
        done ;;
    wide)
        for i in $(seq -f "%02g" 1 "${2:-10}"); do
            echo "wide session $i"
            capture "wide_$i" python3 "$REPO/tools/grfics_wide_attack.py" "$OUT/wide_$i.json" "$((3000 + 10#$i))"
        done ;;
    load)
        n=${2:-3}
        for i in $(seq 1 "$n"); do
            echo "load: cpu session $i";     capture "load_cpu_$i" cpu_load;            sleep 60
            echo "load: traffic session $i"; capture "load_traffic_$i" sensor_traffic;  sleep 60
        done ;;
    *) echo "usage: $0 normal N GAP | base N | harder N | paced N | wide N | load N" >&2; exit 2 ;;
esac
echo "capture done"
