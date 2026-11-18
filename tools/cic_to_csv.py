"""
Convert a CIC Modbus 2023 pcap into the project's per-request CSV schema, so the
same detectors that run on our testbed and on the GRFICSv2 plant also run on an
independently generated dataset (external validation for the final report).

The CIC captures are large (100 MB chunks) and this uses tshark (Wireshark's CLI,
already installed on the host) for the Modbus dissection, then maps its fields to
the schema testbed/modbus_tap.py and tools/pcap_to_csv.py produce:

    wall_time,monotonic,direction,client_port,transaction_id,protocol_id,length,
    unit_id,function_code,address,count,values,raw_hex,src_ip,dst_ip

Notes specific to CIC:
  * frame.time_epoch is an absolute Unix epoch (UTC), so it sidesteps the
    dataset's ADT-vs-UTC note (that only affects human-readable pcap times); it
    aligns directly with the attack-log timestamps (UTC) for labeling.
  * direction is "req" when the Modbus port (502) is the destination, else "resp".
  * value0 comes from the write's value: FC6 regval_uint16; FC5 coil ff00 -> 65280,
    0000 -> 0; FC16/FC15 the first 16-bit word of modbus.data. Reads carry none.
  * A connection is (src_ip, client_port); client_port is the non-502 port.

Run with an isolated interpreter against the (untrusted) downloaded pcap:
    python -I tools/cic_to_csv.py INPUT.pcap OUTPUT.csv
"""

from __future__ import annotations

import csv
import shutil
import subprocess
import sys
from pathlib import Path

MODBUS_PORT = 502
FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
          "mbtcp.trans_id", "mbtcp.unit_id", "mbtcp.len", "modbus.func_code",
          "modbus.reference_num", "modbus.word_cnt", "modbus.data",
          "modbus.regval_uint16", "modbus.bitval"]


def find_tshark() -> str:
    for c in ("tshark", r"C:\Program Files\Wireshark\tshark.exe",
              r"C:\Program Files (x86)\Wireshark\tshark.exe"):
        if shutil.which(c) or Path(c).exists():
            return c
    raise SystemExit("tshark not found (install Wireshark, or add it to PATH)")


def first_u16(hexstr: str) -> float:
    h = (hexstr or "").replace(":", "").strip()
    if len(h) >= 4:
        try:
            return float(int(h[:4], 16))
        except ValueError:
            return 0.0
    return 0.0


def value0(fc: int, data: str, regval: str, bitval: str) -> float:
    if fc == 6 and regval:                       # write single register
        return float(int(regval))
    if fc == 5:                                  # write single coil: ff00 on / 0000 off
        return 65280.0 if "ff00" in (data or "").lower() else 0.0
    if fc in (15, 16):                           # write multiple: first word of the block
        return first_u16(data)
    return 0.0


def to_int(s: str, default=0) -> int:
    try:
        return int(s)
    except (ValueError, TypeError):
        return default


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: python -I tools/cic_to_csv.py INPUT.pcap OUTPUT.csv")
    pcap, out = sys.argv[1], sys.argv[2]
    tshark = find_tshark()
    cmd = [tshark, "-r", pcap, "-Y", "modbus", "-T", "fields",
           *sum([["-e", f] for f in FIELDS], []), "-E", "separator=\t"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr[:2000])
        raise SystemExit(f"tshark failed on {pcap}")

    header = ("wall_time,monotonic,direction,client_port,transaction_id,protocol_id,"
              "length,unit_id,function_code,address,count,values,raw_hex,src_ip,dst_ip")
    n = 0
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header.split(","))
        for line in proc.stdout.splitlines():
            f = line.split("\t")
            if len(f) < len(FIELDS):
                f += [""] * (len(FIELDS) - len(f))
            (t, src, dst, sport, dport, txid, unit, length, fc_s,
             ref, wcnt, data, regval, bitval) = f[:len(FIELDS)]
            if not fc_s:                         # a Modbus frame with no function code (exception, etc.)
                continue
            # tshark can report several values in one field (comma-joined) when a
            # frame holds more than one PDU; take the first, which is the request.
            fc = to_int(fc_s.split(",")[0])
            dport_i, sport_i = to_int(dport), to_int(sport)
            is_req = dport_i == MODBUS_PORT
            client_port = sport_i if is_req else dport_i
            addr = to_int((ref or "0").split(",")[0])
            cnt = to_int((wcnt or "0").split(",")[0])
            v0 = value0(fc, data.split(",")[0], regval.split(",")[0], bitval.split(",")[0])
            w.writerow([t, t, "req" if is_req else "resp", client_port,
                        to_int((txid or "0").split(",")[0]), 0, to_int(length),
                        to_int((unit or "0").split(",")[0]), fc, addr, cnt,
                        int(v0), f"cic{txid}{fc}{addr}", src, dst])
            n += 1
    print(f"{pcap} -> {out}: {n} Modbus frames")


if __name__ == "__main__":
    main()
