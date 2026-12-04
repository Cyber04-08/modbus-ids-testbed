"""
Independent ground truth for the GRFICSv2 plant sessions (Week 15).

Instructor feedback on A6: some plant labels relied on a signal the detectors
also use. The original plant labeler (grfics_eval.label, grfics_week13.label_wide)
marks every request from the attack host's IP as an attack, and the
sender-identity rule alarms on exactly that IP, so the labels and that
detector share one signal. The harder-attack labeler matched manifest bytes
but only among requests from the attacker's IP.

This module rebuilds every plant label from the ATTACKER-SIDE record of what
was sent, and never reads src_ip:

  * original attacks (tools/grfics_attack.py): the script is deterministic, and
    plan() lists every frame it sends, in order. A captured request is an
    attack if its exact bytes equal a planned frame and it lies inside the one
    short window in which the planned frames occur.
  * harder / paced / wide attacks: the script wrote a JSON manifest with the
    exact bytes and the send time of every frame. A captured request is that
    frame if the bytes are equal and the capture time is within MAX_SKEW_S of
    the send time (the capture runs on the same host as the attacker, so the
    two clocks are the same clock).
  * attack-free sessions: no request may match any planned attack frame.

It then compares the independent labels with the IP-based labels, request by
request. Every disagreement is printed. If they agree everywhere, the
reported scores are unchanged by construction and the overlap did not affect
them; the report states that next to the results.

    python detectors/grfics_independent_labels.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detectors"))
sys.path.insert(0, str(ROOT / "tools"))

from features import load_requests                                 # noqa: E402
from grfics_eval import ATTACKER_IP, label_by_ip                  # noqa: E402
from grfics_harder_eval import label_session_by_ip                # noqa: E402
from grfics_week13 import label_wide_by_ip                         # noqa: E402
from plant_labels import (PLAN, PLAN_HEX, SCORED_ATTACK, blank,   # noqa: E402
                          label_from_manifest, label_original)

DATA = ROOT / "data" / "grfics"
W13 = DATA / "week13"


def compare(name: str, ind: pd.DataFrame, ipl: pd.DataFrame, n_planned: int | None) -> dict:
    """Request-by-request agreement between independent and IP-based labels."""
    a = ind["is_attack"].to_numpy().astype(bool) & ind["scored"].to_numpy()
    b = ipl["is_attack"].to_numpy().astype(bool) & ipl["scored"].to_numpy()
    from_attacker = (ind["src_ip"] == ATTACKER_IP).to_numpy()
    row = {
        "session": name,
        "requests": len(ind),
        "attacks_independent": int(a.sum()),
        "attacks_ip": int(b.sum()),
        "only_independent": int((a & ~b).sum()),
        "only_ip": int((~a & b).sum()),
        # attacker-host requests the attacker-side record does not explain
        "attacker_ip_unexplained": int((from_attacker & (ind["label"] == "benign")).sum()),
        # matches the record attributes to some other host (would be a collision)
        "matched_not_from_attacker": int((~from_attacker & (ind["label"] != "benign")).sum()),
        "planned": n_planned if n_planned is not None else "",
    }
    row["agree"] = row["only_independent"] == 0 and row["only_ip"] == 0
    return row


def run() -> pd.DataFrame:
    rows = []
    n_orig = sum(k in SCORED_ATTACK for k, _ in PLAN)
    originals = ([("W9-12", f) for f in sorted(DATA.glob("attack_test[0-9]*.csv"))]
                 + [("W9-12", DATA / "attack_tune.csv")]
                 + [("W13", f) for f in sorted(W13.glob("attack_[0-9]*.csv"))])
    for tag, f in originals:
        df = load_requests(str(f))
        rows.append({"set": f"{tag} original"} | compare(f.stem, label_original(df), label_by_ip(df), n_orig))
    for tag, d, pat in (("W10", DATA / "harder", "attack_*.csv"), ("W10", DATA / "harder", "paced_*.csv"),
                        ("W13", W13, "harder_*.csv"), ("W13", W13, "paced_*.csv")):
        for f in sorted(d.glob(pat)):
            m = f.with_suffix(".json")
            n = sum(p["kind"] in SCORED_ATTACK for p in json.loads(m.read_text())["packets"])
            rows.append({"set": f"{tag} {pat.split('_')[0]}"}
                        | compare(f.stem, label_from_manifest(load_requests(str(f)), m),
                                  label_session_by_ip(f), n))
    for f in sorted(W13.glob("wide_*.csv")):
        m = f.with_suffix(".json")
        df = load_requests(str(f))
        n = sum(p["kind"] in SCORED_ATTACK for p in json.loads(m.read_text())["packets"])
        rows.append({"set": "W13 wide"} | compare(f.stem, label_from_manifest(df, m), label_wide_by_ip(df), n))
    free = ([DATA / "normal_train.csv", DATA / "harder" / "normal_val.csv"]
            + sorted(W13.glob("normal_*.csv")) + sorted(W13.glob("load_*.csv")))
    for f in free:
        # No attack was run, so the reference is "no attacks". The load_traffic
        # sessions hold harmless FC4 reads the sensor sent on purpose (Week 13
        # load check); they are not attacks under either labeling, and the
        # Week 13 analysis leaves them out of the plant false-positive count.
        df = load_requests(str(f))
        hexes = df["raw_hex"].astype(str).str.lower()
        ind = blank(df)
        ind.loc[hexes.isin(PLAN_HEX), ["label", "is_attack"]] = ["byte_match", 1]
        row = {"set": "attack-free"} | compare(f.stem, ind, blank(df), 0)
        row["attacker_ip_unexplained"] = 0
        row["sensor_harmless_reads"] = int((df["src_ip"] == ATTACKER_IP).sum())
        rows.append(row)
    return pd.DataFrame(rows)


def main() -> None:
    """python detectors/grfics_independent_labels.py [--saved]
    --saved: re-show data/independent_labels_check.csv without recomputing."""
    if "--saved" in sys.argv:
        out = pd.read_csv(ROOT / "data" / "independent_labels_check.csv")
    else:
        out = run()
    if "sensor_harmless_reads" not in out:
        out["sensor_harmless_reads"] = 0
    out["sensor_harmless_reads"] = out["sensor_harmless_reads"].fillna(0)
    g = out.groupby("set", sort=False).agg(
        sessions=("session", "count"), requests=("requests", "sum"),
        independent=("attacks_independent", "sum"), by_ip=("attacks_ip", "sum"),
        only_indep=("only_independent", "sum"), only_ip=("only_ip", "sum"),
        unexplained=("attacker_ip_unexplained", "sum"),
        to_plant_host=("matched_not_from_attacker", "sum"),
        agree=("agree", "sum"))
    print("Attacks found per set: by the attacker-side record (independent) vs by source IP (by_ip)")
    print(g.astype(int).to_string())
    print("  only_indep / only_ip: attacks one labeling finds and the other does not")
    print("  unexplained: attacker-IP requests the record does not explain; to_plant_host: record")
    print("  frames matched to a plant host's request; agree: sessions with full agreement")
    atk = out[out["set"] != "attack-free"]
    bad = atk[~atk["agree"] | (atk["attacker_ip_unexplained"] > 0) | (atk["matched_not_from_attacker"] > 0)]
    if len(bad):
        print("\nAttack sessions with any disagreement:")
        print(bad.to_string(index=False))
    else:
        print(f"\nAttack sessions: independent labels agree with the IP-based labels on every "
              f"request ({int(atk['attacks_independent'].sum())} attacks, {len(atk)} sessions).")
    free = out[out["set"] == "attack-free"]
    coll = free[free["only_independent"] > 0]
    print(f"Attack-free sessions: {int(free['only_independent'].sum())} plant request(s) in "
          f"{len(coll)} of {len(free)} session(s) are byte-identical to a planned attack frame:")
    if len(coll):
        print(coll[["session", "only_independent"]].to_string(index=False))
        print("  The PLC's own write of 0 with transaction id 0x3002 equals the 'force actuator\n"
              "  to 0' injection frame, so bytes alone cannot separate them; label_original's\n"
              "  time window keeps such PLC writes benign in the attack sessions (0 above).")
    out.to_csv(ROOT / "data" / "independent_labels_check.csv", index=False)
    print(f"\nper-session table -> {ROOT / 'data' / 'independent_labels_check.csv'}")


if __name__ == "__main__":
    main()
