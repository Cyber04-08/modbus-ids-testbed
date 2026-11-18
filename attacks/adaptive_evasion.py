"""
Adaptive (white-box) attacker against the content/timing/statistical detectors.

Every attack measured so far was fixed in advance: the attacker did not know how
the detector worked. This script gives the attacker that knowledge. It holds the
*exact trained detector the project reports* (the one-class SVM, base and context
feature sets, calibrated as in the main results) and searches the parameters an
attacker on a Modbus/TCP network actually controls, to find an injection the
detector does not flag. It answers the question a capstone reviewer will ask:
"your detectors beat the attacks you wrote; do they beat an attacker who writes
attacks against them?"

The attacker's goal is an unauthorized FC6 write to the pump-setpoint register
(address 1). An attacker on the wire controls, per write:
  * value0       the setpoint written            (impact: how far from safe)
  * inter_arrival time since its own last frame   (it paces its own connection)
  * txid_delta   change in transaction id         (it numbers its own frames)
  * count        1 (a single-register write)
The register and function code are fixed by the goal. src_ip is NOT a content
knob: the sender-identity rule reads it, and no value/timing choice changes it,
so identity is treated separately (it falls only to IP spoofing, section 8).

Three results are produced, all against the reported detector:

  1. Base SVM robustness curve (features function_code, address, value0, count,
     inter_arrival, txid_delta). Best-case evasive timing/txid are fixed (the
     median training gap, +1), and value0 is swept over the register's range.
     The evasive band {value : score < threshold} is reported. Because an
     in-band write with normal timing is feature-identical to an operator
     write, the band is expected to cover the whole operating range: a stealthy
     injection is undetectable, and the only cost to the attacker is impact.

  2. Context SVM (adds repeat_run, write_step: a value repeated or stepped
     unusually). A single large jump in the setpoint raises write_step and is
     caught, so there is a bound on a one-shot injection. The attacker defeats
     it by GRADUAL DRIFT: walk the setpoint from a normal value to an extreme
     target in steps that each stay inside the single-step evasive band. The
     reachable target and the number of steps are reported.

  3. A summary table: for each configuration (base SVM, context SVM, either-SVM,
     and the sender-identity rule from a separate host and from a spoofed
     operator IP), whether the attacker can drive the setpoint to an unsafe
     value while every write stays below the alert threshold.

No packets are sent here; this is the offline search. attacks/drift_injection.py
runs the drift it finds through the real tap, and detectors/adaptive_eval.py
confirms the detectors miss it on the captured traffic.

Usage:
    python attacks/adaptive_evasion.py
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detectors"))
from features import (OCSVM_CONTEXT_FEATURE_COLUMNS,          # noqa: E402
                      OCSVM_FEATURE_COLUMNS, load_requests)
from ml_anomaly import best_f1_threshold                      # noqa: E402
from ocsvm import OneClassSVMDetector                         # noqa: E402

WRITE_FCS = (5, 6, 15, 16)


def stealthy_write_gap(train) -> float:
    """The inter-arrival an evasive write should use. A normal operator write
    follows its level poll on the same connection within a few milliseconds, so
    the median gap of normal WRITES (~0.001 s) is the stealthy pacing, not the
    ~0.9 s poll cadence (median over all requests). Using the poll cadence makes
    a write look late and the SVM flags it on timing alone."""
    w = train[train["function_code"].isin(WRITE_FCS) & ~train["first_on_connection"]]
    return float(w["inter_arrival"].median())

DATA = ROOT / "data"
TRAIN_CSV = DATA / "baseline_capture.csv"
TUNE_CSV = DATA / "tuning_labeled.csv"
NORMAL_CSV = DATA / "baseline_60min.csv"      # a separate normal-only session

SETPOINT_ADDR = 1          # HR_PUMP_SETPOINT
REG_MAX = 0xFFFF
SAFE_BAND = (20, 90)       # the operator's normal setpoint range (from training)
OUT_OF_RANGE = 300         # an injection goal well outside the safe band
IN_BAND_GOAL = 88          # an unauthorized setpoint still inside the safe band
START = 50                 # a normal mid-band setpoint to start from


def make_writes(values, inter_arrival, txid_delta, prev_value, fc=6):
    """A frame of candidate FC-write feature rows the detectors can score. Each
    row is one write of `values[i]` to the setpoint register, mid-connection
    (so inter_arrival is used as given, not gap-filled), with the context
    features computed against `prev_value` (the value last written to that
    register by the attacker's own connection)."""
    values = np.asarray(values, dtype=float)
    n = len(values)
    prev = np.empty(n)
    prev[0] = prev_value
    prev[1:] = values[:-1]
    repeat_run = np.where(values == prev, 2, 1)           # 1 unless a repeat
    write_step = np.abs(values - prev)
    return pd.DataFrame({
        "function_code": fc, "address": SETPOINT_ADDR, "value0": values,
        "count": 1, "inter_arrival": float(inter_arrival),
        "txid_delta": float(txid_delta),
        "first_on_connection": False,
        "repeat_run": repeat_run, "write_step": write_step,
    })


def evasive_band(det, thr, prev_value, ia, txid_delta=1.0, hi=REG_MAX):
    """All setpoint values in [0, hi] whose write scores below the threshold,
    given the best-case evasive timing/txid and a previous value."""
    vals = np.arange(0, hi + 1)
    scores = det.score(make_writes(vals, ia, txid_delta, prev_value))
    ok = vals[scores < thr]
    return ok, scores


def contiguous_around(ok_values, centre):
    """The contiguous run of evasive values containing `centre` (the span an
    attacker can move to in one step without crossing a detected value)."""
    if centre not in set(ok_values.tolist()):
        return centre, centre
    s = set(ok_values.tolist())
    lo = hi = centre
    while lo - 1 in s:
        lo -= 1
    while hi + 1 in s:
        hi += 1
    return lo, hi


def drift_path(det, thr, start, target, ia):
    """Greedy gradual-drift: from `start`, each step jumps to the far edge of
    the evasive band reachable from the current value, until `target` is met or
    no progress is possible. Returns the list of setpoints written."""
    path = [float(start)]
    for _ in range(10000):
        cur = path[-1]
        ok, _ = evasive_band(det, thr, cur, ia, hi=min(REG_MAX, int(target) + 50))
        lo, hi = contiguous_around(ok, int(round(cur)))
        nxt = hi if target >= cur else lo
        if (target >= cur and nxt <= cur) or (target < cur and nxt >= cur):
            break                                   # cannot move further
        path.append(float(min(nxt, target) if target >= cur else max(nxt, target)))
        if path[-1] == target:
            break
    return path


def reaches(det, thr, target, ia, start=START) -> bool:
    """Can the attacker land a stealthy write of `target` (directly or by
    gradual drift from `start`) with every write below the alert threshold?"""
    if det.score(make_writes([target], ia, 1.0, start)) < thr:
        return True                                 # one-shot
    return drift_path(det, thr, start, target, ia)[-1] == target


def register_only(df):
    """Drop coil writes (FC5/FC15). Normal coils carry value0 0 or 65280
    (OFF/ON), which swamps the setpoint's 20-90 range and lets value0 and
    write_step accept almost any register value. A detector trained on register
    traffic only keeps value0 meaningful - a tighter model for the comparison."""
    return df[~df["function_code"].isin((5, 15))].copy()


def main() -> None:
    train = load_requests(str(TRAIN_CSV))
    tune = load_requests(str(TUNE_CSV))
    ia = stealthy_write_gap(train)                  # the stealthy pacing (write follows a poll)
    print(f"Adaptive white-box attacker vs the reported one-class SVM")
    print(f"train {TRAIN_CSV.name} ({len(train)} normal req), threshold = best F1 on "
          f"{TUNE_CSV.name}; stealthy write inter-arrival {ia:.4f}s, txid_delta +1\n")

    def built(cols, df):
        d = OneClassSVMDetector(columns=cols).fit(df)
        d.threshold_ = best_f1_threshold(d, register_only(tune) if df is not train else tune)
        return d

    base = built(OCSVM_FEATURE_COLUMNS, train)
    ctx = built(OCSVM_CONTEXT_FEATURE_COLUMNS, train)
    tight = built(OCSVM_CONTEXT_FEATURE_COLUMNS, register_only(train))   # value0 kept meaningful

    rows = []

    # 1. The reported SVMs: a single malicious write evades, even far out of range.
    print("1) The reported SVMs (base and context), one injected write")
    ok, sc = evasive_band(base, base.threshold_, prev_value=START, ia=ia)
    print(f"   base SVM: {len(ok)} of {REG_MAX + 1} setpoint values evade; "
          f"out-of-range {OUT_OF_RANGE} evades one-shot: "
          f"{'yes' if sc[OUT_OF_RANGE] < base.threshold_ else 'no'}")
    ok_c, sc_c = evasive_band(ctx, ctx.threshold_, prev_value=START, ia=ia)
    print(f"   context SVM: {len(ok_c)} evade; out-of-range {OUT_OF_RANGE} evades one-shot: "
          f"{'yes' if sc_c[OUT_OF_RANGE] < ctx.threshold_ else 'no'}")
    print("   why: value0 is the only value feature, and normal coil writes carry "
          "value0 0 / 65280,\n   so the model cannot bound a register value - any "
          "setpoint with normal write timing fits.")
    for name, det, s in (("base", base, sc), ("context", ctx, sc_c)):
        for v in (SAFE_BAND[0], START, SAFE_BAND[1], OUT_OF_RANGE, 1000, REG_MAX):
            rows.append({"config": name, "value": v, "score": round(float(s[v]), 4),
                         "evades": int(s[v] < det.threshold_)})

    # 2. A tightened model (register traffic only) bounds the value - but not an in-band write.
    print("\n2) A tightened context SVM (trained on register traffic only; value0 meaningful)")
    ok_t, sc_t = evasive_band(tight, tight.threshold_, prev_value=START, ia=ia)
    lo, hi = contiguous_around(ok_t, START)
    drift = drift_path(tight, tight.threshold_, START, OUT_OF_RANGE, ia)
    print(f"   one write from {START}: evasive run [{lo}, {hi}]; "
          f"out-of-range {OUT_OF_RANGE} one-shot: "
          f"{'evades' if sc_t[OUT_OF_RANGE] < tight.threshold_ else 'caught'}")
    print(f"   gradual drift {START} -> {OUT_OF_RANGE}: "
          f"{'reached' if drift[-1] >= OUT_OF_RANGE else f'stalled at {drift[-1]:.0f}'} "
          f"({len(drift) - 1} steps) - value0 itself is the wall, so drift cannot leave the band")
    in_band_ok = tight.score(make_writes([IN_BAND_GOAL], ia, 1.0, SAFE_BAND[1] - 5)) < tight.threshold_
    print(f"   BUT an in-band unauthorized setpoint {IN_BAND_GOAL} (inside {SAFE_BAND}) evades: "
          f"{'yes' if bool(in_band_ok) else 'no'}")
    print("   an in-band write is, on every content/timing feature, a normal operator write.")
    rows += [{"config": "tight", "value": OUT_OF_RANGE,
              "score": round(float(sc_t[OUT_OF_RANGE]), 4),
              "evades": int(sc_t[OUT_OF_RANGE] < tight.threshold_)},
             {"config": "tight", "value": IN_BAND_GOAL, "evades": int(bool(in_band_ok))}]

    # 3. Summary: two attack goals x each detector; most powerful attacker (one-shot or drift).
    print("\n3) Can the attacker land the write with every frame below the alert threshold?")
    print(f"   {'detector':<36}{'out-of-range ' + str(OUT_OF_RANGE):>16}{'in-band ' + str(IN_BAND_GOAL):>14}")
    dets = [("base SVM (reported)", base, START), ("context SVM (reported)", ctx, START),
            ("context SVM, register-only", tight, START)]
    for name, det, st in dets:
        oor = reaches(det, det.threshold_, OUT_OF_RANGE, ia, st)
        inb = reaches(det, det.threshold_, IN_BAND_GOAL, ia, SAFE_BAND[1] - 5)
        print(f"   {name:<36}{'evades' if oor else 'caught':>16}{'evades' if inb else 'caught':>14}")
        rows.append({"config": "summary", "detector": name,
                     "oor_evades": int(oor), "inband_evades": int(inb)})
    print(f"   {'sender identity, separate host':<36}{'caught':>16}{'caught':>14}")
    print(f"   {'sender identity, spoofed operator IP':<36}{'evades':>16}{'evades':>14}")
    rows += [{"config": "summary", "detector": "sender identity, separate host",
              "oor_evades": 0, "inband_evades": 0},
             {"config": "summary", "detector": "sender identity, spoofed operator IP",
              "oor_evades": 1, "inband_evades": 1}]

    out = DATA / "adaptive_evasion.csv"
    keys = sorted({k for r in rows for k in r})
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys); w.writeheader(); w.writerows(rows)
    print(f"\nresults -> {out}")
    print("\nReading: the reported SVMs are evaded one-shot by a white-box attacker, because"
          "\ntheir only value feature cannot bound a setpoint. A better-featured model bounds"
          "\nout-of-range values, but an in-band unauthorized write is a normal operator write"
          "\non every content/timing feature, so no passive statistical detector can catch it."
          "\nOnly sender identity separates it, and identity falls to source-IP spoofing,"
          "\nleaving authentication (section 7) as the only control that holds.")


if __name__ == "__main__":
    main()
