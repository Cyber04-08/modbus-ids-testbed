"""
Week 12: why does the one-class SVM's false-alarm rate on the GRFICSv2 plant
(0.6-1.0 % on the harder-attack sessions) exceed the 0.5 % it was calibrated
for, and does more normal data fix it?

The label-free threshold (ml_anomaly.normal_quantile_threshold) is set so that
0.5 % of ONE normal-only validation session (harder/normal_val.csv) alerts. If
plant traffic differs from session to session ("drift"), the rate realised on a
later session can be higher. This script measures that on six fresh normal-only
sessions captured in Week 12 (data/grfics/drift/normal_01..06.csv, 3 min each,
1 min apart, no attacks), and compares four ways of setting up the detector:

  A  as reported   train normal_train;             threshold from normal_val
  B  more training train normal_train + D1 + D2;   threshold from normal_val
  C  pooled calib. train normal_train + D1 + D2;   threshold = the HIGHEST of the
                   per-session 0.5 % thresholds over normal_val and D3
                   (so every calibration session stays at or under 0.5 %)
  D  burst filter  A, but drop alarms that belong to a plant-wide pause (the
                   same source alarming on >= 4 devices within 1 s), see
                   burst_filter(). Found after measuring the bursts, so post-hoc.

Finding (EVALUATION_PROTOCOL.md section 9): the calibrated rate holds on the
attack-free sessions; false alarms are bursts from pauses in the PLC's polling
cycle, which B and C cannot remove and D does.

D4-D6 are held out from every set-up, so each is scored on sessions it never
saw. The attack sessions check that a set-up which lowers false alarms has not
gone blind: original attacks (attack_test1-10) and the 0.3 s harder replay
(harder/attack_01-10), the one harder attack the SVM caught on the plant.

Also prints which plant connections the false alarms come from.

Usage:
    python detectors/grfics_drift.py --convert   # drift pcaps -> csv first
    python detectors/grfics_drift.py
"""

from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluate import ratio                                     # noqa: E402
from features import OCSVM_FEATURE_COLUMNS, load_requests      # noqa: E402
from grfics_eval import label as label_base                    # noqa: E402
from grfics_harder_eval import label_session                   # noqa: E402
from ml_anomaly import normal_quantile_threshold               # noqa: E402
from multi_run import wilson                                   # noqa: E402
from ocsvm import OneClassSVMDetector                          # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "grfics"
DRIFT = DATA / "drift"
TARGET = 0.005


def convert() -> None:
    for pcap in sorted(DRIFT.glob("normal_*.pcap")):
        subprocess.run([sys.executable, str(ROOT / "tools" / "pcap_to_csv.py"),
                        str(pcap), str(pcap.with_suffix(".csv"))],
                       check=True, capture_output=True)
        print(f"converted {pcap.name}")


BURST_WINDOW_S = 1.0
BURST_DEVICES = 4


def burst_filter(df, pred) -> np.ndarray:
    """Drop alarms that are part of a plant-wide pause. When the PLC's polling
    cycle stalls, the next request to EVERY device arrives late, so one sender
    alarms on many devices within a moment. An attack on one device does not
    look like that. An alarm is dropped if, within BURST_WINDOW_S of it, the
    same source also alarmed on at least BURST_DEVICES distinct devices.
    Uses no labels."""
    pred = np.asarray(pred, dtype=bool).copy()
    idx = np.flatnonzero(pred)
    if len(idx) == 0:
        return pred
    t = df["wall_time"].to_numpy()[idx]
    src = df["src_ip"].astype(str).to_numpy()[idx]
    dst = df["dst_ip"].astype(str).to_numpy()[idx]
    drop = np.zeros(len(idx), dtype=bool)
    for k in range(len(idx)):
        near = (np.abs(t - t[k]) <= BURST_WINDOW_S) & (src == src[k])
        if len(set(dst[near])) >= BURST_DEVICES:
            drop[k] = True
    pred[idx[drop]] = False
    return pred


def predictor(svm, thr, burst=False):
    def pred(df):
        p = svm.score(df) >= thr
        return burst_filter(df, p) if burst else p
    return pred


def fpr_on(pred, df) -> tuple[int, int]:
    """Alarms on an attack-free session (every request is normal)."""
    return int(np.asarray(pred(df)).sum()), len(df)


def counts(pred, df, mask) -> tuple[int, int]:
    p = np.asarray(pred(df), dtype=bool)
    return int(p[mask].sum()), int(mask.sum())


def bursts(df, pred) -> list[int]:
    """Alarm bursts (alarms less than 1 s apart); returns the size of each."""
    t = np.sort(df["wall_time"].to_numpy()[np.asarray(pred(df), dtype=bool)])
    if len(t) == 0:
        return []
    sizes = [1]
    for a, b in zip(t[:-1], t[1:]):
        if b - a < 1.0:
            sizes[-1] += 1
        else:
            sizes.append(1)
    return sizes


def benign_mask(df) -> np.ndarray:
    if "is_attack" not in df.columns:
        return np.ones(len(df), dtype=bool)
    return (df["scored"] & (df["is_attack"] == 0)).to_numpy()


def attack_mask(df, label=None) -> np.ndarray:
    m = df["scored"] & (df["is_attack"] == 1)
    if label is not None:
        m &= df["label"] == label
    return m.to_numpy()


def main() -> None:
    if "--convert" in sys.argv:
        convert()
    train0 = load_requests(str(DATA / "normal_train.csv"))
    val0 = load_requests(str(DATA / "harder" / "normal_val.csv"))
    drift = [load_requests(str(f)) for f in sorted(DRIFT.glob("normal_*.csv"))]
    if len(drift) < 6:
        raise SystemExit(f"need 6 drift sessions, found {len(drift)}")
    d1, d2, d3, *held = drift
    base_tests = [label_base(load_requests(str(f))) for f in
                  sorted(DATA.glob("attack_test[0-9]*.csv"),
                         key=lambda p: int(p.stem.removeprefix("attack_test")))]
    harder_fast = [label_session(f) for f in sorted((DATA / "harder").glob("attack_*.csv"))]
    harder_paced = [label_session(f) for f in sorted((DATA / "harder").glob("paced_*.csv"))]
    harder_all = harder_fast + harder_paced

    print(f"normal sessions (requests): train {len(train0)}, val {len(val0)}, "
          + ", ".join(f"D{i+1} {len(d)}" for i, d in enumerate(drift)))

    # 1. Drift itself: realised rate of the as-reported set-up, session by session.
    svm_a = OneClassSVMDetector(nu=0.05, columns=OCSVM_FEATURE_COLUMNS).fit(train0)
    thr_a = normal_quantile_threshold(svm_a, val0, TARGET)
    print(f"\n1) As reported (train normal_train, 0.5 % threshold from normal_val = {thr_a:.4f})")
    print(f"   {'session':<10}{'alerts':>8}{'requests':>10}{'FPR':>9}")
    rows = []
    for name, df in [("val", val0)] + [(f"D{i+1}", d) for i, d in enumerate(drift)]:
        a, n = fpr_on(predictor(svm_a, thr_a), df)
        rows.append({"session": name, "alerts": a, "requests": n, "fpr": a / n})
        print(f"   {name:<10}{a:>8}{n:>10}{a / n:>9.4f}")

    # Where the false alarms come from (all six drift sessions, set-up A).
    allD = pd.concat(drift, ignore_index=True)
    flag = svm_a.score(allD) >= thr_a
    fa = allD[flag]
    print(f"\n   false alarms by connection type ({len(fa)} over D1-D6):")
    grp = fa.groupby(["src_ip", "dst_ip", "function_code"]).size().sort_values(ascending=False)
    tot = allD.groupby(["src_ip", "dst_ip", "function_code"]).size()
    for (s, d, fc), k in grp.head(8).items():
        print(f"     {s:>15} -> {d:<15} FC{int(fc):<3} {k:>5} of {tot[(s, d, fc)]:>6} "
              f"({k / tot[(s, d, fc)]:.2%})")
    gaps = fa["inter_arrival"]
    if gaps is not None:
        print(f"   median gap before a false alarm {gaps.median()*1000:.1f} ms, "
              f"normal median {allD['inter_arrival'].median()*1000:.1f} ms")

    # Burst structure: false alarms arrive in plant-wide bursts.
    pa = predictor(svm_a, thr_a)
    print("\n   alarm bursts (alarms < 1 s apart):")
    burst_rows = []
    for name, dfs in (("val", [val0]), ("D1-D6", drift), ("harder", harder_all)):
        sizes, mins, alarms, n = [], 0.0, 0, 0
        for d in dfs:
            b = benign_mask(d)
            p_b = lambda x, b=b: np.asarray(pa(x)) & b
            sizes += bursts(d, p_b)
            mins += (d["wall_time"].max() - d["wall_time"].min()) / 60
            alarms += int(p_b(d).sum()); n += int(b.sum())
        print(f"     {name:<7} {mins:5.1f} min  {len(sizes):3} bursts ({len(sizes) / mins:.1f}/min), "
              f"median {np.median(sizes) if sizes else 0:.0f} alarms each, FPR {alarms / n:.4f}")
        burst_rows.append({"set": name, "minutes": mins, "bursts": len(sizes),
                           "per_min": len(sizes) / mins, "median_size": float(np.median(sizes)) if sizes else 0,
                           "fpr": alarms / n})

    # 2. Four set-ups, scored on the held-out sessions D4-D6 and the attacks.
    train_b = pd.concat([train0, d1, d2], ignore_index=True)
    svm_b = OneClassSVMDetector(nu=0.05, columns=OCSVM_FEATURE_COLUMNS).fit(train_b)
    thr_b = normal_quantile_threshold(svm_b, val0, TARGET)
    thr_c = max(normal_quantile_threshold(svm_b, v, TARGET) for v in (val0, d3))
    setups = {"A as reported": predictor(svm_a, thr_a),
              "B more training": predictor(svm_b, thr_b),
              "C + pooled calibration": predictor(svm_b, thr_c),
              "D A + burst filter": predictor(svm_a, thr_a, burst=True)}

    print("\n2) Held-out normal sessions D4-D6 and attack recall")
    print(f"   {'set-up':<24}{'FPR D4-D6':>10}  95% CI            {'base atk':>9}"
          f"{'0.3s replay':>12}{'paced replay':>13}{'harder benign FPR':>19}")
    summary = []
    for name, pred in setups.items():
        a = sum(fpr_on(pred, d)[0] for d in held)
        n = sum(len(d) for d in held)
        lo, hi = wilson(a, n)
        tp_b, n_b = map(sum, zip(*(counts(pred, t, attack_mask(t)) for t in base_tests)))
        tp_h, n_h = map(sum, zip(*(counts(pred, t, attack_mask(t, "replay")) for t in harder_fast)))
        tp_p, n_p = map(sum, zip(*(counts(pred, t, attack_mask(t, "replay")) for t in harder_paced)))
        fa_h, n_hb = map(sum, zip(*(counts(pred, t, benign_mask(t)) for t in harder_all)))
        print(f"   {name:<24}{a / n:>10.4f}  [{lo:.4f}, {hi:.4f}]  {tp_b:>4}/{n_b:<4}"
              f"{tp_h:>6}/{n_h:<5}{tp_p:>7}/{n_p:<5}{fa_h / n_hb:>14.4f}")
        summary.append({"setup": name, "fpr_heldout": a / n,
                        "fpr_lo": lo, "fpr_hi": hi, "alerts_heldout": a, "n_heldout": n,
                        "base_recall": ratio(tp_b, n_b), "base_tp": tp_b, "base_n": n_b,
                        "harder_recall": ratio(tp_h, n_h), "harder_tp": tp_h, "harder_n": n_h,
                        "paced_recall": ratio(tp_p, n_p),
                        "harder_benign_fpr": fa_h / n_hb, "harder_benign_alarms": fa_h,
                        "harder_benign_n": n_hb})

    with open(DRIFT / "drift_sessions.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    with open(DRIFT / "drift_bursts.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(burst_rows[0])); w.writeheader(); w.writerows(burst_rows)
    with open(DRIFT / "drift_summary.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary[0])); w.writeheader(); w.writerows(summary)
    print(f"\nresults -> {DRIFT / 'drift_sessions.csv'}, {DRIFT / 'drift_summary.csv'}")


if __name__ == "__main__":
    main()
