"""
Headline results with session-level confidence intervals (Week 15).

Instructor feedback on A7: the statistics did not account for dependence among
requests within one session. Every headline rate below is therefore given
twice: the request-level Wilson interval used so far (treats every request as
independent) and a session-level cluster-bootstrap interval
(detectors/session_stats.py: resample whole sessions). The session-level one
is the one the final report uses.

Settings (each row = one detector on one set of independent sessions):
  testbed-official   10 runs, same attack sequence, best-F1 threshold set on the
                     tuning session. PRELIMINARY: detector design choices were
                     made after looking at these runs (A6 feedback).
  testbed-varied     10 runs, randomized attacks (--vary), label-free threshold.
  testbed-harder     10 sessions per origin, txid-fresh replay + mimic injection.
  plant-W9-12        GRFICSv2, 10 original-attack sessions (+ tuning session not scored).
  plant-W13-fresh    GRFICSv2, the pre-registered fresh sessions (Week 13):
                     original attacks O, 0.3 s replay H, paced replay P, and
                     attack-free sessions F for the false-positive rate.
Labels for every plant setting come from detectors/plant_labels.py (attacker-side
record, no source IP).

    python detectors/session_level_ci.py        -> data/session_level_ci.csv
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detectors"))

from multi_run import wilson                                       # noqa: E402
from session_stats import session_bootstrap                        # noqa: E402

DATA = ROOT / "data"
rows: list[dict] = []


def add(setting: str, detector: str, metric: str, k, n, note: str = "") -> None:
    k, n = np.asarray(k, int), np.asarray(n, int)
    rate, slo, shi, s = session_bootstrap(k, n)
    wlo, whi = wilson(int(k.sum()), int(n.sum()))
    rows.append({"setting": setting, "detector": detector, "metric": metric,
                 "k": int(k.sum()), "n": int(n.sum()), "sessions": s, "rate": rate,
                 "request_wilson_lo": wlo, "request_wilson_hi": whi,
                 "session_boot_lo": slo, "session_boot_hi": shi,
                 "sessions_with_event": int((k > 0).sum()),
                 # every session gave the same rate: the bootstrap collapses to a point,
                 # which means the sessions repeated one scenario, not that the rate is exact
                 "all_sessions_same": bool(len(set(np.round(k[n > 0] / n[n > 0], 12))) == 1),
                 # one-sided 95 % bound on P(a new session has >= 1 event) when no session had one
                 "p_session_with_event_upper": (1 - 0.05 ** (1 / s)) if int(k.sum()) == 0 else np.nan,
                 # same, for "a new session misses at least one attack" when none did
                 "p_session_with_miss_upper": (1 - 0.05 ** (1 / s)) if int(k.sum()) == int(n.sum()) else np.nan,
                 "note": note})


def testbed() -> None:
    off = pd.read_csv(DATA / "multi_run_results.csv")
    for det, g in off.groupby("detector", sort=False):
        add("testbed-official", det, "recall", g["TP"], g["TP"] + g["FN"], "preliminary")
        add("testbed-official", det, "fpr", g["FP"], g["FP"] + g["TN"], "preliminary")
    var = pd.read_csv(DATA / "varied" / "generalization_varied_results.csv")
    var = var[var["threshold"].isin(["none", "label-free"])]
    for (det, thr), g in var.groupby(["detector", "threshold"], sort=False):
        add("testbed-varied", f"{det} ({thr})", "recall", g["TP"], g["TP"] + g["FN"])
        add("testbed-varied", f"{det} ({thr})", "fpr", g["FP"], g["FP"] + g["TN"])
    hard = pd.read_csv(DATA / "harder" / "harder_results.csv")
    for (origin, cfg), g in hard.groupby(["origin", "config"], sort=False):
        tp = g["tp_replay"] + g["tp_injection"]
        add(f"testbed-harder-{origin}", cfg, "recall", tp, g["n_replay"] + g["n_injection"])
        add(f"testbed-harder-{origin}", cfg, "fpr", g["FP"], g["FP"] + g["TN"])


def plant_w9_12() -> None:
    from grfics_eval import DATA as GD, label, load_grfics, rule_based_plant
    from ocsvm import OneClassSVMDetector
    train = load_grfics(str(GD / "normal_train.csv"))
    tune = label(load_grfics(str(GD / "attack_tune.csv")))
    svm = OneClassSVMDetector(nu=0.05).fit(train).calibrate(tune)
    files = sorted(GD.glob("attack_test[0-9]*.csv"), key=lambda p: int(p.stem.removeprefix("attack_test")))
    tests = [label(load_grfics(str(f))) for f in files]
    for name, fn in (("rule-based (plant map)", rule_based_plant), ("ocsvm", svm.predict)):
        tp, na, fp, nb = [], [], [], []
        for t in tests:
            m = t["scored"].to_numpy()
            y, p = t["is_attack"].to_numpy()[m], np.asarray(fn(t))[m]
            tp.append(int(((p == 1) & (y == 1)).sum())); na.append(int((y == 1).sum()))
            fp.append(int(((p == 1) & (y == 0)).sum())); nb.append(int((y == 0).sum()))
        add("plant-W9-12", name, "recall", tp, na, "threshold best-F1 on tuning session")
        add("plant-W9-12", name, "fpr", fp, nb, "benign requests inside attack sessions")


def plant_w13() -> None:
    import grfics_week13 as w
    svm, thr = w.detector()
    sc = w.Scorer(svm, thr)
    F = [w._load(p.with_suffix(".csv")) for p in sorted(w.W13.glob("normal_*.pcap"))]
    for cfg, nm in (("raw", "ocsvm (label-free)"), ("filter", "ocsvm + burst filter")):
        k = [int(sc.alarms(df)[cfg].sum()) for df in F]
        add("plant-W13-fresh", nm, "fpr", k, [len(df) for df in F], "6 attack-free sessions (F)")
    for tag, pattern, loader in (("O original", "attack_[0-9]*.csv", lambda f: w.label_base(w._load(f))),
                                 ("H 0.3 s replay+inj", "harder_[0-9]*.csv", w._load_h),
                                 ("P paced replay+inj", "paced_[0-9]*.csv", w._load_h)):
        ss = w.sessions(pattern, loader)
        for cfg, nm in (("raw", "ocsvm (label-free)"), ("filter", "ocsvm + burst filter")):
            k, n = [], []
            for _, df in ss:
                a = sc.alarms(df)[cfg]; m = w.attack_rows(df)
                k.append(int(a[m].sum())); n.append(int(m.sum()))
            add(f"plant-W13-{tag.split()[0]}", nm, "recall", k, n, tag)


FPR_BLOCK_S = 300.0       # CIC benign capture is one recording: cluster into 5-min blocks


def cic() -> None:
    """CIC Modbus 2023 is one long capture, not sessions. The closest unit is an
    attack EPISODE: requests of one class split wherever they are more than
    BURST_GAP_S apart (the same bursts the latency measure uses). The held-out
    benign capture is split into 5-minute blocks. Needs the flags written by
    detectors/cic_eval.py (data/cic/attack_labeled.csv, data/cic/fpr_flags.csv)."""
    from cic_eval import BURST_GAP_S
    lab_csv, fpr_csv = DATA / "cic" / "attack_labeled.csv", DATA / "cic" / "fpr_flags.csv"
    if not (lab_csv.exists() and fpr_csv.exists()):
        print("(CIC skipped: run detectors/cic_eval.py first)")
        return
    a = pd.read_csv(lab_csv, usecols=["wall_time", "label", "is_attack", "svm_flag"])
    a = a[(a["is_attack"] == 1) & a["svm_flag"].notna()]
    for cls in ("replay", "injection", "brute", None):
        g = a if cls is None else a[a["label"] == cls]
        k, n = [], []
        for c2, gc in (g.groupby("label") if cls is None else [(cls, g)]):
            gc = gc.sort_values("wall_time")
            ep = np.r_[0, np.cumsum(np.diff(gc["wall_time"].to_numpy()) > BURST_GAP_S)]
            for _, ge in gc.groupby(ep):
                k.append(int(ge["svm_flag"].sum())); n.append(len(ge))
        add("cic", "ocsvm (label-free)", f"recall {cls or 'all'}", k, n,
            "clusters = attack episodes (gap > 5 s)")
    f = pd.read_csv(fpr_csv)
    blk = ((f["wall_time"] - f["wall_time"].min()) // FPR_BLOCK_S).astype(int)
    gb = f.groupby(blk)["svm_flag"]
    add("cic", "ocsvm (label-free)", "fpr", gb.sum(), gb.size(),
        "held-out benign capture; clusters = 5-min blocks")


def show_table(out: pd.DataFrame, pattern: str | None = None) -> None:
    """Compact view: one row per detector/setting/metric, rates in %."""
    t = out if pattern is None else out[out["setting"].str.contains(pattern, regex=True)]
    pct = lambda v: f"{100 * v:.2f}"
    lines = [f"{'setting':<24}{'detector':<24}{'metric':<17}{'k/n':>14}{'sess':>5}{'rate %':>8}"
             f"{'request-level CI':>17}{'session-level CI':>18}"]
    for r in t.itertuples(index=False):
        same = "  same in all" if r.all_sessions_same else ""
        lines.append(f"{r.setting:<24}{r.detector[:23]:<24}{r.metric:<17}{f'{r.k}/{r.n}':>14}{r.sessions:>5}"
                     f"{pct(r.rate):>8}{f'[{pct(r.request_wilson_lo)}, {pct(r.request_wilson_hi)}]':>17}"
                     f"{f'[{pct(r.session_boot_lo)}, {pct(r.session_boot_hi)}]':>18}{same}")
    print(chr(10).join(lines))


def main() -> None:
    """python detectors/session_level_ci.py [--saved] [--show REGEX]
    --saved: re-show data/session_level_ci.csv without recomputing.
    --show:  only settings matching REGEX (e.g. 'cic|W13')."""
    pattern = sys.argv[sys.argv.index("--show") + 1] if "--show" in sys.argv else None
    if "--saved" in sys.argv:
        out = pd.read_csv(DATA / "session_level_ci.csv")
    else:
        testbed()
        plant_w9_12()
        plant_w13()
        cic()
        out = pd.DataFrame(rows)
        out.to_csv(DATA / "session_level_ci.csv", index=False)
    show_table(out, pattern)
    print()
    print("'same in all': every session gave the same result, so the session-level interval is a")
    print("point. On the testbed-official and plant sets that is because the sessions repeat one")
    print("scenario; on the varied set it means no session had an event (or a miss). For 0 or n of n")
    print("the 95 % bound on P(a new session has an event / a miss) is 1 - 0.05^(1/S): 26 % for S = 10.")
    print(f"-> {DATA / 'session_level_ci.csv'}")


if __name__ == "__main__":
    main()
