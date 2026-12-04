"""
Week 13: an untouched test of the plant burst filter (EVALUATION_PROTOCOL.md
section 10, pre-registered before any of these sessions were captured).

In Week 12 the false alarms of the one-class SVM on the GRFICSv2 plant turned
out to be bursts caused by pauses in the PLC's polling cycle, and a label-free
burst filter (grfics_drift.burst_filter: drop an alarm when the same source has
alarmed on >= 4 distinct devices within 1 s) removed them. The filter's settings
were chosen after seeing those bursts, so that result was post-hoc. This script
scores ONLY fresh recordings (data/grfics/week13/), with nothing re-tuned:

  detector  set-up A of Week 12: one-class SVM, nu 0.05, trained on
            normal_train.csv, 0.5 % label-free threshold from harder/normal_val.csv
  filter    1 s window, 4 devices, same source (unchanged)

Sessions (captured by tools/grfics_week13_capture.sh):
  F  normal_01-06     attack-free, 3 min each
  O  attack_01-10     the original attacks (tools/grfics_attack.py)
  H  harder_01-10     0.3 s txid replay + mimic injection (manifest-labelled)
  P  paced_01-10      PLC-paced replay + mimic injection (manifest-labelled)
  W  wide_01-10       an extreme write to all six IO devices inside 1 s, 5x
  L  load_cpu_1-3 / load_traffic_1-3   attack-free, with load or harmless
                      traffic from the sensor (do bursts depend on either?)

Beyond the pre-registered filter it also scores one POST-HOC variant, designed
after seeing the W result: the filter applies only to alarms from KNOWN senders
(the PLC and the HMI); an alarm from an unknown source is never filtered.

Usage:
    python detectors/grfics_week13.py --convert   # pcaps -> csv first
    python detectors/grfics_week13.py
"""

from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluate import ratio                                         # noqa: E402
from features import OCSVM_FEATURE_COLUMNS, load_requests          # noqa: E402
from grfics_drift import burst_filter, bursts                      # noqa: E402
from grfics_eval import ATTACKER_IP, label as label_base           # noqa: E402
from grfics_harder_eval import SPOOF_IP, label_session, spoof_src_ip  # noqa: E402
from ml_anomaly import normal_quantile_threshold                   # noqa: E402
from multi_run import wilson                                       # noqa: E402
from ocsvm import OneClassSVMDetector                              # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "grfics"
W13 = DATA / "week13"
TARGET = 0.005
KNOWN_SENDERS = {SPOOF_IP, "192.168.90.5"}      # the PLC and the HMI (ScadaBR)


def convert() -> None:
    for pcap in sorted(W13.glob("*.pcap")):
        subprocess.run([sys.executable, str(ROOT / "tools" / "pcap_to_csv.py"),
                        str(pcap), str(pcap.with_suffix(".csv"))],
                       check=True, capture_output=True)
        print(f"converted {pcap.name}")


def burst_filter_known(df: pd.DataFrame, pred, known=KNOWN_SENDERS) -> np.ndarray:
    """Post-hoc variant: apply the burst filter only to alarms whose source is a
    known sender. Alarms from any other source are kept as they are."""
    pred = np.asarray(pred, dtype=bool)
    from_known = df["src_ip"].astype(str).isin(known).to_numpy()
    filtered = burst_filter(df, pred & from_known)
    return (pred & ~from_known) | filtered


def label_wide(df: pd.DataFrame, manifest: Path) -> pd.DataFrame:
    """Final wide-attack labels (Week 15): from the script's manifest by exact
    bytes and send time, without the source IP (detectors/plant_labels.py)."""
    from plant_labels import label_from_manifest
    return label_from_manifest(df, manifest)


def label_wide_by_ip(df: pd.DataFrame) -> pd.DataFrame:
    """The original Week 13 labels: every frame from the sensor is an attack.
    Kept for the comparison only (A6 feedback)."""
    df = df.copy()
    is_atk = df["src_ip"] == ATTACKER_IP
    df["label"] = np.where(is_atk, "wide", "benign")
    df["is_attack"] = is_atk.astype(int)
    df["scored"] = True
    return df


def detector():
    train = load_requests(str(DATA / "normal_train.csv"))
    val = load_requests(str(DATA / "harder" / "normal_val.csv"))
    svm = OneClassSVMDetector(nu=0.05, columns=OCSVM_FEATURE_COLUMNS).fit(train)
    return svm, normal_quantile_threshold(svm, val, TARGET)


class Scorer:
    """The three alarm sets of one session: raw, burst-filtered, known-sender filtered."""

    def __init__(self, svm, thr):
        self.svm, self.thr = svm, thr

    def alarms(self, df: pd.DataFrame) -> dict[str, np.ndarray]:
        raw = np.asarray(self.svm.score(df) >= self.thr, dtype=bool)
        return {"raw": raw,
                "filter": burst_filter(df, raw),
                "known": burst_filter_known(df, raw)}


def sessions(pattern: str, loader=load_requests) -> list[tuple[str, pd.DataFrame]]:
    return [(f.stem, loader(f)) for f in sorted(W13.glob(pattern))]


MAX_GAP_S = 5.0


def trim_at_gap(df: pd.DataFrame, gap: float = MAX_GAP_S) -> pd.DataFrame:
    """Cut a session at its first silence longer than `gap` seconds. The PLC
    polls every ~50 ms, so a multi-second silence means the capture stalled (the
    sensor VM did once, for 435 s, in load_cpu_3), not that the plant paused; the
    first requests after it would carry a huge inter-arrival time and raise a
    false burst on every device. Everything before the gap is kept."""
    t = df["wall_time"].to_numpy()
    jumps = np.flatnonzero(np.diff(t) > gap)
    return df.iloc[: jumps[0] + 1].copy() if len(jumps) else df


def _load(f):
    return trim_at_gap(load_requests(str(f)))


def _load_h(f):
    return label_session(f)


def benign_rows(df: pd.DataFrame) -> np.ndarray:
    if "is_attack" in df.columns:
        return (df["scored"] & (df["is_attack"] == 0)).to_numpy()
    return (df["src_ip"] != ATTACKER_IP).to_numpy()


def attack_rows(df: pd.DataFrame, label=None) -> np.ndarray:
    m = df["scored"] & (df["is_attack"] == 1)
    if label is not None:
        m &= df["label"] == label
    return m.to_numpy()


def pooled(counts: list[tuple[int, int]]) -> tuple[int, int]:
    return sum(a for a, _ in counts), sum(n for _, n in counts)


def show_rate(tag: str, k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{tag} {k}/{n} = {ratio(k, n):.4f} [{lo:.4f}, {hi:.4f}]"


def main() -> None:
    if "--convert" in sys.argv:
        convert()
    svm, thr = detector()
    sc = Scorer(svm, thr)
    out: list[dict] = []
    print(f"detector: set-up A (threshold {thr:.4f}); filter: 1 s, 4 devices (unchanged)\n")

    # ---- F: fresh attack-free sessions ----------------------------------------
    F = [(p.stem, _load(p.with_suffix(".csv"))) for p in sorted(W13.glob("normal_*.pcap"))]
    print(f"1) F: {len(F)} fresh attack-free sessions")
    print(f"   {'session':<11}{'requests':>9}{'raw':>6}{'filtered':>9}{'bursts/min':>12}")
    tot = {"raw": [], "filter": [], "known": []}
    minutes = nb = 0
    for name, df in F:
        a = sc.alarms(df)
        n = len(df)
        mins = (df["wall_time"].max() - df["wall_time"].min()) / 60
        b = bursts(df, lambda x, a=a["raw"]: a)
        minutes += mins; nb += len(b)
        for k in tot:
            tot[k].append((int(a[k].sum()), n))
        print(f"   {name:<11}{n:>9}{int(a['raw'].sum()):>6}{int(a['filter'].sum()):>9}"
              f"{len(b) / mins:>12.1f}")
    for k, label in (("raw", "unfiltered"), ("filter", "burst filter"), ("known", "known-sender filter (post-hoc)")):
        kk, nn = pooled(tot[k])
        print("   pooled " + show_rate(f"{label:<31}", kk, nn))
        out.append({"set": "F", "config": k, "alarms": kk, "n": nn, "rate": ratio(kk, nn)})
    print(f"   bursts: {nb} in {minutes:.1f} min = {nb / minutes:.1f}/min (Week 12 D1-D6: 1.2/min)")
    p1 = ratio(*pooled(tot["filter"])) <= 0.0005
    print(f"   PREDICTION 1 (filtered pooled FPR <= 0.05 %): {'HOLDS' if p1 else 'FAILS'}")

    # ---- O / H / P: fresh attacks, filter must not cost recall ------------------
    print("\n2) Recall with and without the filter on fresh attack sessions")
    print(f"   {'set':<22}{'attacks':>8}{'raw':>9}{'filter':>9}{'known':>9}   benign FPR raw / filter")
    p2_ok = True
    atk_dfs: list[tuple[str, pd.DataFrame]] = []        # kept for the burst-rate comparison in 4)
    for tag, pattern, loader, labels in (
            ("O original", "attack_[0-9]*.csv", lambda f: label_base(_load(f)), (None,)),
            ("H 0.3 s replay+inj", "harder_[0-9]*.csv", _load_h, ("replay", "injection")),
            ("P paced replay+inj", "paced_[0-9]*.csv", _load_h, ("replay", "injection"))):
        ss = sessions(pattern, loader)
        if not ss:
            print(f"   {tag}: no sessions found"); continue
        atk_dfs += ss
        for lab in labels:
            tp = {"raw": 0, "filter": 0, "known": 0}; n = 0
            for _, df in ss:
                a = sc.alarms(df); m = attack_rows(df, lab); n += int(m.sum())
                for k in tp:
                    tp[k] += int(a[k][m].sum())
            name = tag if lab is None else f"{tag.split()[0]} {lab}"
            fb = {"raw": 0, "filter": 0}; nb_ = 0
            if lab in (None, "replay"):                       # benign counted once per set
                for _, df in ss:
                    a = sc.alarms(df); b = benign_rows(df); nb_ += int(b.sum())
                    for k in fb:
                        fb[k] += int(a[k][b].sum())
            fprs = (f"{fb['raw'] / nb_:.4f} / {fb['filter'] / nb_:.4f}" if nb_ else "")
            print(f"   {name:<22}{n:>8}{tp['raw']:>6}/{n:<3}{tp['filter']:>6}/{n:<3}{tp['known']:>6}/{n:<3}   {fprs}")
            out.append({"set": tag, "label": lab or "all", "attacks": n, "tp_raw": tp["raw"],
                        "tp_filter": tp["filter"], "tp_known": tp["known"],
                        "benign_fpr_raw": fb["raw"] / nb_ if nb_ else "",
                        "benign_fpr_filter": fb["filter"] / nb_ if nb_ else ""})
            if abs(tp["raw"] - tp["filter"]) > 1:
                p2_ok = False
    print(f"   PREDICTION 2 (filter changes recall by <= 1 request per set): {'HOLDS' if p2_ok else 'FAILS'}")

    # ---- W: the wide attack, the filter's blind spot --------------------------------
    W = sessions("wide_[0-9]*.csv", lambda f: label_wide(_load(f), f.with_suffix(".json")))
    print(f"\n3) W: wide attack, {len(W)} sessions")
    if W:
        header = f"   {'sender seen as':<26}{'attacks':>8}{'raw':>9}{'filter':>9}{'known-only':>12}"
        print(header)
        for tag, tf in (("sensor address (real)", lambda d: d), (f"PLC address (spoof, modelled)", spoof_src_ip)):
            tp = {"raw": 0, "filter": 0, "known": 0}; n = 0
            for _, df in W:
                df2 = tf(df); a = sc.alarms(df2); m = attack_rows(df2); n += int(m.sum())
                for k in tp:
                    tp[k] += int(a[k][m].sum())
            print(f"   {tag:<26}{n:>8}{tp['raw']:>6}/{n:<3}{tp['filter']:>6}/{n:<3}{tp['known']:>8}/{n:<3}")
            out.append({"set": "W", "label": tag, "attacks": n, "tp_raw": tp["raw"],
                        "tp_filter": tp["filter"], "tp_known": tp["known"]})
        r = [o for o in out if o["set"] == "W"][0]
        hides = r["tp_filter"] < 0.5 * r["tp_raw"]
        print(f"   PREDICTION 3 (filter hides the wide attack): {'HOLDS' if hides else 'FAILS'}")

    # ---- L: do bursts depend on load or sensor traffic? ------------------------------------
    print("\n4) L: burst rate by condition (plant traffic only, attack-free)")
    print(f"   {'condition':<18}{'sessions':>9}{'minutes':>9}{'bursts':>8}{'per min':>9}{'raw FPR':>9}{'filtered':>9}")
    conds = {"idle (F)": F,
             "sensor CPU load": sessions("load_cpu_*.csv", lambda f: _load(f)),
             "sensor traffic": sessions("load_traffic_*.csv", lambda f: _load(f)),
             "attack recordings": atk_dfs + W}      # O, H, P and W; plant rows only
    for cname, ss in conds.items():
        if not ss:
            continue
        mins = nbur = ak = af = nn = 0
        for _, df in ss:
            plant = (df["src_ip"] != ATTACKER_IP).to_numpy()
            a = sc.alarms(df)
            raw = a["raw"] & plant
            sub = df[plant]
            mins += (sub["wall_time"].max() - sub["wall_time"].min()) / 60
            nbur += len(bursts(df, lambda x, r=raw: r))
            ak += int(raw.sum()); af += int((a["filter"] & plant).sum()); nn += int(plant.sum())
        print(f"   {cname:<18}{len(ss):>9}{mins:>9.1f}{nbur:>8}{nbur / mins:>9.1f}{ak / nn:>9.4f}{af / nn:>9.4f}")
        out.append({"set": "L", "condition": cname, "sessions": len(ss), "minutes": mins,
                    "bursts": nbur, "per_min": nbur / mins, "raw_fpr": ak / nn, "filtered_fpr": af / nn})

    keys = sorted({k for o in out for k in o})
    with open(W13 / "week13_results.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys); w.writeheader(); w.writerows(out)
    print(f"\nresults -> {W13 / 'week13_results.csv'}")


if __name__ == "__main__":
    main()
