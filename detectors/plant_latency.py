"""
Detection latency of the one-class SVM on the GRFICSv2 plant, measured offline
from the saved attack captures (no VM needed). The testbed latency is already
reported by detectors/multi_run.py (latency_replay_s / latency_injection_s) and
the CIC latency by detectors/cic_eval.py; this fills the plant, so the research
question's latency dimension is answered on all three evaluations.

Latency per attack class = seconds from the first request of an attack burst to
the first request of that burst the detector flags (the same definition as
evaluate.detection_latency and cic_eval.burst_latency), median over the ten
base attack sessions. Also prints the per-request processing cost.

Usage:
    python detectors/plant_latency.py
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detectors"))
from features import OCSVM_FEATURE_COLUMNS, load_requests     # noqa: E402
from grfics_eval import label as label_base                   # noqa: E402
from ml_anomaly import normal_quantile_threshold              # noqa: E402
from ocsvm import OneClassSVMDetector                          # noqa: E402

DATA = ROOT / "data" / "grfics"


def main() -> None:
    train = load_requests(str(DATA / "normal_train.csv"))
    val = load_requests(str(DATA / "harder" / "normal_val.csv"))
    svm = OneClassSVMDetector(nu=0.05, columns=OCSVM_FEATURE_COLUMNS).fit(train)
    thr = normal_quantile_threshold(svm, val, 0.005)

    sessions = sorted(DATA.glob("attack_test[0-9]*.csv"),
                      key=lambda p: int(p.stem.removeprefix("attack_test")))
    lat = {"replay": [], "injection": []}
    cost_ms, cost_n = 0.0, 0
    for f in sessions:
        df = label_base(load_requests(str(f)))
        t0 = time.perf_counter()
        scores = svm.score(df)
        cost_ms += 1000 * (time.perf_counter() - t0)
        cost_n += len(df)
        flag = scores >= thr
        for c in lat:
            m = (df["is_attack"] == 1) & (df["label"] == c)
            idx = np.flatnonzero(m.to_numpy())
            if len(idx) == 0:
                continue
            t = df["wall_time"].to_numpy()
            hit = idx[flag[idx]]
            if len(hit):
                lat[c].append(t[hit[0]] - t[idx[0]])        # one burst per session

    print(f"GRFICSv2 plant, one-class SVM over {len(sessions)} attack sessions "
          f"(threshold {thr:.3f})")
    for c, xs in lat.items():
        if xs:
            print(f"  detection latency {c:<10} median {np.median(xs):.3f} s "
                  f"(n={len(xs)} sessions, max {max(xs):.3f} s)")
        else:
            print(f"  detection latency {c:<10} not detected in any session")
    print(f"  processing cost: {cost_ms / max(cost_n, 1):.4f} ms/request "
          f"({len(svm.model.support_)} support vectors)")


if __name__ == "__main__":
    main()
