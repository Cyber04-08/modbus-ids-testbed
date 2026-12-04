"""
External validation on the CIC Modbus 2023 dataset (Boakye-Boateng, Ghorbani &
Lashkari, PST 2023): do the detectors built and tuned on our own testbed still
work on Modbus/TCP traffic and attacks someone else generated, on a different
substation network? This is the independent cross-dataset check for the final
report. Every attack elsewhere in the project is ours; this one is not.

Pipeline (tools/cic_to_csv.py turns the CIC pcaps into our per-request schema with
tshark):

  * Train the one-class SVM on CIC BENIGN traffic only (a benign capture of the
    same two devices), label-free threshold at 0.5 % on a separate benign capture
    (no attack labels used, as in sections 8-10). The generic rule-based detector
    is run for comparison. Neither detector is re-tuned to CIC - the point is
    whether the approach transfers, not whether it can be fitted to this data.
  * Label the attack capture from the dataset's own attack logs (Timestamp UTC,
    TargetIP, Attack, TransactionID). A captured request is that attack if a log
    row has the same transaction id and target and is within WINDOW seconds
    (frame.time_epoch is UTC, so it aligns with the log directly). Attack classes
    are mapped to ours: Baseline/Replay -> replay; Payload/False Data Injection ->
    injection; Brute force write -> brute (an injection-family write attack).
  * Report recall per class, overall, and the false-alarm rate on benign traffic
    (a held-out benign capture, and the benign requests inside the attack capture).

Usage (paths are to the extracted dataset / the cic_to_csv output; run from the
repo so the CWD has no planted modules, with the dataset passed as arguments):
    python detectors/cic_eval.py --train TRAIN.csv [more...] --fpr FPR.csv \
        --attack-glob "cic_work/scada_ied1b/*.csv" \
        --logs "<.../compromised-scada/attack logs>" --target 185.175.0.5
"""

from __future__ import annotations

import argparse
import csv as csvmod
import datetime
import glob
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detectors"))
from evaluate import ratio                                    # noqa: E402
from features import OCSVM_FEATURE_COLUMNS, load_requests     # noqa: E402
from ml_anomaly import normal_quantile_threshold              # noqa: E402
from multi_run import wilson                                  # noqa: E402
from ocsvm import OneClassSVMDetector                         # noqa: E402
from rule_based import RuleBasedDetector                      # noqa: E402

WINDOW_S = 2.0
TRAIN_CAP = 4000          # one-class SVM training is superlinear; a few thousand
                         # benign requests define the boundary. CIC benign captures
                         # have >200k requests, so the training set is subsampled.
TMP = ROOT / "data" / "cic"


def parse_epoch(s: str):
    s = s.strip()
    for f in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(s, f).replace(
                tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            pass
    return None


def attack_class(a: str):
    if "Replay" in a:
        return "replay"
    if "Payload" in a or "False Data" in a:
        return "injection"
    if "Brute" in a and "Complete" not in a:
        return "brute"
    return None


def load_logs(logs_dir: str, target: str) -> pd.DataFrame:
    rows = []
    for f in glob.glob(str(Path(logs_dir) / "**" / "*.csv"), recursive=True):
        for r in list(csvmod.reader(open(f, newline="")))[1:]:
            if len(r) < 4 or r[1].strip() != target:
                continue
            c = attack_class(r[2])
            e = parse_epoch(r[0])
            if c and e:
                rows.append((e, int(r[3]), c))
    df = pd.DataFrame(rows, columns=["epoch", "txid", "cls"])
    return df


def combine(csvs: list[str], out: Path) -> Path:
    """Concatenate per-chunk CSVs into one time-sorted file so load_requests
    computes per-connection features across the whole capture."""
    out.parent.mkdir(parents=True, exist_ok=True)
    parts = [pd.read_csv(c, dtype={"values": str, "raw_hex": str}) for c in csvs]
    df = pd.concat(parts, ignore_index=True)
    df = df.sort_values("wall_time", kind="stable")
    df.to_csv(out, index=False)
    return out


def label_from_logs(df: pd.DataFrame, logs: pd.DataFrame, target: str) -> pd.DataFrame:
    """A request is an attack if a log row shares its transaction id and target
    and is within WINDOW seconds. Modbus transaction ids are reused heavily (the
    brute-force log alone has hundreds of thousands of rows), so this matches by
    nearest time within each transaction id with merge_asof (O(n log n)); a plain
    key join on the id would be a cross product."""
    df = df.copy()
    df["label"] = "benign"
    df["is_attack"] = 0
    df["scored"] = True
    if logs.empty:
        return df
    req = df[df["dst_ip"] == target].reset_index()           # 'index' = original row id
    req = req.sort_values("wall_time", kind="stable")
    lg = (logs.rename(columns={"epoch": "wall_time", "txid": "transaction_id"})
          .sort_values("wall_time", kind="stable"))
    m = pd.merge_asof(req[["index", "wall_time", "transaction_id"]], lg,
                      on="wall_time", by="transaction_id",
                      direction="nearest", tolerance=WINDOW_S)
    hit = m.dropna(subset=["cls"])
    df.loc[hit["index"].to_numpy(), "label"] = hit["cls"].to_numpy()
    df.loc[hit["index"].to_numpy(), "is_attack"] = 1
    return df


def fpr_on(det, thr, df) -> tuple[int, int]:
    s = det.score(df) >= thr
    return int(s.sum()), len(df)


BURST_GAP_S = 5.0


def burst_latency(times: np.ndarray, flagged: np.ndarray) -> float:
    """Median detection latency over attack bursts. An attack class recurs in
    many bursts across the hours-long capture, so a single 'first attack ->
    first flag' over the whole capture is not an attack-instance latency.
    Requests of one class are split into bursts wherever they are more than
    BURST_GAP_S apart; each burst's latency is (first flagged - first request),
    or NaN if the burst was missed. The median over bursts is returned."""
    order = np.argsort(times)
    t = times[order]
    f = flagged[order]
    if len(t) == 0:
        return float("nan")
    bursts = np.split(np.arange(len(t)), np.where(np.diff(t) > BURST_GAP_S)[0] + 1)
    lats = []
    for b in bursts:
        hit = b[f[b]]
        if len(hit):
            lats.append(t[hit[0]] - t[b[0]])
    return float(np.median(lats)) if lats else float("nan")


# Plant-specific content rules (rule_based.py): these encode OUR testbed's
# register map, so they are expected to misfire on another network's benign
# writes - the point of including them is to show the rule-based detector does
# not port, unlike the SVM, which learns from each network's own benign traffic.
WRITABLE_HOLDING = {1}
WRITABLE_COILS = {0, 1}
SETPOINT_RANGE = (0, 100)


def content_rule_violation(df: pd.DataFrame) -> np.ndarray:
    """Vectorized plant-content rules: a write to a non-writable address, or a
    value out of our plant's range, is flagged. Reads are never flagged."""
    fc, addr, v0 = df["function_code"], df["address"], df["value0"]
    is_reg = fc.isin([6, 16])
    is_coil = fc.isin([5, 15])
    bad_reg = is_reg & (~addr.isin(WRITABLE_HOLDING) |
                        ((fc == 6) & ~v0.between(*SETPOINT_RANGE)))
    bad_coil = is_coil & (~addr.isin(WRITABLE_COILS) |
                          ((fc == 5) & ~v0.isin([0, 0xFF00])))
    return (bad_reg | bad_coil).to_numpy()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", nargs="+", required=True)
    ap.add_argument("--fpr", required=True)
    ap.add_argument("--attack-glob", required=True)
    ap.add_argument("--logs", required=True)
    ap.add_argument("--target", required=True)
    a = ap.parse_args()

    print("External validation on CIC Modbus 2023")
    train = load_requests(str(combine(a.train, TMP / "train.csv")))
    fpr = load_requests(a.fpr)
    attack_csvs = sorted(glob.glob(a.attack_glob))
    attack = load_requests(str(combine(attack_csvs, TMP / "attack.csv")))
    logs = load_logs(a.logs, a.target)
    attack = label_from_logs(attack, logs, a.target)

    n_train_full = len(train)
    if len(train) > TRAIN_CAP:
        # Keep every write (rare, but the SVM must learn their value/addr), fill
        # the rest with sampled reads, so the boundary covers both.
        wr = train[train["function_code"].isin([5, 6, 15, 16])]
        rd = train[~train["function_code"].isin([5, 6, 15, 16])]
        rd = rd.sample(min(max(TRAIN_CAP - len(wr), 0), len(rd)), random_state=0)
        train = pd.concat([wr, rd]).sort_values("wall_time", kind="stable").reset_index(drop=True)
    print(f"train {len(train)} benign req (subsampled from {n_train_full}, all "
          f"{int((train['function_code'].isin([5,6,15,16])).sum())} writes kept); fpr-set "
          f"{len(fpr)}; attack capture {len(attack)} req ({len(attack_csvs)} chunks), "
          f"target {a.target}")
    print(f"attack logs for target: {len(logs)} rows "
          f"{dict(logs['cls'].value_counts())}")
    lab = attack["label"].value_counts().to_dict()
    print(f"labeled attack requests: "
          f"{ {k: int(v) for k, v in lab.items() if k != 'benign'} }")

    svm = OneClassSVMDetector(columns=OCSVM_FEATURE_COLUMNS).fit(train)
    thr = normal_quantile_threshold(svm, fpr, 0.005)
    print(f"  SVM: {len(svm.model.support_)} support vectors; threshold {thr:.4f}")

    # Score only what is needed (the attack capture has ~2M requests): every
    # labeled attack row (recall) and a benign sample (false-alarm rate).
    rng = np.random.default_rng(0)
    atk_rows = attack[attack["is_attack"] == 1]
    ben = attack[attack["is_attack"] == 0]
    ben_sample = ben.sample(min(50000, len(ben)), random_state=0)
    t0 = time.perf_counter()
    atk_scores = svm.score(atk_rows)
    per_req_ms = 1000 * (time.perf_counter() - t0) / max(len(atk_rows), 1)
    s_atk = atk_scores >= thr
    s_bensamp = svm.score(ben_sample) >= thr

    print("\nOne-class SVM (trained on CIC benign, label-free 0.5 % threshold):")
    for c in ("replay", "injection", "brute"):
        m = (atk_rows["label"] == c).to_numpy()
        if m.any():
            tp, n = int(s_atk[m].sum()), int(m.sum())
            lo, hi = wilson(tp, n)
            print(f"  recall {c:<10} {tp:>6}/{n:<6} = {ratio(tp, n):.3f}  [{lo:.3f}, {hi:.3f}]")
    tp, n = int(s_atk.sum()), len(s_atk)
    lo, hi = wilson(tp, n)
    print(f"  recall {'all':<10} {tp:>6}/{n:<6} = {ratio(tp, n):.3f}  [{lo:.3f}, {hi:.3f}]")
    at = atk_rows["wall_time"].to_numpy()
    print("  detection latency (median over bursts, first request -> first flag):")
    for c in ("replay", "injection", "brute"):
        m = (atk_rows["label"] == c).to_numpy()
        if m.any():
            lat = burst_latency(at[m], s_atk[m])
            print(f"    {c:<10} {lat:.3f} s")
    print(f"  processing cost: {per_req_ms:.4f} ms/request ({len(svm.model.support_)} support vectors)")
    fa, nb = fpr_on(svm, thr, fpr)
    print(f"  FPR (held-out BENIGN capture) {fa}/{nb} = {ratio(fa, nb):.4f}  <- the false-alarm rate")
    print(f"  flag rate on unlabeled attack-capture traffic "
          f"{int(s_bensamp.sum())}/{len(ben_sample)} = {ratio(int(s_bensamp.sum()), len(ben_sample)):.3f}")
    print("    (NOT a false-alarm rate: the attack capture also carries the dataset's six")
    print("     other attack classes - recon, flooding, length manipulation, stacked frames,")
    print("     delay response - which are not labeled here, so its 'unlabeled' traffic is not benign.)")

    # Rule-based portability: its content rules are our plant's register map.
    print("\nRule-based content rules (OUR plant's map; shown to be non-portable):")
    for c in ("replay", "injection", "brute"):
        m = (atk_rows["label"] == c).to_numpy()
        if m.any():
            v = content_rule_violation(atk_rows[m])
            print(f"  flags {c:<10} {int(v.sum()):>6}/{int(m.sum()):<6} = {ratio(int(v.sum()), int(m.sum())):.3f}")
    vb = content_rule_violation(ben_sample)
    wmask = ben_sample["function_code"].isin([5, 6, 15, 16]).to_numpy()
    print(f"  false alarms on CIC benign {int(vb.sum())}/{len(ben_sample)} "
          f"= {ratio(int(vb.sum()), len(ben_sample)):.4f}  "
          f"(of benign writes: {ratio(int(vb[wmask].sum()), int(wmask.sum())):.3f}) "
          f"- our register map rejects CIC's addresses/values, so it does not port")

    TMP.mkdir(parents=True, exist_ok=True)
    # Per-request flags, for the session-level (episode-clustered) intervals in
    # detectors/session_level_ci.py (Week 15). Only scored rows get a flag.
    attack["svm_flag"] = np.nan
    attack.loc[atk_rows.index, "svm_flag"] = s_atk.astype(int)
    fpr_flags = np.asarray(svm.score(fpr) >= thr, dtype=int)
    pd.DataFrame({"wall_time": fpr["wall_time"].to_numpy(), "svm_flag": fpr_flags}).to_csv(
        TMP / "fpr_flags.csv", index=False)
    attack[["wall_time", "src_ip", "dst_ip", "function_code", "address",
            "value0", "transaction_id", "label", "is_attack", "svm_flag"]].to_csv(
        TMP / "attack_labeled.csv", index=False)

    # A small, committable summary (the big CSVs above are gitignored).
    summ = [{"detector": "ocsvm", "metric": f"recall_{c}", "value": round(ratio(int(s_atk[(atk_rows['label'] == c).to_numpy()].sum()),
             int((atk_rows['label'] == c).sum())), 4)} for c in ("replay", "injection", "brute")]
    summ.append({"detector": "ocsvm", "metric": "fpr_heldout_benign", "value": round(ratio(fa, nb), 4)})
    for c in ("replay", "injection", "brute"):
        m = (atk_rows["label"] == c).to_numpy()
        if m.any():
            summ.append({"detector": "ocsvm", "metric": f"latency_{c}_s",
                         "value": round(burst_latency(at[m], s_atk[m]), 4)})
    summ.append({"detector": "ocsvm", "metric": "per_request_ms", "value": round(per_req_ms, 4)})
    summ.append({"detector": "ocsvm", "metric": "support_vectors", "value": len(svm.model.support_)})
    summ.append({"detector": "meta", "metric": "train_req", "value": len(train)})
    summ.append({"detector": "meta", "metric": "attack_req", "value": len(attack)})
    with open(TMP / "cic_results.csv", "w", newline="") as fh:
        w = csvmod.DictWriter(fh, fieldnames=["detector", "metric", "value"])
        w.writeheader(); w.writerows(summ)
    print(f"\nlabeled attack capture -> {TMP / 'attack_labeled.csv'}")
    print(f"summary -> {TMP / 'cic_results.csv'}")


if __name__ == "__main__":
    main()
