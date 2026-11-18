"""External validation plumbing (detectors/cic_eval.py, tools/cic_to_csv.py):
timestamp parsing, attack-class mapping, log-to-packet labeling, and the
plant-content portability rule. The CIC pcaps themselves are large and not in the
repo, so these cover the logic, not the dataset."""
import datetime

import numpy as np
import pandas as pd

import cic_eval as ce
import cic_to_csv as cc


def test_attack_class_maps_cic_names_to_our_classes():
    assert ce.attack_class("Baseline Replay: In position") == "replay"
    assert ce.attack_class("Replay - Complete") == "replay"
    assert ce.attack_class("Payload injection") == "injection"
    assert ce.attack_class("False Data Injection Attack") == "injection"
    assert ce.attack_class("Brute force or specific coil. Address: 1") == "brute"
    assert ce.attack_class("Brute force or specific - Complete") is None   # a marker, not an action
    assert ce.attack_class("Recon. Range: 2000") is None                   # not one of our classes


def test_parse_epoch_is_utc():
    e = ce.parse_epoch("2023-03-12 16:12:27.761")
    assert e == datetime.datetime(2023, 3, 12, 16, 12, 27, 761000,
                                  tzinfo=datetime.timezone.utc).timestamp()
    assert ce.parse_epoch("2023-03-12 16:12:27") is not None               # no fractional seconds
    assert ce.parse_epoch("not a time") is None


def test_label_from_logs_matches_by_txid_target_and_time():
    # three requests to the target: two match a log row by txid within 2 s, one does not.
    df = pd.DataFrame({
        "wall_time": [100.0, 100.4, 200.0, 100.0],
        "dst_ip": ["10.0.0.5", "10.0.0.5", "10.0.0.5", "10.0.0.9"],
        "transaction_id": [7, 9, 7, 7],
    })
    logs = pd.DataFrame({"epoch": [100.1, 100.5], "txid": [7, 9],
                         "cls": ["replay", "injection"]})
    out = ce.label_from_logs(df, logs, "10.0.0.5")
    assert out["label"].tolist() == ["replay", "injection", "benign", "benign"]
    #  row2: txid 7 but at 200 s, > 2 s from the only txid-7 log (100.1) -> benign
    #  row3: txid 7 to a different target -> benign
    assert out["is_attack"].tolist() == [1, 1, 0, 0]


def test_label_from_logs_no_cross_product_on_reused_txid():
    # A reused transaction id must not blow up into a key join (merge_asof is used).
    n = 20000
    df = pd.DataFrame({"wall_time": np.arange(n) * 0.01,
                       "dst_ip": "10.0.0.5", "transaction_id": 1})
    logs = pd.DataFrame({"epoch": np.arange(n) * 0.01, "txid": 1, "cls": "brute"})
    out = ce.label_from_logs(df, logs, "10.0.0.5")
    assert out["is_attack"].sum() == n                       # all matched, no memory blow-up


def test_content_rule_violation_flags_foreign_writes_not_reads():
    df = pd.DataFrame({
        "function_code": [3, 6, 6, 5, 5],
        "address":       [9, 1, 9, 0, 9],       # reg addr 1 is our only writable holding
        "value0":        [0, 50, 50, 0xFF00, 0xFF00],
    })
    # read -> ok; reg write addr1 in range -> ok; reg write addr9 -> foreign; coil addr0 ff00 -> ok; coil addr9 -> foreign
    assert ce.content_rule_violation(df).tolist() == [False, False, True, False, True]


def test_cic_to_csv_value0_decoding():
    assert cc.value0(6, "", "80", "") == 80.0                # FC6 register value
    assert cc.value0(5, "ff00", "", "") == 65280.0           # FC5 coil ON
    assert cc.value0(5, "0000", "", "") == 0.0               # FC5 coil OFF
    assert cc.value0(16, "0008000a", "", "") == 8.0          # FC16 first word
    assert cc.value0(3, "", "", "") == 0.0                   # a read carries no written value


def test_burst_latency_segments_and_takes_median():
    # two bursts (gap > 5 s): first flagged at +0.2 s, second at +0.0 s -> median 0.1 s
    times = np.array([10.0, 10.1, 10.2, 100.0, 100.1])
    flagged = np.array([False, False, True, True, True])
    assert abs(ce.burst_latency(times, flagged) - 0.1) < 1e-9


def test_burst_latency_missed_burst_is_dropped_not_zero():
    times = np.array([10.0, 10.1, 100.0, 100.1])
    flagged = np.array([False, False, False, True])   # first burst missed, second flagged at +0.1
    assert abs(ce.burst_latency(times, flagged) - 0.1) < 1e-9


def test_burst_latency_all_missed_is_nan():
    import math
    times = np.array([1.0, 2.0, 3.0])
    assert math.isnan(ce.burst_latency(times, np.array([False, False, False])))
