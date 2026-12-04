"""Week 12: the GRFICSv2 base evaluation over 10 sessions (labels by source IP
and reused transaction ID) and the false-alarm drift analysis helpers."""
from pathlib import Path

import numpy as np
import pandas as pd

import grfics_drift as gd
import grfics_eval as ge
from ml_anomaly import normal_quantile_threshold

REPO = Path(__file__).resolve().parent.parent


def _plant(rows):
    return pd.DataFrame(rows, columns=["src_ip", "client_port", "transaction_id", "raw_hex"])


def test_label_reused_txid_is_replay_with_unscored_seed():
    df = _plant([("192.168.95.2", 1, 5, "p"),
                 (ge.ATTACKER_IP, 9, 0x4242, "r"), (ge.ATTACKER_IP, 9, 0x4242, "r"),
                 (ge.ATTACKER_IP, 9, 0x4242, "r"), (ge.ATTACKER_IP, 8, 0x3000, "i")])
    out = ge.label_by_ip(df)
    assert out["label"].tolist() == ["benign", "replay_seed", "replay", "replay", "injection"]
    assert out["scored"].tolist() == [True, False, True, True, True]
    assert out["is_attack"].tolist() == [0, 0, 1, 1, 1]


def test_plant_traffic_is_never_labeled_attack():
    df = _plant([("192.168.95.2", 1, 7, "a"), ("192.168.95.2", 1, 7, "a"),
                 ("192.168.90.5", 2, 3, "b")])
    assert ge.label_by_ip(df)["is_attack"].sum() == 0


class _Stub:
    """A detector whose score is a column of the frame."""
    def score(self, df):
        return df["s"].to_numpy(dtype=float)


def test_fpr_and_recall_helpers_count_alerts():
    df = pd.DataFrame({"s": [0.1, 0.9, 0.95, 0.2], "is_attack": [0, 0, 1, 1],
                       "scored": [True, True, True, False], "label": ["benign", "benign", "replay", "replay"]})
    pred = gd.predictor(_Stub(), 0.5)
    assert gd.fpr_on(pred, df) == (2, 4)
    assert gd.counts(pred, df, gd.benign_mask(df)) == (1, 2)
    assert gd.counts(pred, df, gd.attack_mask(df, "replay")) == (1, 1)   # unscored row left out


def test_pooled_calibration_keeps_every_session_at_or_under_target():
    rng = np.random.default_rng(0)
    a = pd.DataFrame({"s": rng.normal(0, 1, 2000)})
    b = pd.DataFrame({"s": rng.normal(0.5, 1, 2000)})       # a "drifted" session
    t = max(normal_quantile_threshold(_Stub(), d, 0.005) for d in (a, b))
    for d in (a, b):
        assert (d["s"] >= t).mean() <= 0.005
    # a threshold from the first session alone over-alerts on the drifted one
    t_a = normal_quantile_threshold(_Stub(), a, 0.005)
    assert (b["s"] >= t_a).mean() > 0.005


def test_capture_script_is_lf_and_has_both_modes():
    sh = (REPO / "tools" / "grfics_capture.sh").read_bytes()
    assert b"\r\n" not in sh                                # bash on the sensor
    assert b"base)" in sh and b"normal)" in sh
    assert b"wait $TPID" in sh                              # no overlapping windows


def _alarms(rows):
    return pd.DataFrame(rows, columns=["wall_time", "src_ip", "dst_ip"])


def test_burst_filter_drops_plant_wide_pause():
    # The PLC's next request to six devices arrives late at the same moment.
    df = _alarms([(10.0 + k * 0.01, "192.168.95.2", f"192.168.95.1{k}") for k in range(6)])
    assert gd.burst_filter(df, np.ones(6, bool)).tolist() == [False] * 6


def test_burst_filter_keeps_single_device_attack():
    # Ten alarms from one attacker on one device, inside one second.
    df = _alarms([(5.0 + k * 0.05, ge.ATTACKER_IP, "192.168.95.11") for k in range(10)])
    assert gd.burst_filter(df, np.ones(10, bool)).all()


def test_burst_filter_counts_devices_per_source():
    # A pause on the PLC's polls must not hide an attacker's alarm at the same moment.
    rows = [(10.0 + k * 0.01, "192.168.95.2", f"192.168.95.1{k}") for k in range(6)]
    rows.append((10.02, ge.ATTACKER_IP, "192.168.95.11"))
    out = gd.burst_filter(_alarms(rows), np.ones(7, bool))
    assert out.tolist() == [False] * 6 + [True]


def test_burst_filter_leaves_non_alarms_alone():
    df = _alarms([(1.0, "a", "x"), (1.1, "a", "y")])
    assert gd.burst_filter(df, np.array([False, False])).tolist() == [False, False]
