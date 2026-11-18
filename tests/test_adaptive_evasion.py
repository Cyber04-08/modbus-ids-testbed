"""The white-box adaptive attacker (attacks/adaptive_evasion.py): the helpers,
and the directional findings against the reported and tightened detectors."""
from pathlib import Path

import numpy as np
import pandas as pd

import adaptive_evasion as ae
from features import (OCSVM_CONTEXT_FEATURE_COLUMNS, OCSVM_FEATURE_COLUMNS,
                      load_requests)
from ml_anomaly import best_f1_threshold, median_real_gap
from ocsvm import OneClassSVMDetector

REPO = Path(__file__).resolve().parent.parent


def test_make_writes_columns_and_value_change():
    df = ae.make_writes([30, 30, 80], inter_arrival=0.001, txid_delta=1.0, prev_value=50)
    for c in OCSVM_CONTEXT_FEATURE_COLUMNS:
        assert c in df.columns
    assert df["write_step"].tolist() == [20.0, 0.0, 50.0]   # |30-50|, |30-30|, |80-30|
    assert df["repeat_run"].tolist() == [1, 2, 1]           # second write repeats the value
    assert (~df["first_on_connection"]).all()               # mid-connection: timing used as given


def test_stealthy_write_gap_is_the_write_cadence_not_the_poll_cadence():
    train = load_requests(str(REPO / "data" / "baseline_capture.csv"))
    gap = ae.stealthy_write_gap(train)
    assert 0 <= gap < 0.1                                   # writes follow a poll within ms
    assert gap < median_real_gap(train)                    # and far under the ~0.9 s poll cadence


def test_register_only_drops_coils():
    df = pd.DataFrame({"function_code": [3, 5, 6, 15, 16]})
    assert ae.register_only(df)["function_code"].tolist() == [3, 6, 16]


def _tight():
    train = load_requests(str(REPO / "data" / "baseline_capture.csv"))
    tune = load_requests(str(REPO / "data" / "tuning_labeled.csv"))
    ia = ae.stealthy_write_gap(train)
    base = OneClassSVMDetector(columns=OCSVM_FEATURE_COLUMNS).fit(train)
    base.threshold_ = best_f1_threshold(base, tune)
    tight = OneClassSVMDetector(columns=OCSVM_CONTEXT_FEATURE_COLUMNS).fit(ae.register_only(train))
    tight.threshold_ = best_f1_threshold(tight, ae.register_only(tune))
    return base, tight, ia


def test_reported_base_svm_is_evaded_by_an_out_of_range_write():
    # The headline finding: the only value feature cannot bound a setpoint.
    base, _, ia = _tight()
    assert ae.reaches(base, base.threshold_, ae.OUT_OF_RANGE, ia)


def test_tightened_model_bounds_out_of_range_but_not_an_in_band_write():
    _, tight, ia = _tight()
    # value0 becomes a wall: an out-of-range setpoint is caught one-shot and drift cannot cross it.
    assert not ae.reaches(tight, tight.threshold_, ae.OUT_OF_RANGE, ia)
    # but a setpoint inside the operating band is a normal operator write on every feature.
    assert ae.reaches(tight, tight.threshold_, ae.IN_BAND_GOAL, ia, start=ae.SAFE_BAND[1] - 5)


def test_drift_cannot_leave_the_value_band_of_the_tightened_model():
    _, tight, ia = _tight()
    path = ae.drift_path(tight, tight.threshold_, ae.START, ae.OUT_OF_RANGE, ia)
    assert path[-1] < ae.OUT_OF_RANGE                       # stalls at the band wall
    assert path[-1] <= ae.SAFE_BAND[1] + 20                 # near the top of the operating band
