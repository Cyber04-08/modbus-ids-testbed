"""Week 13: the untouched burst-filter test. The wide attack is the case the
filter was predicted to hide; the known-sender variant must keep it."""
import struct
from pathlib import Path

import numpy as np
import pandas as pd

import grfics_eval as ge
import grfics_week13 as w13
import grfics_wide_attack as wide

REPO = Path(__file__).resolve().parent.parent
PLC, HMI = "192.168.95.2", "192.168.90.5"


def _alarms(rows):
    return pd.DataFrame(rows, columns=["wall_time", "src_ip", "dst_ip"])


def _wide_alarms(src):
    return _alarms([(10.0 + k * 0.02, src, f"192.168.95.1{k}") for k in range(6)])


def test_wide_attack_is_hidden_by_the_plain_filter():
    # The whole point of the test: six devices alarming from one source inside
    # a second is exactly what the filter treats as a plant-wide pause.
    df = _wide_alarms(ge.ATTACKER_IP)
    assert w13.burst_filter(df, np.ones(6, bool)).tolist() == [False] * 6


def test_known_sender_filter_keeps_the_wide_attack_from_an_unknown_source():
    df = _wide_alarms(ge.ATTACKER_IP)
    assert w13.burst_filter_known(df, np.ones(6, bool)).all()


def test_known_sender_filter_still_drops_a_plc_pause():
    df = _wide_alarms(PLC)
    assert w13.burst_filter_known(df, np.ones(6, bool)).tolist() == [False] * 6


def test_known_sender_filter_mixed_sources():
    rows = list(_wide_alarms(PLC).itertuples(index=False, name=None))
    rows += list(_wide_alarms(ge.ATTACKER_IP).itertuples(index=False, name=None))
    out = w13.burst_filter_known(_alarms(rows), np.ones(12, bool))
    assert out.tolist() == [False] * 6 + [True] * 6


def test_spoofed_wide_attack_is_hidden_even_by_the_known_sender_variant():
    # An attacker using the PLC's address is, to the filter, the PLC.
    df = _wide_alarms(PLC)
    assert not w13.burst_filter_known(df, np.ones(6, bool)).any()


def test_label_wide_marks_only_the_sensor_address():
    df = pd.DataFrame({"src_ip": [PLC, ge.ATTACKER_IP, HMI, ge.ATTACKER_IP]})
    out = w13.label_wide_by_ip(df)
    assert out["is_attack"].tolist() == [0, 1, 0, 1]
    assert out["scored"].all()
    assert out["label"].tolist() == ["benign", "wide", "benign", "wide"]


def test_wide_attack_frame_is_a_valid_fc16_write():
    f = wide.fc16(0x1234, wide.ACTUATOR_ADDR, [wide.EXTREME])
    tid, proto, length, unit = struct.unpack(">HHHB", f[:7])
    assert (tid, proto, unit) == (0x1234, 0, 247)
    assert length == len(f) - 6                       # MBAP length counts unit id + PDU
    assert f[7] == 0x10 and struct.unpack(">H", f[-2:])[0] == 65000


def test_wide_attack_covers_all_six_devices_each_round():
    assert wide.DEVICES == [f"192.168.95.{n}" for n in range(10, 16)]
    assert wide.ROUNDS == 5


def test_week13_capture_script_is_lf_and_has_every_mode():
    sh = (REPO / "tools" / "grfics_week13_capture.sh").read_bytes()
    assert b"\r\n" not in sh
    for mode in (b"normal)", b"base)", b"harder|paced)", b"wide)", b"load)"):
        assert mode in sh
    assert b"data/grfics/week13" in sh                # a new directory, no old session touched
    assert b"wait $TPID" in sh                        # no overlapping windows


def test_prediction_text_was_committed_before_the_results():
    # The pre-registration must name the settings that the code actually uses.
    doc = (REPO / "docs" / "EVALUATION_PROTOCOL.md").read_text(encoding="utf-8")
    assert "pre-registered" in doc and "1 s window, 4 distinct devices" in doc
    assert w13.burst_filter.__module__ == "grfics_drift"
    import grfics_drift as gd
    assert (gd.BURST_WINDOW_S, gd.BURST_DEVICES) == (1.0, 4)


def test_trim_at_gap_cuts_a_stalled_capture_and_keeps_a_normal_one():
    t = np.concatenate([np.arange(0, 100, 0.05), 535 + np.arange(0, 2, 0.05)])
    df = pd.DataFrame({"wall_time": t, "x": range(len(t))})
    out = w13.trim_at_gap(df)
    assert out["wall_time"].max() < 100 and len(out) == 2000
    ok = pd.DataFrame({"wall_time": np.arange(0, 50, 0.05)})
    assert len(w13.trim_at_gap(ok)) == len(ok)               # a 0.9 s plant pause is kept
    pause = pd.DataFrame({"wall_time": np.concatenate([np.arange(0, 10, 0.05), 10.9 + np.arange(0, 10, 0.05)])})
    assert len(w13.trim_at_gap(pause)) == len(pause)
