"""Week 15: plant labels from the attacker-side record, never from src_ip."""
import json

import pandas as pd

import grfics_attack as ga
import plant_labels as pl

PLC, ATK = "192.168.95.2", "192.168.95.50"


def _df(rows):
    return pd.DataFrame(rows, columns=["wall_time", "src_ip", "raw_hex"])


def test_plan_matches_what_the_script_sends():
    kinds = [k for k, _ in ga.plan()]
    assert kinds == ["injection"] * 4 + ["replay_seed"] + ["replay"] * 8
    assert ga.plan()[0][1] == ga.fc16(0x3000, ga.ACTUATOR_ADDR, [65000])
    assert {f for k, f in ga.plan() if k.startswith("replay")} == {ga.REPLAY_FRAME}


def test_label_original_ignores_source_ip():
    frames = [f.hex() for _, f in ga.plan()]
    rows = [(100.0, PLC, "deadbeef")] + [(101.0 + i, "10.9.9.9", h) for i, h in enumerate(frames)]
    out = pl.label_original(_df(rows))
    assert out["label"].tolist()[1:5] == ["injection"] * 4
    assert out["label"].tolist()[5] == "replay_seed" and not out["scored"].tolist()[5]
    assert out["is_attack"].sum() == 12                   # 4 injections + 8 replays
    assert out["label"].tolist()[0] == "benign"


def test_plc_write_identical_to_an_injection_frame_outside_the_window_stays_benign():
    frames = [f.hex() for _, f in ga.plan()]
    collide = frames[2]                                   # 'force actuator to 0', tid 0x3002
    rows = [(10.0, PLC, collide)] + [(500.0 + i, ATK, h) for i, h in enumerate(frames)]
    out = pl.label_original(_df(rows))
    assert out["label"].tolist()[0] == "benign"
    assert out["is_attack"].sum() == 12


def test_label_from_manifest_uses_bytes_and_time_not_ip(tmp_path):
    m = tmp_path / "s.json"
    m.write_text(json.dumps({"packets": [
        {"kind": "attack", "raw_hex": "aa", "sent_at": 50.0},
        {"kind": "replay", "raw_hex": "bb", "sent_at": 51.0},
        {"kind": "cover", "raw_hex": "cc", "sent_at": 52.0}]}))
    df = _df([(10.0, PLC, "aa"),        # same bytes, 40 s early: the PLC's own frame
              (50.1, PLC, "aa"),        # attacker frame, whatever the IP says
              (51.0, ATK, "bb"), (52.0, ATK, "cc"), (53.0, ATK, "ee")])
    out = pl.label_from_manifest(df, m)
    assert out["label"].tolist() == ["benign", "injection", "replay", "cover", "benign"]
    assert out["is_attack"].tolist() == [0, 1, 1, 0, 0]
    assert out["scored"].tolist() == [True, True, True, False, True]
