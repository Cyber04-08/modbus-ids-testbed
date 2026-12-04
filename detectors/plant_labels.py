"""
Ground truth for the GRFICSv2 plant sessions, from the ATTACKER-SIDE record of
what was sent. No function here reads src_ip (Week 15).

Why: instructor feedback on A6 noted that the plant labels relied on a signal
the detectors also use. The first plant labeler marked every request from the
attack host's IP as an attack, and the sender-identity rule alarms on exactly
that IP. These labelers use only (a) the exact bytes the attack script sent
and (b) when it sent them, so a label never depends on what any detector
looks at. detectors/grfics_independent_labels.py checks them request by
request against the older IP-based labels.

  * label_original: tools/grfics_attack.py is deterministic and its plan()
    lists every frame, in send order. A captured request is an attack if its
    bytes equal a planned frame and it lies in the one short window where the
    planned frames occur. The window matters: the "force actuator to 0" frame
    (tid 0x3002, write 0 to register 1) is byte-identical to a write the real
    PLC sends whenever its transaction counter reaches 0x3002 while it is
    commanding 0, so bytes alone would mislabel that PLC write.
  * label_from_manifest: the harder / paced / wide scripts write a JSON
    manifest with the bytes and send time of every frame. A captured request
    is that frame if the bytes are equal and its capture time is within
    MAX_SKEW_S of the send time. The capture runs on the attack host, so both
    times come from the same clock.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from grfics_attack import plan                                     # noqa: E402

MAX_SKEW_S = 1.0          # capture time vs the attacker's send time (same clock)
WINDOW_S = 30.0           # the original script's frames all fall inside ~7 s
SCORED_ATTACK = {"injection", "replay", "attack", "wide"}
KIND_TO_LABEL = {"attack": "injection", "replay": "replay", "wide": "wide"}

PLAN = plan()
PLAN_HEX = {f.hex() for _, f in PLAN}


def blank(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["label"] = "benign"
    df["is_attack"] = 0
    df["scored"] = True
    return df


def _set(df: pd.DataFrame, i: int, label: str, is_attack: int, scored: bool) -> None:
    df.iat[i, df.columns.get_loc("label")] = label
    df.iat[i, df.columns.get_loc("is_attack")] = is_attack
    df.iat[i, df.columns.get_loc("scored")] = scored


def label_original(df: pd.DataFrame) -> pd.DataFrame:
    """Label an original-attack session from grfics_attack.plan(), by bytes and order."""
    df = blank(df)
    hexes = df["raw_hex"].astype(str).str.lower().to_numpy()
    hits = np.flatnonzero(np.isin(hexes, list(PLAN_HEX)))
    if len(hits) == 0:
        return df
    t = df["wall_time"].to_numpy()
    # the planned frames are sent in one burst: keep the densest window
    best = max(hits, key=lambda i: np.sum((t[hits] >= t[i]) & (t[hits] <= t[i] + WINDOW_S)))
    hits = hits[(t[hits] >= t[best]) & (t[hits] <= t[best] + WINDOW_S)]
    queue = list(PLAN)                     # consume the plan in send order
    for i in hits:
        for k, (kind, frame) in enumerate(queue):
            if frame.hex() == hexes[i]:
                _set(df, i, kind, int(kind in SCORED_ATTACK), kind != "replay_seed")
                del queue[k]
                break
    return df


def label_from_manifest(df: pd.DataFrame, manifest: Path) -> pd.DataFrame:
    """Label a session from its attacker-side manifest, by bytes and send time.

    Matched attack frames are scored; matched cover/seed frames are kept
    unscored (as before). A manifest frame the capture did not record is
    reported by grfics_independent_labels.py, not guessed at here."""
    df = blank(df)
    packets = json.loads(Path(manifest).read_text())["packets"]
    hexes = df["raw_hex"].astype(str).str.lower().to_numpy()
    t = df["wall_time"].to_numpy()
    used = np.zeros(len(df), dtype=bool)
    for p in sorted(packets, key=lambda p: p["sent_at"]):
        cand = np.flatnonzero((hexes == p["raw_hex"].lower()) & ~used
                              & (np.abs(t - p["sent_at"]) <= MAX_SKEW_S))
        if len(cand) == 0:
            continue
        i = cand[np.argmin(np.abs(t[cand] - p["sent_at"]))]
        used[i] = True
        kind = p["kind"]
        _set(df, i, KIND_TO_LABEL.get(kind, kind), int(kind in SCORED_ATTACK), kind in SCORED_ATTACK)
    return df
