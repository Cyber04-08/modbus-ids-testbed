"""
Confidence intervals that respect sessions (Week 15).

Instructor feedback on A7: the statistics did not account for dependence among
requests within the same session. Requests in one session share the same
plant state, the same attack run and the same timing, so they are not
independent draws. A Wilson interval on the pooled request count treats them
as independent and comes out too narrow.

Here the SESSION is the unit that is resampled (a cluster bootstrap): draw the
sessions with replacement, pool their counts, recompute the rate, repeat
B times, and take the 2.5 / 97.5 percentiles. Within-session dependence then
stays inside each draw instead of being counted as extra evidence. With ten
sessions the interval is honest but coarse, and when every session scores the
same (e.g. 0 false positives in all ten) it collapses to a point; the report
states the session count next to every interval for that reason, and also
gives the "rule of three" bound for zero-count cases (with S independent
sessions and 0 events, the 95 % upper bound on the per-session event
probability is about 3/S).
"""

from __future__ import annotations

import numpy as np

B_DEFAULT = 10_000
SEED = 20261203


def session_bootstrap(k, n, b: int = B_DEFAULT, seed: int = SEED, ci: float = 0.95):
    """Pooled rate sum(k)/sum(n) and its session-level percentile interval.

    k, n: per-session event counts and totals (e.g. true positives and attacks,
    or false positives and benign requests). Sessions with n == 0 are dropped.
    Returns (rate, low, high, sessions_used).
    """
    k = np.asarray(k, dtype=float)
    n = np.asarray(n, dtype=float)
    keep = n > 0
    k, n = k[keep], n[keep]
    s = len(n)
    if s == 0:
        return float("nan"), float("nan"), float("nan"), 0
    rate = k.sum() / n.sum()
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, s, size=(b, s))
    boots = k[idx].sum(axis=1) / n[idx].sum(axis=1)
    a = (1 - ci) / 2
    lo, hi = np.quantile(boots, [a, 1 - a])
    return float(rate), float(lo), float(hi), s


def fmt(rate: float, lo: float, hi: float, s: int, pct: bool = True, digits: int = 1) -> str:
    """'92.9 % [85.7, 100.0] (10 sess.)' style string for tables."""
    if np.isnan(rate):
        return "n/a"
    m = 100 if pct else 1
    u = " %" if pct else ""
    return f"{rate * m:.{digits}f}{u} [{lo * m:.{digits}f}, {hi * m:.{digits}f}] ({s} sess.)"
