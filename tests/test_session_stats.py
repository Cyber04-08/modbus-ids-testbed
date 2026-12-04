"""Week 15: session-level (cluster bootstrap) intervals."""
import numpy as np

from session_stats import session_bootstrap


def test_rate_is_pooled():
    r, lo, hi, s = session_bootstrap([1, 3], [10, 10])
    assert r == 0.2 and s == 2 and lo <= r <= hi


def test_identical_sessions_give_a_point():
    r, lo, hi, s = session_bootstrap([0] * 10, [100] * 10)
    assert (r, lo, hi, s) == (0.0, 0.0, 0.0, 10)


def test_wider_than_request_level_when_sessions_differ():
    # 5 sessions catch everything, 5 catch nothing: requests are not independent
    k, n = [20] * 5 + [0] * 5, [20] * 10
    r, lo, hi, _ = session_bootstrap(k, n)
    assert r == 0.5 and hi - lo > 0.4                  # Wilson on 100/200 would be ~0.14 wide


def test_empty_sessions_dropped():
    assert session_bootstrap([0, 1], [0, 2])[3] == 1
    assert np.isnan(session_bootstrap([], [])[0])
