"""Offline tests for the deception-sensor attacker detection (Phase 4).

Everything here is pure logic: HitEvents are constructed by hand (no network,
no I/O) and timestamps are built deterministically from a fixed base so the
rate and timing heuristics are reproducible.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from vigil.sensor.detect import SENSITIVE_HINTS, TOOL_SIGNATURES, classify
from vigil.sensor.events import HitEvent, Verdict

# A fixed, deterministic base time for rate/timing tests.
BASE = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

# A realistic human browser UA that must NOT be flagged as a tool.
BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


def _hit(offset_s: float = 0.0, **kw) -> HitEvent:
    """Build a HitEvent at BASE + offset seconds, with sensible defaults."""
    kw.setdefault("ip", "203.0.113.7")
    kw.setdefault("method", "GET")
    kw.setdefault("path", "/decoy")
    return HitEvent(ts=BASE + timedelta(seconds=offset_s), **kw)


# --------------------------------------------------------------------------- #
# Baseline
# --------------------------------------------------------------------------- #


def test_bare_single_get_is_suspicious_but_low_confidence():
    v = classify(_hit(path="/robots-decoy", user_agent=BROWSER_UA), [])
    assert isinstance(v, Verdict)
    assert v.suspicious is True
    assert "decoy:touched" in v.labels
    # Only the base signal: a browser UA, a bland path, no history.
    assert v.confidence == pytest.approx(0.4)
    assert v.severity_name() == "MEDIUM"
    assert v.reason  # a non-empty human-readable sentence


def test_now_constructor_still_classifies():
    # HitEvent.now(...) is the ergonomic constructor; make sure it flows through.
    v = classify(HitEvent.now(ip="198.51.100.1", method="GET", path="/decoy"), [])
    assert v.suspicious is True
    assert "decoy:touched" in v.labels


# --------------------------------------------------------------------------- #
# Tool fingerprints
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("needle,expected", sorted(TOOL_SIGNATURES.items()))
def test_each_tool_ua_is_detected(needle, expected):
    # Embed the signature in a plausible UA string, with mixed case to prove
    # matching is case-insensitive.
    ua = f"SomePrefix/{needle.upper()}/1.0 extra"
    v = classify(_hit(user_agent=ua), [])
    assert f"tool:{expected}" in v.labels
    assert v.confidence >= 0.85


@pytest.mark.parametrize(
    "user_agent,expected",
    [
        ("Arachni/v2.0dev", "arachni"),
        ("WhatWeb/0.6.4", "whatweb"),
        ("Wfuzz/2.2", "wfuzz"),
        ("Mozilla/5.0 SF/2.10b", "skipfish"),
        ("Mozilla/4.0 (Hydra)", "hydra"),
    ],
)
def test_additional_scanner_default_user_agents_are_detected(user_agent, expected):
    v = classify(_hit(user_agent=user_agent), [])
    assert f"tool:{expected}" in v.labels
    assert v.confidence >= 0.85


def test_real_browser_is_not_a_tool():
    v = classify(_hit(user_agent=BROWSER_UA), [])
    assert not any(label.startswith("tool:") for label in v.labels)
    assert "ua:empty" not in v.labels


def test_empty_ua_gets_small_bump_and_label():
    v = classify(_hit(user_agent="   "), [])
    assert "ua:empty" in v.labels
    assert not any(label.startswith("tool:") for label in v.labels)
    # base 0.4 + small bump, but nowhere near a tool-level verdict.
    assert 0.4 < v.confidence < 0.85


# --------------------------------------------------------------------------- #
# Canary
# --------------------------------------------------------------------------- #


def test_canary_hit_is_high_confidence():
    v = classify(
        _hit(kind="canary", canary_id="tok_abc123", user_agent=BROWSER_UA),
        [],
    )
    assert "canary:triggered" in v.labels
    assert v.confidence >= 0.9
    assert v.severity_name() == "CRITICAL"
    assert "token" in v.reason.lower()


# --------------------------------------------------------------------------- #
# Sensitive target
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("hint", SENSITIVE_HINTS)
def test_sensitive_path_is_flagged(hint):
    v = classify(_hit(path=f"/some/{hint}/thing", user_agent=BROWSER_UA), [])
    assert "target:sensitive" in v.labels


def test_sensitive_path_bumps_confidence():
    bland = classify(_hit(path="/decoy", user_agent=BROWSER_UA), [])
    hot = classify(_hit(path="/.env", user_agent=BROWSER_UA), [])
    assert hot.confidence > bland.confidence
    assert hot.confidence == pytest.approx(bland.confidence + 0.15)


# --------------------------------------------------------------------------- #
# Rate
# --------------------------------------------------------------------------- #


def test_rate_high_from_many_hits_within_10s():
    # 9 prior hits packed into ~9 seconds, current one at 9s -> 10 within 10s.
    history = [_hit(offset_s=i, path=f"/p{i}", user_agent=BROWSER_UA) for i in range(9)]
    current = _hit(offset_s=9, path="/p9", user_agent=BROWSER_UA)
    v = classify(current, history)
    assert "rate:high" in v.labels


def test_rate_high_from_30_within_60s():
    # 29 prior hits spread across a minute (same path, so enumeration stays off),
    # current one makes 30 within 60s.
    history = [_hit(offset_s=i * 2, user_agent=BROWSER_UA) for i in range(29)]
    current = _hit(offset_s=58, user_agent=BROWSER_UA)
    v = classify(current, history)
    assert "rate:high" in v.labels
    assert "enumeration" not in v.labels  # all the same path


def test_slow_traffic_is_not_rate_high():
    # One hit every 30s: well under both thresholds.
    history = [_hit(offset_s=i * 30, user_agent=BROWSER_UA) for i in range(5)]
    current = _hit(offset_s=5 * 30, user_agent=BROWSER_UA)
    v = classify(current, history)
    assert "rate:high" not in v.labels


# --------------------------------------------------------------------------- #
# Enumeration
# --------------------------------------------------------------------------- #


def test_enumeration_from_8_distinct_paths():
    # 7 prior distinct paths + 1 current distinct path = 8 distinct.
    # Spread far apart in time so rate:high does not also fire.
    history = [
        _hit(offset_s=i * 120, path=f"/dir{i}", user_agent=BROWSER_UA) for i in range(7)
    ]
    current = _hit(offset_s=7 * 120, path="/dir7", user_agent=BROWSER_UA)
    v = classify(current, history)
    assert "enumeration" in v.labels
    assert "rate:high" not in v.labels


def test_few_distinct_paths_no_enumeration():
    history = [
        _hit(offset_s=i * 120, path=f"/dir{i % 2}", user_agent=BROWSER_UA)
        for i in range(7)
    ]
    current = _hit(offset_s=7 * 120, path="/dir0", user_agent=BROWSER_UA)
    v = classify(current, history)
    assert "enumeration" not in v.labels


# --------------------------------------------------------------------------- #
# Timing regularity
# --------------------------------------------------------------------------- #


def test_automated_timing_from_evenly_spaced_hits():
    # Perfectly even 2s cadence across 5 events (>= 5 needed): stdev 0, mean 2s.
    # Same path so enumeration stays off; only 5 in ~8s so rate stays off.
    history = [_hit(offset_s=i * 2, user_agent=BROWSER_UA) for i in range(4)]
    current = _hit(offset_s=4 * 2, user_agent=BROWSER_UA)
    v = classify(current, history)
    assert "automated:timing" in v.labels


def test_irregular_timing_is_not_flagged_automated():
    # Jittery human-ish gaps (0, 3, 9, 20, 41s): high variance.
    offsets = [0, 3, 9, 20, 41]
    history = [_hit(offset_s=o, user_agent=BROWSER_UA) for o in offsets[:-1]]
    current = _hit(offset_s=offsets[-1], user_agent=BROWSER_UA)
    v = classify(current, history)
    assert "automated:timing" not in v.labels


# --------------------------------------------------------------------------- #
# Confidence clamp & severity mapping
# --------------------------------------------------------------------------- #


def test_confidence_never_exceeds_one():
    # Stack every signal at once: canary + tool + sensitive + rate + enumeration
    # + even cadence. The raw sum would exceed 1.0; it must clamp.
    history = [
        _hit(offset_s=i * 0.5, path=f"/.env/{i}", user_agent="sqlmap/1.0")
        for i in range(12)
    ]
    current = _hit(
        offset_s=12 * 0.5,
        path="/.env/admin",
        user_agent="sqlmap/1.0",
        kind="canary",
        canary_id="tok_x",
    )
    v = classify(current, history)
    assert v.confidence <= 1.0
    assert v.confidence == pytest.approx(1.0)


def test_severity_mapping_thresholds():
    # >= 0.8 -> CRITICAL
    crit = Verdict(suspicious=True, confidence=0.8)
    assert crit.severity_name() == "CRITICAL"
    # >= 0.5 -> HIGH
    high = Verdict(suspicious=True, confidence=0.5)
    assert high.severity_name() == "HIGH"
    # otherwise -> MEDIUM
    med = Verdict(suspicious=True, confidence=0.49)
    assert med.severity_name() == "MEDIUM"
