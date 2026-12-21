"""code-check urgency comes from the rule, capped by its confidence."""

from vigil.models import Finding, Severity
from vigil.urgency import level


def f(urgency, confidence, sev=Severity.CRITICAL):
    return Finding(source="code-check", key="PAY-001:a.ts:abc", severity=sev, title="t",
                   asset="me/app",
                   detail=f"Why. Where: a.ts line 1. Fix: do it. Confidence: {confidence}. "
                          f"Rule urgency: {urgency}.")


def test_caps():
    assert level(f(5, "high")) == 5
    assert level(f(5, "medium")) == 4
    assert level(f(5, "low")) == 3
    assert level(f(4, "low")) == 3
    assert level(f(2, "high")) == 2
    assert level(f(3, "medium")) == 3


def test_missing_markers_fall_back_to_severity():
    g = Finding(source="code-check", key="k", severity=Severity.LOW, title="t", asset="a",
                detail="no markers")
    assert level(g) == 2
