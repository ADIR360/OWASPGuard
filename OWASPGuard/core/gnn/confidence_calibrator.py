"""
GNN Confidence Calibrator
==========================

Maps raw taint propagation scores into calibrated ml_confidence values [0–1]
that are comparable with scores from the rule-based and ML classifiers.

Factors:
  taint_score          — raw propagation result from message_passing
  path_length          — number of hops (longer = more uncertain)
  sanitizer_proximity  — hops to nearest sanitizer (close = FP likely)
  sink_severity        — CRITICAL/HIGH/MEDIUM sink type bonus
"""
from __future__ import annotations


def calibrate_confidence(
    taint_score: float,
    path_length: int,
    sanitizer_proximity: int,
    sink_severity: str = "HIGH",
) -> float:
    """
    Returns a calibrated confidence in [0.0, 1.0].

    Design:
    -------
    • base = taint_score (already in [0,1] from message passing)
    • path_penalty: each extra hop adds ≤0.05 uncertainty (cap 0.30)
    • sanitizer_penalty:
        - within 2 hops → strong FP signal, −0.40
        - within 4 hops → moderate,         −0.20
        - ≥ 5 hops      → negligible,        0.00
    • severity_bonus: CRITICAL +0.10, HIGH +0.05, else 0.00
    """
    # Path length penalty (starts after hop 1 — direct source→sink is clearest)
    path_penalty = min(0.30, max(0, path_length - 1) * 0.05)

    # Sanitizer proximity penalty
    if sanitizer_proximity <= 2:
        sanitizer_penalty = 0.40
    elif sanitizer_proximity <= 4:
        sanitizer_penalty = 0.20
    else:
        sanitizer_penalty = 0.00

    # Severity bonus
    severity_bonus = {"CRITICAL": 0.10, "HIGH": 0.05}.get(
        sink_severity.upper(), 0.00
    )

    calibrated = taint_score - path_penalty - sanitizer_penalty + severity_bonus
    return round(max(0.0, min(1.0, calibrated)), 3)


def sink_severity(sink_category: str) -> str:
    """Look up severity for a sink category name."""
    from core.gnn.vuln_patterns import TAINT_SINKS
    info = TAINT_SINKS.get(sink_category, {})
    return info.get("severity", "MEDIUM")


def sink_vuln_type(sink_category: str) -> str:
    """Return the vuln_type string for a sink category."""
    from core.gnn.vuln_patterns import TAINT_SINKS
    info = TAINT_SINKS.get(sink_category, {})
    return info.get("vuln_type", sink_category.lower())


def sink_owasp(sink_category: str) -> str:
    from core.gnn.vuln_patterns import TAINT_SINKS
    return TAINT_SINKS.get(sink_category, {}).get("owasp", "A03")


def sink_cwe(sink_category: str) -> str:
    from core.gnn.vuln_patterns import TAINT_SINKS
    return TAINT_SINKS.get(sink_category, {}).get("cwe", "")
