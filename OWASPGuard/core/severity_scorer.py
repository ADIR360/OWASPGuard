"""
Numeric severity scoring system (1-100).

Scoring strategy (in priority order):
  1. CVSS v3.1 base score (when vuln-type has a known vector)
  2. Legacy heuristic model (base + impact + exploitability adjustments)

Every score is clamped to 1-100 and traceable.
"""
from typing import Dict, Optional
from enum import Enum


class SeverityLevel(Enum):
    CRITICAL = (90, 100)
    HIGH     = (70, 89)
    MEDIUM   = (40, 69)
    LOW      = (20, 39)
    INFO     = (1,  19)


# ─────────────────────────────────────────────────────────────────────────────
# CVSS v3.1 metric weights   (NIST CVSS v3.1 specification)
# ─────────────────────────────────────────────────────────────────────────────
_AV  = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}   # Attack Vector
_AC  = {"L": 0.77, "H": 0.44}                           # Attack Complexity
_PR  = {"N": 0.85, "L": 0.62, "H": 0.27}               # Privileges Required
_UI  = {"N": 0.85, "R": 0.62}                           # User Interaction
_CIA = {"N": 0.00, "L": 0.22, "H": 0.56}               # C / I / A Impact


def _cvss31(av="N", ac="L", pr="N", ui="N", s="U",
            c="H", i="H", a="N") -> float:
    """Compute CVSS v3.1 base score (0.0–10.0).

    Scope values: "U" = Unchanged, "C" = Changed.
    Returns score rounded to 1 decimal.
    """
    iss = 1.0 - (1 - _CIA[c]) * (1 - _CIA[i]) * (1 - _CIA[a])
    if s == "U":
        impact = 6.42 * iss
        exploit = 8.22 * _AV[av] * _AC[ac] * _PR[pr] * _UI[ui]
    else:
        impact  = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        exploit = 8.22 * _AV[av] * _AC[ac] * _PR[pr] * _UI[ui]

    if impact <= 0:
        return 0.0

    base = min(impact + exploit, 10.0)
    # CVSS Roundup: smallest value ≥ score with 1 decimal place
    import math
    return math.ceil(base * 10) / 10.0


# Default CVSS vectors per vuln_type (conservative estimates)
# Format: (AV, AC, PR, UI, Scope, C, I, A)
_CVSS_VECTORS: Dict[str, tuple] = {
    # Injection
    "sql_injection":            ("N", "L", "N", "N", "U", "H", "H", "N"),
    "sqli":                     ("N", "L", "N", "N", "U", "H", "H", "N"),
    "nosql_injection":          ("N", "L", "N", "N", "U", "H", "H", "N"),
    "command_injection":        ("N", "L", "N", "N", "C", "H", "H", "H"),
    "code_injection":           ("N", "L", "N", "N", "C", "H", "H", "H"),
    "unsafe_eval":              ("N", "L", "N", "N", "C", "H", "H", "H"),
    "xxe":                      ("N", "L", "N", "N", "U", "H", "L", "N"),
    "xss":                      ("N", "L", "N", "R", "C", "L", "L", "N"),
    "stored_xss":               ("N", "L", "N", "N", "C", "L", "H", "N"),
    "ssti":                     ("N", "L", "N", "N", "C", "H", "H", "H"),
    "ldap_injection":           ("N", "L", "N", "N", "U", "H", "H", "N"),
    "xpath_injection":          ("N", "L", "N", "N", "U", "H", "N", "N"),
    "log_injection":            ("N", "L", "N", "N", "U", "L", "L", "N"),
    # Crypto
    "hardcoded_secret":         ("N", "L", "N", "N", "U", "H", "H", "N"),
    "hardcoded_credential":     ("N", "L", "N", "N", "U", "H", "H", "N"),
    "hardcoded_aws_key":        ("N", "L", "N", "N", "U", "H", "H", "N"),
    "weak_hash":                ("N", "L", "N", "N", "U", "H", "N", "N"),
    "weak_crypto":              ("N", "L", "N", "N", "U", "H", "N", "N"),
    "weak_random":              ("N", "L", "N", "N", "U", "L", "L", "N"),
    "ssl_verification_disabled":("N", "H", "N", "N", "U", "H", "L", "N"),
    # Access control
    "idor":                     ("N", "L", "L", "N", "U", "H", "H", "N"),
    "path_traversal":           ("N", "L", "L", "N", "U", "H", "L", "N"),
    "directory_traversal":      ("N", "L", "L", "N", "U", "H", "L", "N"),
    "privilege_escalation":     ("N", "L", "L", "N", "U", "H", "H", "N"),
    "csrf":                     ("N", "L", "N", "R", "U", "N", "H", "N"),
    "cors_wildcard":            ("N", "L", "N", "N", "U", "L", "L", "N"),
    # Deserialization
    "unsafe_deserialization":   ("N", "L", "N", "N", "U", "H", "H", "H"),
    # SSRF
    "ssrf":                     ("N", "L", "N", "N", "C", "H", "L", "N"),
    # Config
    "debug_enabled":            ("N", "L", "N", "N", "U", "L", "N", "N"),
    "info_disclosure":          ("N", "L", "N", "N", "U", "L", "N", "N"),
    "exposed_actuator":         ("N", "L", "N", "N", "U", "H", "L", "N"),
    "missing_auth":             ("N", "L", "N", "N", "U", "H", "H", "N"),
    # SCA / dependencies
    "vulnerable_dependency":    ("N", "L", "N", "N", "U", "H", "H", "N"),
}


def _cvss_score_for_finding(finding: Dict) -> Optional[float]:
    """Return CVSS v3.1 base score if a known vector exists, else None."""
    vuln_type = (
        finding.get("type") or
        finding.get("vuln_type") or
        finding.get("secret_type") or ""
    ).lower().strip()

    # Exact match
    if vuln_type in _CVSS_VECTORS:
        return _cvss31(*_CVSS_VECTORS[vuln_type])

    # Partial match — catch variants like "sql_injection_union", "stored_xss_dom" etc.
    for key, vector in _CVSS_VECTORS.items():
        if key in vuln_type or vuln_type in key:
            return _cvss31(*vector)

    return None


def _cvss_to_100(cvss: float) -> int:
    """Map CVSS 0-10 to 1-100 (linear, preserve granularity)."""
    return max(1, min(100, round(cvss * 10)))


# ─────────────────────────────────────────────────────────────────────────────
# Legacy heuristic weights   (used as fallback)
# ─────────────────────────────────────────────────────────────────────────────
_BASE_SEVERITY = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 50, "LOW": 30, "INFO": 10}
_IMPACT        = {
    "data_breach": 15, "system_compromise": 20, "authentication_bypass": 18,
    "privilege_escalation": 17, "code_execution": 20, "information_disclosure": 10, "dos": 8,
}
_EXPLOITABILITY = {
    "remote": 10, "network": 8, "local": 5, "physical": 2,
    "low_complexity": 8, "medium_complexity": 5, "high_complexity": 2,
}


class SeverityScorer:
    """Calculates numeric severity scores (1-100) for vulnerability findings.

    Scoring strategy:
      1. CVSS v3.1 base score — used whenever the vuln type has a known vector.
      2. Legacy heuristic — base + impact + exploitability factors (fallback).

    Both paths apply a confidence multiplier at the end.
    """

    def calculate_severity_score(self, finding: Dict) -> int:
        """Calculate a 1-100 severity score for a finding.

        Returns:
            Integer in range [1, 100].
        """
        # ── Path 1: CVSS v3.1 ────────────────────────────────────────────────
        cvss = _cvss_score_for_finding(finding)
        if cvss is not None:
            base_score = _cvss_to_100(cvss)
            # Store for auditability
            finding["cvss_score"] = cvss
            finding["scoring_method"] = "cvss_v31"
        else:
            # ── Path 2: Legacy heuristic ─────────────────────────────────────
            severity    = finding.get("severity", "MEDIUM").upper()
            base_score  = _BASE_SEVERITY.get(severity, 50)
            vuln_type   = finding.get("owasp_category", "")
            owasp_code  = finding.get("owasp_code", "")
            base_score += self._heuristic_impact(finding, vuln_type, owasp_code)
            base_score += self._heuristic_exploitability(finding)
            finding["scoring_method"] = "heuristic"

        # ── Confidence multiplier (shared) ───────────────────────────────────
        raw_conf = finding.get("confidence", "medium")
        if isinstance(raw_conf, (int, float)):
            c = float(raw_conf)
            bucket = "high" if c >= 0.8 else "medium" if c >= 0.5 else "low"
        else:
            bucket = str(raw_conf).lower()
        mult = {"high": 1.0, "medium": 0.9, "low": 0.7}.get(bucket, 0.9)

        return max(1, min(100, int(base_score * mult)))

    # ── Legacy helpers ────────────────────────────────────────────────────────
    def _heuristic_impact(self, finding: Dict, vuln_type: str, owasp_code: str) -> float:
        impact = 0.0
        desc = finding.get("description", "").lower()
        if "A03" in owasp_code or "injection" in vuln_type.lower():
            if "sql" in desc:
                impact += _IMPACT["data_breach"] + _IMPACT["system_compromise"]
        if "command" in desc:
            impact += _IMPACT["code_execution"] + _IMPACT["system_compromise"]
        if "xss" in desc or "cross-site" in desc:
            impact += _IMPACT["authentication_bypass"] + _IMPACT["information_disclosure"]
        if "A01" in owasp_code or "access" in vuln_type.lower():
            impact += _IMPACT["privilege_escalation"] + _IMPACT["authentication_bypass"]
        if "A02" in owasp_code or "crypto" in vuln_type.lower():
            impact += _IMPACT["data_breach"] + _IMPACT["information_disclosure"]
        if "A10" in owasp_code or "ssrf" in vuln_type.lower():
            impact += _IMPACT["system_compromise"] + _IMPACT["information_disclosure"]
        if "secret" in desc or "password" in desc:
            impact += _IMPACT["system_compromise"] + _IMPACT["authentication_bypass"]
        return min(impact, 20.0)

    def _heuristic_exploitability(self, finding: Dict) -> float:
        exploit = 0.0
        if finding.get("url") or "http" in str(finding.get("file_path", "")).lower():
            exploit += _EXPLOITABILITY["remote"] + _EXPLOITABILITY["network"]
        level = finding.get("exploitability", "medium").lower()
        exploit += {"high": _EXPLOITABILITY["low_complexity"],
                    "medium": _EXPLOITABILITY["medium_complexity"],
                    }.get(level, _EXPLOITABILITY["high_complexity"])
        fp = finding.get("file_path", "").lower()
        if "auth" in fp or "login" in fp:
            exploit -= 3
        return min(exploit, 15.0)

    # ── Utilities ─────────────────────────────────────────────────────────────
    def get_severity_level(self, score: int) -> str:
        if score >= 90: return "CRITICAL"
        if score >= 70: return "HIGH"
        if score >= 40: return "MEDIUM"
        if score >= 20: return "LOW"
        return "INFO"

    def get_severity_color(self, score: int) -> str:
        if score >= 90: return "#e74c3c"
        if score >= 70: return "#e67e22"
        if score >= 40: return "#f39c12"
        if score >= 20: return "#3498db"
        return "#95a5a6"
