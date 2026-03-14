"""
Finding normalizer — converts raw scanner output into the
unified finding schema used throughout the pipeline.

Unified schema:
{
  "file":       "src/login.py",
  "line":       42,
  "col":        8,
  "vuln_type":  "sql_injection",
  "severity":   "HIGH",          # CRITICAL | HIGH | MEDIUM | LOW | INFO
  "scanner":    "semgrep",
  "rule_id":    "python.django.sqli",
  "description":"...",
  "code_snippet":"...",
  "owasp_category": "A03",       # filled in by normalizer if available
  "cwe_id":     "CWE-89",
}
"""
import re
from typing import Any


# CWE → OWASP Top 10 (2021) coarse mapping
_CWE_TO_OWASP = {
    "CWE-20":  "A03",  # injection (improper input validation)
    "CWE-22":  "A01",  # path traversal
    "CWE-78":  "A03",  # OS command injection
    "CWE-79":  "A03",  # XSS
    "CWE-89":  "A03",  # SQL injection
    "CWE-90":  "A03",  # LDAP injection
    "CWE-94":  "A03",  # code injection
    "CWE-95":  "A03",  # eval injection
    "CWE-125": "A04",  # OOB read (insecure design)
    "CWE-200": "A01",  # info exposure
    "CWE-259": "A02",  # hardcoded password
    "CWE-295": "A02",  # improper cert validation
    "CWE-306": "A07",  # missing auth
    "CWE-307": "A07",  # brute-force
    "CWE-312": "A02",  # cleartext storage of password
    "CWE-319": "A02",  # cleartext transmission
    "CWE-326": "A02",  # inadequate encryption strength
    "CWE-327": "A02",  # broken crypto
    "CWE-330": "A02",  # weak random
    "CWE-352": "A01",  # CSRF
    "CWE-400": "A04",  # resource exhaustion
    "CWE-434": "A04",  # unrestricted upload
    "CWE-502": "A08",  # deserialization
    "CWE-601": "A01",  # open redirect
    "CWE-611": "A04",  # XXE
    "CWE-614": "A05",  # insecure cookie
    "CWE-732": "A01",  # incorrect permissions
    "CWE-787": "A04",  # OOB write
    "CWE-798": "A02",  # hardcoded credentials
    "CWE-918": "A10",  # SSRF
}

_SEV_MAP = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW",
            "WARNING": "MEDIUM", "ERROR": "HIGH", "INFO": "INFO",
            "H": "HIGH", "M": "MEDIUM", "L": "LOW"}


def normalize(raw_results: list[dict], scanner: str) -> list[dict]:
    """Dispatch to the appropriate normalizer based on scanner name."""
    if "Semgrep" in scanner or "semgrep" in scanner.lower():
        return [_from_semgrep(r, scanner) for r in raw_results]
    if "Bandit" in scanner or "bandit" in scanner.lower():
        return [_from_bandit(r, scanner) for r in raw_results]
    return []


# ---------------------------------------------------------------------------
# Scanner-specific normalisers
# ---------------------------------------------------------------------------

def _from_semgrep(r: dict, scanner: str) -> dict:
    extra     = r.get("extra", {})
    meta      = extra.get("metadata", {})
    sev_raw   = extra.get("severity", "WARNING")
    cwe_raw   = meta.get("cwe", [])
    cwe_id    = _extract_cwe(cwe_raw)

    return {
        "file":         r.get("path", ""),
        "line":         r.get("start", {}).get("line", 0),
        "col":          r.get("start", {}).get("col", 0),
        "vuln_type":    _slug(extra.get("check_id", "unknown")),
        "severity":     _SEV_MAP.get(sev_raw.upper(), "MEDIUM"),
        "scanner":      "semgrep",
        "rule_id":      extra.get("check_id", ""),
        "description":  extra.get("message", ""),
        "code_snippet": extra.get("lines", ""),
        "owasp_category": (_CWE_TO_OWASP.get(cwe_id, "") if cwe_id else
                           _meta_owasp(meta)),
        "cwe_id":       cwe_id,
    }


def _from_bandit(r: dict, scanner: str) -> dict:
    test_id   = r.get("test_id", "")
    cwe_info  = r.get("cwe", {})
    cwe_id    = f"CWE-{cwe_info.get('id', '')}" if cwe_info.get("id") else None

    return {
        "file":         r.get("filename", ""),
        "line":         r.get("line_number", 0),
        "col":          r.get("col_offset", 0),
        "vuln_type":    _slug(r.get("test_name", "unknown")),
        "severity":     _SEV_MAP.get(r.get("issue_severity", "M"), "MEDIUM"),
        "scanner":      "bandit",
        "rule_id":      test_id,
        "description":  r.get("issue_text", ""),
        "code_snippet": r.get("code", ""),
        "owasp_category": _CWE_TO_OWASP.get(cwe_id, "") if cwe_id else "",
        "cwe_id":       cwe_id,
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_cwe(cwe_raw: Any) -> str | None:
    """Parse CWE from semgrep metadata (may be str, list, or empty)."""
    if isinstance(cwe_raw, list):
        cwe_raw = cwe_raw[0] if cwe_raw else ""
    if isinstance(cwe_raw, str):
        m = re.search(r"CWE-\d+", cwe_raw, re.I)
        return m.group(0).upper() if m else None
    return None


def _meta_owasp(meta: dict) -> str:
    """Try to extract OWASP category directly from semgrep metadata."""
    owasp = meta.get("owasp", "")
    if isinstance(owasp, list):
        owasp = owasp[0] if owasp else ""
    m = re.search(r"A\d{2}", str(owasp))
    return m.group(0) if m else ""


def _slug(name: str) -> str:
    """Convert rule ID like python.flask.sql-injection → sql_injection."""
    tail = name.rsplit(".", 1)[-1]
    return re.sub(r"[-.]", "_", tail).lower()
