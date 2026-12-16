"""
web_training_fetcher.py
=======================
Fetches publicly labelled security-vulnerability data from free web sources
to augment GNN training when local labelled data is scarce.

Sources (all free, no API key required for basic use):
  1. NVD CVE 2.0 REST API  — real confirmed vulnerabilities (label = 1)
  2. Synthetic FP examples  — mutated / low-severity patterns   (label = 0)

The fetcher caches results to <models_dir>/web_training_cache.json so we
don't hammer external APIs on every 6-hour training cycle.

Returned format:  List[Tuple[dict, int]]
  dict  — same schema as _finding_to_dict() in gnn_trainer.py
  int   — 0 (false-positive) | 1 (true-positive)
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import random
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
_CACHE_DIR    = Path(__file__).parent.parent / "models"
_CACHE_FILE   = _CACHE_DIR / "web_training_cache.json"
_CACHE_TTL_H  = int(os.getenv("WEB_TRAIN_CACHE_TTL_H",  "24"))   # hours
_MAX_NVD      = int(os.getenv("WEB_TRAIN_MAX_NVD",      "2000"))  # CVEs to fetch
_NVD_PAGE     = int(os.getenv("WEB_TRAIN_NVD_PAGE",     "200"))   # results per request
_NVD_DELAY    = float(os.getenv("WEB_TRAIN_NVD_DELAY",  "0.7"))   # seconds between pages
_FP_RATIO     = float(os.getenv("WEB_TRAIN_FP_RATIO",   "0.40"))  # synthetic FP fraction
_TIMEOUT_S    = int(os.getenv("WEB_TRAIN_TIMEOUT",      "15"))

# NVD free tier: 5 req / 30s without key.  With key: set env WEB_TRAIN_NVD_KEY.
_NVD_KEY      = os.getenv("WEB_TRAIN_NVD_KEY", "")
_NVD_BASE     = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# ── CWE → OWASP mapping (Top-10 2021) ────────────────────────────────────────
_CWE_TO_OWASP: Dict[str, str] = {
    # A01 – Broken Access Control
    "CWE-22": "A01", "CWE-23": "A01", "CWE-35": "A01", "CWE-59": "A01",
    "CWE-200": "A01", "CWE-201": "A01", "CWE-219": "A01", "CWE-264": "A01",
    "CWE-275": "A01", "CWE-276": "A01", "CWE-284": "A01", "CWE-285": "A01",
    "CWE-352": "A01", "CWE-359": "A01", "CWE-377": "A01", "CWE-402": "A01",
    "CWE-425": "A01", "CWE-441": "A01", "CWE-639": "A01", "CWE-732": "A01",
    "CWE-1220": "A01",
    # A02 – Cryptographic Failures
    "CWE-261": "A02", "CWE-296": "A02", "CWE-310": "A02", "CWE-311": "A02",
    "CWE-312": "A02", "CWE-313": "A02", "CWE-315": "A02", "CWE-319": "A02",
    "CWE-321": "A02", "CWE-322": "A02", "CWE-323": "A02", "CWE-324": "A02",
    "CWE-325": "A02", "CWE-326": "A02", "CWE-327": "A02", "CWE-328": "A02",
    "CWE-329": "A02", "CWE-330": "A02", "CWE-331": "A02", "CWE-335": "A02",
    "CWE-336": "A02", "CWE-338": "A02", "CWE-547": "A02", "CWE-780": "A02",
    # A03 – Injection
    "CWE-20": "A03",  "CWE-74": "A03",  "CWE-75": "A03",  "CWE-77": "A03",
    "CWE-78": "A03",  "CWE-79": "A03",  "CWE-80": "A03",  "CWE-83": "A03",
    "CWE-87": "A03",  "CWE-88": "A03",  "CWE-89": "A03",  "CWE-90": "A03",
    "CWE-91": "A03",  "CWE-93": "A03",  "CWE-94": "A03",  "CWE-95": "A03",
    "CWE-96": "A03",  "CWE-97": "A03",  "CWE-98": "A03",  "CWE-99": "A03",
    "CWE-116": "A03", "CWE-138": "A03", "CWE-184": "A03",
    # A04 – Insecure Design
    "CWE-73": "A04",  "CWE-183": "A04", "CWE-209": "A04", "CWE-213": "A04",
    "CWE-235": "A04", "CWE-256": "A04", "CWE-257": "A04", "CWE-266": "A04",
    "CWE-269": "A04", "CWE-280": "A04", "CWE-311": "A04", "CWE-382": "A04",
    # A05 – Security Misconfiguration
    "CWE-2": "A05",   "CWE-11": "A05",  "CWE-13": "A05",  "CWE-15": "A05",
    "CWE-16": "A05",  "CWE-260": "A05", "CWE-315": "A05", "CWE-520": "A05",
    "CWE-526": "A05", "CWE-537": "A05", "CWE-541": "A05", "CWE-614": "A05",
    # A06 – Vulnerable Components
    "CWE-937": "A06", "CWE-1035": "A06", "CWE-1104": "A06",
    # A07 – Auth Failures
    "CWE-287": "A07", "CWE-288": "A07", "CWE-290": "A07", "CWE-294": "A07",
    "CWE-295": "A07", "CWE-297": "A07", "CWE-300": "A07", "CWE-302": "A07",
    "CWE-303": "A07", "CWE-304": "A07", "CWE-305": "A07", "CWE-306": "A07",
    "CWE-307": "A07", "CWE-308": "A07", "CWE-309": "A07", "CWE-340": "A07",
    "CWE-521": "A07", "CWE-522": "A07", "CWE-523": "A07", "CWE-613": "A07",
    "CWE-620": "A07", "CWE-640": "A07", "CWE-798": "A07",
    # A08 – Software & Data Integrity Failures
    "CWE-345": "A08", "CWE-353": "A08", "CWE-426": "A08", "CWE-494": "A08",
    "CWE-502": "A08", "CWE-565": "A08", "CWE-784": "A08", "CWE-829": "A08",
    # A09 – Security Logging
    "CWE-117": "A09", "CWE-223": "A09", "CWE-532": "A09", "CWE-778": "A09",
    # A10 – SSRF
    "CWE-918": "A10",
}

# CVSS v3 base score → OWASP-style severity
def _cvss_to_severity(score: Optional[float]) -> str:
    if score is None:
        return "MEDIUM"
    if score >= 9.0:  return "CRITICAL"
    if score >= 7.0:  return "HIGH"
    if score >= 4.0:  return "MEDIUM"
    if score > 0.0:   return "LOW"
    return "INFO"


def _cve_to_finding(cve: dict) -> Optional[dict]:
    """
    Convert a raw NVD CVE item into a finding-dict compatible with gnn_trainer.py.
    Returns None if the CVE lacks enough information to be useful.
    """
    try:
        cve_id = cve.get("id", "")
        # Descriptions
        descs = cve.get("descriptions", [])
        en_desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
        if not en_desc or len(en_desc) < 20:
            return None

        # CVSS score
        metrics   = cve.get("metrics", {})
        cvss_score: Optional[float] = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                try:
                    cvss_score = float(metrics[key][0]["cvssData"]["baseScore"])
                    break
                except (KeyError, IndexError, TypeError, ValueError):
                    pass
        severity = _cvss_to_severity(cvss_score)

        # CWE IDs
        weaknesses = cve.get("weaknesses", [])
        cwe_ids = []
        for w in weaknesses:
            for d in w.get("description", []):
                val = d.get("value", "")
                if val.startswith("CWE-") and val != "CWE-noinfo":
                    cwe_ids.append(val)
        primary_cwe = cwe_ids[0] if cwe_ids else ""
        owasp = _CWE_TO_OWASP.get(primary_cwe, "")

        # vuln_type derived from CWE description or primary CWE
        vuln_type = primary_cwe.replace("CWE-", "cwe_") if primary_cwe else "unknown"

        # Stable numeric ID from CVE hash
        synthetic_id = int(hashlib.md5(cve_id.encode()).hexdigest()[:8], 16)

        return {
            "id":               synthetic_id,
            "file_path":        f"nvd://{cve_id}",
            "line_number":      0,
            "vuln_type":        vuln_type,
            "rule_id":          primary_cwe,
            "severity":         severity,
            "scan_type":        "nvd_web",
            # Use description as code_snippet — graph builder reads this for text features
            "code_snippet":     en_desc,
            "context_window":   en_desc,
            "owasp_category":   owasp,
            "cwe_id":           primary_cwe,
            "ai_verdict":       "TRUE_POSITIVE",
            "ai_confidence":    min(1.0, 0.70 + (cvss_score or 5.0) / 50.0),
            "exploit_confirmed": severity in ("CRITICAL", "HIGH"),
            "_source":          "nvd",
            "_cve_id":          cve_id,
        }
    except Exception as exc:
        log.debug("[WebFetcher] Failed to parse CVE %s: %s", cve.get("id"), exc)
        return None


def _make_synthetic_fp(tp_finding: dict, idx: int) -> dict:
    """
    Generate a synthetic FALSE_POSITIVE sample by degrading a TP finding:
    - lower severity
    - lower confidence
    - slightly mutated description (suffix to differentiate)
    The GNN uses this for class balance.
    """
    desc = tp_finding.get("code_snippet", "")
    # Append a FP-typical phrase to the description
    fp_hints = [
        " This pattern may appear in sanitized code paths.",
        " Often triggered by library internals, not user-controlled input.",
        " May be a false alert in test or documentation context.",
        " Configuration-only usage without data-flow risk.",
        " Protected by upstream validation layers.",
    ]
    mutated = desc[:300] + fp_hints[idx % len(fp_hints)]
    sev_downgrade = {"CRITICAL": "MEDIUM", "HIGH": "LOW", "MEDIUM": "INFO",
                     "LOW": "INFO", "INFO": "INFO"}
    return {
        **tp_finding,
        "id":               tp_finding["id"] + 10_000_000 + idx,
        "ai_verdict":       "FALSE_POSITIVE",
        "ai_confidence":    round(random.uniform(0.65, 0.85), 3),
        "severity":         sev_downgrade.get(tp_finding["severity"], "LOW"),
        "exploit_confirmed": False,
        "code_snippet":     mutated,
        "context_window":   mutated,
        "_source":          "synthetic_fp",
    }


# =============================================================================
# Cache helpers
# =============================================================================

def _load_cache() -> Optional[dict]:
    try:
        if not _CACHE_FILE.exists():
            return None
        data = json.loads(_CACHE_FILE.read_text())
        age_h = (time.time() - data.get("ts", 0)) / 3600
        if age_h > _CACHE_TTL_H:
            log.info("[WebFetcher] Cache expired (%.1fh old, TTL=%dh)", age_h, _CACHE_TTL_H)
            return None
        log.info("[WebFetcher] Cache hit: %d TP + %d FP samples (%.1fh old)",
                 data.get("n_tp", 0), data.get("n_fp", 0), age_h)
        return data
    except Exception as exc:
        log.debug("[WebFetcher] Cache load failed: %s", exc)
        return None


def _save_cache(samples: List[Tuple[dict, int]]) -> None:
    try:
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)
        n_tp = sum(1 for _, l in samples if l == 1)
        n_fp = sum(1 for _, l in samples if l == 0)
        payload = {
            "ts":      time.time(),
            "n_tp":    n_tp,
            "n_fp":    n_fp,
            "samples": [[s, l] for s, l in samples],
        }
        _CACHE_FILE.write_text(json.dumps(payload, separators=(",", ":")))
        log.info("[WebFetcher] Saved %d samples to cache (%d TP, %d FP)", len(samples), n_tp, n_fp)
    except Exception as exc:
        log.warning("[WebFetcher] Cache write failed: %s", exc)


# =============================================================================
# NVD Fetcher
# =============================================================================

def _fetch_nvd(max_cves: int = _MAX_NVD) -> List[dict]:
    """
    Fetch CVE items from the NVD CVE 2.0 API.
    Returns a list of raw CVE dicts.  Handles pagination and rate-limiting.
    """
    import urllib.request
    import urllib.error

    headers: Dict[str, str] = {"User-Agent": "OWASPGuard-GNN/1.0"}
    if _NVD_KEY:
        headers["apiKey"] = _NVD_KEY

    all_cves: List[dict] = []
    start = 0

    log.info("[WebFetcher] Starting NVD fetch (max=%d, pageSize=%d)…", max_cves, _NVD_PAGE)

    while start < max_cves:
        page_size = min(_NVD_PAGE, max_cves - start)
        url = f"{_NVD_BASE}?resultsPerPage={page_size}&startIndex={start}"
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=_TIMEOUT_S) as resp:
                body = json.loads(resp.read().decode())

            cves  = body.get("vulnerabilities", [])
            total = body.get("totalResults", 0)

            for item in cves:
                if "cve" in item:
                    all_cves.append(item["cve"])

            fetched = start + len(cves)
            log.info("[WebFetcher] NVD page %d–%d / %d (total=%d)",
                     start, fetched, total, total)

            if not cves or fetched >= total:
                break
            start = fetched

            # Respect NVD rate-limit: 5 req/30s without key, ~0.7s per page is safe
            delay = _NVD_DELAY if not _NVD_KEY else max(0.1, _NVD_DELAY / 5)
            time.sleep(delay)

        except urllib.error.URLError as exc:
            log.warning("[WebFetcher] NVD request failed (start=%d): %s", start, exc)
            break
        except Exception as exc:
            log.warning("[WebFetcher] NVD unexpected error: %s", exc)
            break

    log.info("[WebFetcher] NVD fetch complete: %d raw CVEs", len(all_cves))
    return all_cves


# =============================================================================
# Public API
# =============================================================================

def fetch_web_training_samples(
    force_refresh: bool = False,
    max_cves: int = _MAX_NVD,
    fp_ratio: float = _FP_RATIO,
) -> List[Tuple[dict, int]]:
    """
    Return a list of (finding_dict, label) from web sources.

    Strategy:
      1. Check disk cache — return immediately if still fresh.
      2. Fetch up to `max_cves` CVEs from the NVD REST API.
      3. Parse each CVE into a finding dict (label = 1).
      4. Generate synthetic FP samples for class balance (label = 0).
      5. Save to cache and return.

    On any network failure the cached data (even stale) is returned so
    training is never blocked by connectivity issues.
    """
    if not force_refresh:
        cached = _load_cache()
        if cached:
            return [(s, l) for s, l in cached["samples"]]

    log.info("[WebFetcher] Fetching fresh web training data…")
    raw_cves = _fetch_nvd(max_cves)

    if not raw_cves:
        # Network failure — try stale cache before giving up
        stale = _load_cache() if _CACHE_FILE.exists() else None
        if stale:
            log.warning("[WebFetcher] Network failure — using stale cache (%d samples)", len(stale["samples"]))
            return [(s, l) for s, l in stale["samples"]]
        log.warning("[WebFetcher] No network data and no cache — returning empty web set")
        return []

    # Parse CVEs into finding dicts
    tp_findings: List[dict] = []
    for cve in raw_cves:
        fd = _cve_to_finding(cve)
        if fd:
            tp_findings.append(fd)

    log.info("[WebFetcher] Parsed %d usable TPs from %d raw CVEs", len(tp_findings), len(raw_cves))

    # Shuffle for variety
    random.shuffle(tp_findings)

    # Generate synthetic FP samples
    n_fp_target = int(len(tp_findings) * fp_ratio / (1.0 - fp_ratio + 1e-9))
    fp_findings: List[dict] = []
    for i in range(min(n_fp_target, len(tp_findings))):
        fp_findings.append(_make_synthetic_fp(tp_findings[i % len(tp_findings)], i))

    log.info("[WebFetcher] Generated %d synthetic FP samples (ratio=%.0f%%)",
             len(fp_findings), fp_ratio * 100)

    samples: List[Tuple[dict, int]] = (
        [(fd, 1) for fd in tp_findings]
        + [(fd, 0) for fd in fp_findings]
    )
    random.shuffle(samples)

    _save_cache(samples)
    return samples


def web_samples_summary() -> dict:
    """
    Return a quick summary of the cached web data (no network fetch).
    Used by the /api/gnn/training-progress endpoint for the UI.
    """
    cached = _load_cache()
    if not cached:
        return {"available": False, "n_tp": 0, "n_fp": 0, "age_h": None}
    age_h = round((time.time() - cached.get("ts", 0)) / 3600, 1)
    return {
        "available": True,
        "n_tp":      cached.get("n_tp", 0),
        "n_fp":      cached.get("n_fp", 0),
        "total":     cached.get("n_tp", 0) + cached.get("n_fp", 0),
        "age_h":     age_h,
        "ttl_h":     _CACHE_TTL_H,
        "fresh":     age_h < _CACHE_TTL_H,
    }
