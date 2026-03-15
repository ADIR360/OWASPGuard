"""
NVD (National Vulnerability Database) CVE fetcher.

Fetches recent CVEs from the NVD API v2.0 and stores them in the DB.
API documentation: https://nvd.nist.gov/developers/vulnerabilities

Rate limits:
  - Without API key: 5 requests / 30 seconds
  - With API key:    50 requests / 30 seconds (set NVD_API_KEY env var)
"""
import os
import time
import logging
import requests
from datetime import datetime, timezone, timedelta
from typing import Optional

log = logging.getLogger(__name__)

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_DEFAULT_RESULTS_PER_PAGE = 2000
_RATE_LIMIT_DELAY = 6   # seconds between requests (without key)


class NVDFetcher:
    """Fetches recent CVEs from the NVD API and persists them to the DB."""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("NVD_API_KEY")
        self._session = requests.Session()
        if self.api_key:
            self._session.headers["apiKey"] = self.api_key

    def fetch_recent(self, days: int = 1) -> list[dict]:
        """
        Fetch CVEs published or modified in the last `days` days.

        Returns:
            List of normalized CVE dicts.
        """
        end_dt   = datetime.now(timezone.utc)
        start_dt = end_dt - timedelta(days=days)

        params = {
            "pubStartDate": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate":   end_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": _DEFAULT_RESULTS_PER_PAGE,
        }

        log.info("[NVD] Fetching CVEs for last %d day(s)...", days)
        all_vulns: list[dict] = []
        start_index = 0

        while True:
            params["startIndex"] = start_index
            try:
                resp = self._session.get(NVD_BASE, params=params, timeout=30)
                resp.raise_for_status()
                data = resp.json()
            except requests.RequestException as exc:
                log.error("[NVD] Request failed: %s", exc)
                break

            vulns = data.get("vulnerabilities", [])
            total = data.get("totalResults", 0)

            for item in vulns:
                normalized = self._normalize(item.get("cve", {}))
                if normalized:
                    all_vulns.append(normalized)

            start_index += len(vulns)
            log.info("[NVD] Fetched %d / %d", start_index, total)

            if start_index >= total:
                break

            # Respect rate limits
            delay = 1 if self.api_key else _RATE_LIMIT_DELAY
            time.sleep(delay)

        log.info("[NVD] Total CVEs fetched: %d", len(all_vulns))
        self._persist(all_vulns)
        return all_vulns

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _normalize(self, cve: dict) -> Optional[dict]:
        """Convert raw NVD CVE JSON into our unified schema."""
        cve_id = cve.get("id")
        if not cve_id:
            return None

        descriptions = cve.get("descriptions", [])
        en_desc = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "",
        )

        # CVSS score — prefer v3.1, fall back to v3.0, then v2
        metrics = cve.get("metrics", {})
        cvss_score, severity = None, None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key, [])
            if entries:
                data = entries[0].get("cvssData", {})
                cvss_score = data.get("baseScore")
                severity   = data.get("baseSeverity") or entries[0].get("baseSeverity")
                break

        # CWE IDs
        weaknesses = cve.get("weaknesses", [])
        cwe_ids = []
        for w in weaknesses:
            for d in w.get("description", []):
                val = d.get("value", "")
                if val.startswith("CWE-"):
                    cwe_ids.append(val)

        # Affected packages
        configs = cve.get("configurations", [])
        affected = []
        for cfg in configs:
            for node in cfg.get("nodes", []):
                for cpe in node.get("cpeMatch", []):
                    if cpe.get("vulnerable"):
                        affected.append(cpe.get("criteria", ""))

        return {
            "source":   "nvd",
            "entry_id": cve_id,
            "cwe_ids":  cwe_ids,
            "description": en_desc,
            "severity":    (severity or "").upper() or None,
            "cvss_score":  cvss_score,
            "affected_packages": affected[:20],   # cap to avoid huge rows
        }

    def _persist(self, vulns: list[dict]) -> None:
        """Upsert CVE records into the DB."""
        try:
            from db.models import SessionLocal, ThreatIntelEntry
            db = SessionLocal()
            try:
                for v in vulns:
                    existing = db.query(ThreatIntelEntry).filter_by(entry_id=v["entry_id"]).first()
                    if existing:
                        for k, val in v.items():
                            setattr(existing, k, val)
                    else:
                        db.add(ThreatIntelEntry(**v))
                db.commit()
                log.info("[NVD] Persisted %d CVEs to DB", len(vulns))
            finally:
                db.close()
        except Exception as exc:
            log.error("[NVD] DB persist failed: %s", exc)
