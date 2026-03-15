"""
Deduplication engine.

Problem: Semgrep + Bandit + custom rules all fire on the same line.

Solution: merge findings with the same (file, line, vuln_type) key.
The merged finding keeps the highest severity, lists all scanner names,
and takes the most descriptive description.
"""
from typing import Any


def deduplicate(findings: list[dict]) -> list[dict]:
    """
    Deduplicate findings on (file, line, vuln_type).

    Returns:
        Deduplicated list — one entry per unique location+type,
        with `detected_by` listing all scanners that flagged it.
    """
    _SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    seen: dict[tuple, dict] = {}

    for f in findings:
        key = (
            f.get("file", ""),
            f.get("line", 0),
            f.get("vuln_type", ""),
        )

        if key not in seen:
            seen[key] = {**f, "detected_by": [f.get("scanner", "unknown")]}
        else:
            existing = seen[key]

            # Accumulate scanner names
            scanner = f.get("scanner", "unknown")
            if scanner not in existing["detected_by"]:
                existing["detected_by"].append(scanner)

            # Keep highest severity
            new_sev = _SEV_ORDER.get(f.get("severity", "MEDIUM"), 2)
            old_sev = _SEV_ORDER.get(existing.get("severity", "MEDIUM"), 2)
            if new_sev > old_sev:
                existing["severity"] = f["severity"]

            # Keep the longer description
            if len(f.get("description", "")) > len(existing.get("description", "")):
                existing["description"] = f["description"]

            # Fill blanks (owasp_category, cwe_id) from whichever scanner provided them
            for field in ("owasp_category", "cwe_id", "rule_id"):
                if not existing.get(field) and f.get(field):
                    existing[field] = f[field]

    return list(seen.values())
