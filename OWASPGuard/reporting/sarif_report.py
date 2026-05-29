"""
SARIF 2.1.0 report generator for OWASPGuard.

SARIF (Static Analysis Results Interchange Format) is the standard accepted by:
  - GitHub Code Scanning (Advanced Security)
  - Azure DevOps Security
  - GitLab SAST
  - Visual Studio / VS Code Problems panel
  - SonarQube

Usage:
    from reporting.sarif_report import generate_sarif
    sarif_dict = generate_sarif(findings, repo_url="https://github.com/org/repo")
    with open("results.sarif", "w") as f:
        json.dump(sarif_dict, f, indent=2)
"""
import json
import hashlib
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional


# OWASP category → CWE mapping (most common categories)
_OWASP_TO_CWE: Dict[str, List[int]] = {
    "A01": [284, 285, 639],   # Broken Access Control
    "A02": [312, 326, 327],   # Cryptographic Failures
    "A03": [89, 78, 79, 94],  # Injection
    "A04": [400, 434, 602],   # Insecure Design
    "A05": [16, 209, 693],    # Security Misconfiguration
    "A06": [1104, 937],       # Vulnerable Components
    "A07": [287, 306, 522],   # Auth Failures
    "A08": [502, 915],        # Data Integrity
    "A09": [117, 778],        # Logging Failures
    "A10": [918],             # SSRF
}

_SEVERITY_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH":     "error",
    "MEDIUM":   "warning",
    "LOW":      "note",
    "INFO":     "none",
}

_SEVERITY_TO_SCORE = {
    "CRITICAL": 9.5,
    "HIGH":     7.5,
    "MEDIUM":   5.0,
    "LOW":      2.5,
    "INFO":     0.5,
}


def _rule_from_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    """Build a SARIF rule descriptor from a finding."""
    rule_id    = f.get("rule_id") or f.get("vuln_type") or "OWASPGUARD-UNKNOWN"
    severity   = f.get("severity", "MEDIUM").upper()
    owasp_cat  = f.get("owasp_category", "")
    cwe_ids    = _OWASP_TO_CWE.get(owasp_cat, [])
    score      = f.get("severity_score") or _SEVERITY_TO_SCORE.get(severity, 5.0)
    description = f.get("description", rule_id)[:1000]
    recommendation = f.get("remediation") or f.get("recommendation") or ""

    rule: Dict[str, Any] = {
        "id": rule_id,
        "name": rule_id.replace("_", " ").replace("-", " ").title(),
        "shortDescription": {"text": description[:200]},
        "fullDescription":  {"text": description},
        "helpUri": f"https://owasp.org/Top10/{owasp_cat}/" if owasp_cat else
                   "https://owasp.org/Top10/",
        "help": {"text": recommendation, "markdown": recommendation},
        "defaultConfiguration": {
            "level": _SEVERITY_TO_LEVEL.get(severity, "warning"),
        },
        "properties": {
            "tags":          ["security", f"owasp:{owasp_cat}"] if owasp_cat else ["security"],
            "precision":     "medium",
            "problem.severity": severity.lower(),
            "security-severity": str(score),
        },
    }
    if cwe_ids:
        rule["properties"]["cwe"] = [f"CWE-{c}" for c in cwe_ids]

    return rule


def _result_from_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    """Build a SARIF result from a finding."""
    rule_id   = f.get("rule_id") or f.get("vuln_type") or "OWASPGUARD-UNKNOWN"
    severity  = f.get("severity", "MEDIUM").upper()
    file_path = (f.get("file_path") or "").lstrip("/")
    line      = max(1, int(f.get("line_number") or 1))
    end_line  = max(line, int(f.get("end_line") or line))

    # Rich message: prefer AI reasoning, fall back to description
    msg_text = (f.get("ai_reasoning") or f.get("description") or rule_id)[:1000]

    # Fingerprint: stable across re-scans (file + line + rule)
    fp_input = f"{file_path}:{line}:{rule_id}"
    fingerprint = hashlib.sha256(fp_input.encode()).hexdigest()

    result: Dict[str, Any] = {
        "ruleId": rule_id,
        "level": _SEVERITY_TO_LEVEL.get(severity, "warning"),
        "message": {"text": msg_text},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {
                    "uri": file_path,
                    "uriBaseId": "%SRCROOT%",
                },
                "region": {
                    "startLine":   line,
                    "endLine":     end_line,
                    "startColumn": int(f.get("start_column") or 1),
                },
            },
        }],
        "fingerprints": {
            "owaspguard/v1": fingerprint,
        },
        "properties": {
            "owasp_category":   f.get("owasp_category", ""),
            "scan_type":        f.get("scan_type", "SAST"),
            "ai_verdict":       f.get("ai_verdict", ""),
            "ai_confidence":    str(f.get("ai_confidence") or ""),
            "gnn_score":        str(f.get("gnn_score") or ""),
            "severity_score":   str(f.get("severity_score") or ""),
            "cve_id":           f.get("cve_id") or "",
            "package":          f.get("package") or "",
        },
    }

    # Code flow (taint trace) if available
    code_flow = f.get("taint_flow") or f.get("data_flow")
    if code_flow and isinstance(code_flow, list):
        thread_flows = [{"locations": [{
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": step.get("file", file_path), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": max(1, int(step.get("line", line)))},
                },
                "message": {"text": step.get("label", "")},
            },
        }]} for step in code_flow]
        result["codeFlows"] = [{"message": {"text": "Taint flow"}, "threadFlows": thread_flows}]

    # Suppression if auto-suppressed
    if f.get("suppressed") or f.get("ai_verdict") == "FALSE_POSITIVE":
        result["suppressions"] = [{
            "kind": "inSource",
            "justification": f.get("suppression_reason") or "Auto-suppressed by OWASPGuard AI",
        }]

    return result


def generate_sarif(
    findings:  List[Dict[str, Any]],
    repo_url:  str = "",
    tool_version: str = "2.0",
) -> Dict[str, Any]:
    """Generate a SARIF 2.1.0 document from OWASPGuard findings.

    Args:
        findings:     List of finding dicts from the scan pipeline.
        repo_url:     Repository URL for the `versionControlProvenance` field.
        tool_version: OWASPGuard version string.

    Returns:
        SARIF document as a Python dict (JSON-serialisable).
    """
    # Build unique rule table
    rules: Dict[str, Dict] = {}
    results: List[Dict]    = []

    for f in findings:
        rule_id = f.get("rule_id") or f.get("vuln_type") or "OWASPGUARD-UNKNOWN"
        if rule_id not in rules:
            rules[rule_id] = _rule_from_finding(f)
        results.append(_result_from_finding(f))

    sarif: Dict[str, Any] = {
        "version": "2.1.0",
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name":            "OWASPGuard",
                    "version":         tool_version,
                    "informationUri":  "https://github.com/ADIR360/OWASPGuard",
                    "organization":    "ADIR360",
                    "rules":           list(rules.values()),
                    "properties": {
                        "scanTypes": ["SAST", "SCA", "Secrets", "IaC", "CI/CD"],
                    },
                },
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "toolExecutionNotifications": [],
            }],
            "columnKind": "utf16CodeUnits",
        }],
    }

    # Add repository provenance if URL provided
    if repo_url:
        sarif["runs"][0]["versionControlProvenance"] = [{
            "repositoryUri": repo_url,
            "revisionId":    "",
            "branch":        "",
        }]

    return sarif


def sarif_to_json(findings: List[Dict[str, Any]], **kwargs) -> str:
    """Convenience: return SARIF as a formatted JSON string."""
    return json.dumps(generate_sarif(findings, **kwargs), indent=2, ensure_ascii=False)
