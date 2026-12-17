"""Run Semgrep and normalize its JSON output to OWASPGuard findings."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

_CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)
_OWASP_PATTERN = re.compile(r"\bA\d{2}\b", re.IGNORECASE)
_CWE_TYPES = {
    "CWE-22": "path_traversal",
    "CWE-78": "command_injection",
    "CWE-79": "xss",
    "CWE-89": "sql_injection",
    "CWE-94": "code_injection",
    "CWE-502": "unsafe_deserialization",
    "CWE-611": "xxe",
    "CWE-918": "ssrf",
    "CWE-1336": "ssti",
}
_RULE_TYPES = (
    (("sql_injection", "sql-injection", "tainted-sql-string", "sqli"), "sql_injection"),
    (("command_injection", "command-injection", "cmdi"), "command_injection"),
    (("cross_site_scripting", "cross-site-scripting", "xss"), "xss"),
    (("path_traversal", "path-traversal"), "path_traversal"),
    (("ssrf",), "ssrf"),
    (("deserialization", "unsafe_deser"), "unsafe_deserialization"),
    (("server_side_template", "ssti"), "ssti"),
    (("open_redirect", "open-redirect"), "open_redirect"),
)
_SEVERITY_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}


def _metadata_values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _cwe(metadata: dict[str, Any]) -> str:
    for key in ("cwe", "cwe_id"):
        for value in _metadata_values(metadata.get(key)):
            match = _CWE_PATTERN.search(value)
            if match:
                return match.group(0).upper()
    return ""


def _owasp_category(metadata: dict[str, Any]) -> str:
    for value in _metadata_values(metadata.get("owasp")):
        match = _OWASP_PATTERN.search(value)
        if match:
            return match.group(0).upper()
    return ""


def _finding_type(rule_id: str, cwe: str) -> str:
    normalized_rule_id = rule_id.lower()
    for markers, vuln_type in _RULE_TYPES:
        if any(marker in normalized_rule_id for marker in markers):
            return vuln_type
    if cwe in _CWE_TYPES:
        return _CWE_TYPES[cwe]
    normalized_rule_id = re.sub(r"[^a-zA-Z0-9_]+", "_", rule_id).strip("_")
    return f"semgrep_{normalized_rule_id.lower() or 'finding'}"


def parse_semgrep_results(project_path: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert Semgrep's stable JSON finding fields into OWASPGuard's schema."""
    results = report.get("results")
    if not isinstance(results, list) or not all(isinstance(item, dict) for item in results):
        raise ValueError("Semgrep JSON must contain a list of finding objects")

    project_root = project_path.resolve()
    findings = []
    for index, result in enumerate(results):
        extra = result.get("extra")
        start = result.get("start")
        raw_path = result.get("path")
        rule_id = result.get("check_id")
        if (
            not isinstance(extra, dict)
            or not isinstance(start, dict)
            or not isinstance(raw_path, str)
            or not isinstance(rule_id, str)
        ):
            raise ValueError(f"Malformed Semgrep finding at index {index}")

        try:
            line_number = int(start["line"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Semgrep finding {rule_id} has no valid start line") from exc
        if line_number < 1:
            raise ValueError(f"Semgrep finding {rule_id} has an invalid start line")

        finding_path = Path(raw_path)
        if not finding_path.is_absolute():
            finding_path = project_root / finding_path

        metadata = extra.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}

        cwe = _cwe(metadata)
        vuln_type = _finding_type(rule_id, cwe)
        raw_severity = str(extra.get("severity", "WARNING")).upper()
        raw_confidence = str(metadata.get("confidence", "MEDIUM")).upper()
        confidence = raw_confidence.lower() if raw_confidence in {"HIGH", "MEDIUM", "LOW"} else "medium"
        message = extra.get("message")
        finding = {
            "rule_id": rule_id,
            "scan_type": "SEMGREP",
            "file_path": str(finding_path.resolve()),
            "line_number": line_number,
            "type": vuln_type,
            "vuln_type": vuln_type,
            "severity": _SEVERITY_MAP.get(raw_severity, "MEDIUM"),
            "confidence": confidence,
            "description": message if isinstance(message, str) else rule_id,
            "recommendation": "Review the Semgrep rule guidance and validate the data flow before remediation.",
        }
        if cwe:
            finding["cwe"] = cwe
        owasp_category = _owasp_category(metadata)
        if owasp_category:
            finding["owasp_category"] = owasp_category
        findings.append(finding)

    return findings


class SemgrepScanner:
    """Invoke the Semgrep CLI with a public security ruleset."""

    def __init__(self) -> None:
        self.config = os.getenv("OWASPGUARD_SEMGREP_CONFIG", "p/owasp-top-ten").strip()
        try:
            self.timeout_seconds = int(os.getenv("OWASPGUARD_SEMGREP_TIMEOUT_SECONDS", "1200"))
        except ValueError as exc:
            raise ValueError("OWASPGUARD_SEMGREP_TIMEOUT_SECONDS must be an integer") from exc
        if not self.config:
            raise ValueError("OWASPGUARD_SEMGREP_CONFIG must not be empty")
        if self.timeout_seconds < 1:
            raise ValueError("OWASPGUARD_SEMGREP_TIMEOUT_SECONDS must be positive")
        self.last_errors = 0

    def scan_directory(self, project_path: str | Path) -> list[dict[str, Any]]:
        scan_target = Path(project_path).resolve()
        if not scan_target.exists():
            raise ValueError(f"Semgrep project path does not exist: {scan_target}")
        scan_root = scan_target if scan_target.is_dir() else scan_target.parent
        target_argument = "." if scan_target.is_dir() else scan_target.name

        executable = shutil.which("semgrep")
        if executable is None:
            local_executable = Path(sys.executable).with_name("semgrep")
            if os.name == "nt":
                local_executable = local_executable.with_suffix(".exe")
            if local_executable.is_file():
                executable = str(local_executable)
        if executable is None:
            raise RuntimeError(
                "Semgrep CLI is unavailable; install dependencies from "
                "OWASPGuard/requirements.txt"
            )

        command = [
            executable,
            "scan",
            "--config",
            self.config,
            "--json",
            "--metrics=off",
            "--quiet",
            target_argument,
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
                cwd=scan_root,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Semgrep scan exceeded {self.timeout_seconds} seconds"
            ) from exc
        except OSError as exc:
            raise RuntimeError("Could not start the Semgrep CLI") from exc

        try:
            report = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Semgrep returned invalid JSON (exit code {completed.returncode})"
            ) from exc
        if not isinstance(report, dict):
            raise ValueError("Semgrep JSON report must be an object")

        if completed.returncode not in {0, 1}:
            error_message = completed.stderr.strip()
            detail = f": {error_message[-1000:]}" if error_message else ""
            raise RuntimeError(
                f"Semgrep failed with exit code {completed.returncode}{detail}"
            )

        errors = report.get("errors", [])
        if not isinstance(errors, list):
            raise ValueError("Semgrep JSON errors field must be a list")
        self.last_errors = len(errors)
        if self.last_errors:
            print(
                f"[!] Semgrep reported {self.last_errors} scan error(s); "
                "results may be partial."
            )

        return parse_semgrep_results(scan_root, report)
