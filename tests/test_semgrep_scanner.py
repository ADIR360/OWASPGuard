import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from OWASPGuard.scanners.semgrep_scanner import SemgrepScanner, parse_semgrep_results


def test_parse_semgrep_results_normalizes_cwe_and_location(tmp_path):
    source_file = tmp_path / "src" / "app.py"
    source_file.parent.mkdir()
    report = {
        "results": [
            {
                "check_id": "python.flask.security.injection.sql-injection",
                "path": "src/app.py",
                "start": {"line": 12},
                "extra": {
                    "message": "User input reaches a SQL query.",
                    "severity": "ERROR",
                    "metadata": {
                        "cwe": ["CWE-89: SQL Injection"],
                        "owasp": ["A03:2021"],
                        "confidence": "HIGH",
                    },
                },
            }
        ],
        "errors": [],
    }

    findings = parse_semgrep_results(tmp_path, report)

    assert findings == [
        {
            "rule_id": "python.flask.security.injection.sql-injection",
            "scan_type": "SEMGREP",
            "file_path": str(source_file.resolve()),
            "line_number": 12,
            "type": "sql_injection",
            "vuln_type": "sql_injection",
            "severity": "HIGH",
            "confidence": "high",
            "description": "User input reaches a SQL query.",
            "recommendation": (
                "Review the Semgrep rule guidance and validate the data flow before remediation."
            ),
            "cwe": "CWE-89",
            "owasp_category": "A03",
        }
    ]


def test_rule_id_can_supply_vulnerability_type_when_cwe_metadata_is_broad(tmp_path):
    findings = parse_semgrep_results(
        tmp_path,
        {
            "results": [
                {
                    "check_id": (
                        "python.flask.security.injection.tainted-sql-string."
                        "tainted-sql-string"
                    ),
                    "path": "app.py",
                    "start": {"line": 7},
                    "extra": {
                        "severity": "ERROR",
                        "metadata": {"cwe": "CWE-704: Incorrect type conversion"},
                    },
                }
            ],
            "errors": [],
        },
    )

    assert findings[0]["cwe"] == "CWE-704"
    assert findings[0]["vuln_type"] == "sql_injection"


def test_semgrep_cli_uses_json_config_and_reports_findings(tmp_path, monkeypatch):
    import OWASPGuard.scanners.semgrep_scanner as semgrep_scanner

    command_record = {}
    report = {"results": [], "errors": []}
    monkeypatch.setattr(semgrep_scanner.shutil, "which", lambda _name: "/usr/bin/semgrep")

    def fake_run(command, **kwargs):
        command_record["command"] = command
        command_record["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=json.dumps(report), stderr="")

    monkeypatch.setattr(semgrep_scanner.subprocess, "run", fake_run)
    scanner = SemgrepScanner()

    assert scanner.scan_directory(tmp_path) == []
    assert command_record["command"][:5] == [
        "/usr/bin/semgrep",
        "scan",
        "--config",
        "p/owasp-top-ten",
        "--json",
    ]
    assert "--metrics=off" in command_record["command"]
    assert command_record["kwargs"]["check"] is False
    assert not command_record["kwargs"].get("shell", False)


def test_semgrep_cli_failure_is_not_silently_ignored(tmp_path, monkeypatch):
    import OWASPGuard.scanners.semgrep_scanner as semgrep_scanner

    monkeypatch.setattr(semgrep_scanner.shutil, "which", lambda _name: "/usr/bin/semgrep")
    monkeypatch.setattr(
        semgrep_scanner.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=2,
            stdout=json.dumps({"results": [], "errors": []}),
            stderr="invalid Semgrep config",
        ),
    )

    with pytest.raises(RuntimeError, match="Semgrep failed with exit code 2"):
        SemgrepScanner().scan_directory(tmp_path)


def test_semgrep_results_reject_missing_location(tmp_path):
    with pytest.raises(ValueError, match="no valid start line"):
        parse_semgrep_results(
            Path(tmp_path),
            {
                "results": [
                    {
                        "check_id": "rule.id",
                        "path": "app.py",
                        "start": {},
                        "extra": {},
                    }
                ]
            },
        )
