from datetime import datetime, timedelta
from io import BytesIO
from types import SimpleNamespace
import zipfile

from OWASPGuard.cli.github_actions_scan import sanitize_report


def test_sanitize_report_excludes_source_and_secret_values():
    report = sanitize_report(
        "secrets",
        {
            "stats": {"files_scanned": 4, "findings_count": 1, "internal_path": "/runner"},
            "findings": [
                {
                    "rule_id": "A02-SECRET-TOKEN-1",
                    "type": "hardcoded_token",
                    "severity": "HIGH",
                    "file_path": "src/config.py",
                    "line_number": 12,
                    "recommendation": "Load this value from a secret manager.",
                    "line_content": "token = 'sensitive-value'",
                    "match": "sensitive-value",
                    "description": "Raw source context",
                }
            ],
        },
    )

    assert report["component"] == "secrets"
    assert report["stats"] == {"files_scanned": 4, "findings_count": 1}
    assert report["findings"] == [
        {
            "rule_id": "A02-SECRET-TOKEN-1",
            "type": "hardcoded_token",
            "severity": "HIGH",
            "file_path": "src/config.py",
            "line_number": 12,
            "recommendation": "Load this value from a secret manager.",
        }
    ]


def test_sanitize_report_rejects_malformed_findings():
    try:
        sanitize_report("sast", {"findings": "not-a-list"})
    except ValueError as exc:
        assert "list of finding objects" in str(exc)
    else:
        raise AssertionError("Malformed scan results should be rejected")


def test_sanitize_report_keeps_cwe_and_gnn_run_metadata():
    report = sanitize_report(
        "gnn",
        {
            "stats": {
                "gnn_meta": {
                    "gnn_files_scanned": 5,
                    "gnn_findings_emitted": 2,
                    "gnn_findings_added": 1,
                    "gnn_findings_deduplicated": 1,
                    "gnn_code_findings_suppressed": 1,
                    "gnn_semgrep_findings_suppressed": 1,
                    "gnn_model_version": "gcn-learned-v4",
                    "gnn_learned_model_loaded": True,
                    "private_path": "/runner/private",
                },
                "semgrep_findings_count": 4,
            },
            "findings": [
                {
                    "rule_id": "GNN-sql-injection",
                    "cwe": "CWE-89",
                    "traversal_path": [{"token": "private source text"}],
                }
            ],
            "combined_findings": [
                {"rule_id": "GNN-sql-injection", "cwe": "CWE-89", "line_content": "private"}
            ],
            "suppressed_findings": [
                {
                    "rule_id": "semgrep.sql",
                    "scan_type": "SEMGREP",
                    "file_path": "app.py",
                    "line_number": 8,
                    "cwe": "CWE-89",
                    "gnn_filter_status": "suppressed_low_confidence",
                    "gnn_filter_match_basis": "cwe",
                    "gnn_filter_cwe": "CWE-89",
                    "gnn_filter_vuln_type": "sql_injection",
                    "gnn_filter_sink_line": 8,
                    "gnn_filter_confidence": 0.4,
                    "secret": "excluded",
                }
            ],
        },
    )

    assert report["stats"]["gnn_meta"] == {
        "gnn_files_scanned": 5,
        "gnn_findings_emitted": 2,
        "gnn_findings_added": 1,
        "gnn_findings_deduplicated": 1,
        "gnn_code_findings_suppressed": 1,
        "gnn_semgrep_findings_suppressed": 1,
        "gnn_model_version": "gcn-learned-v4",
        "gnn_learned_model_loaded": True,
    }
    assert report["stats"]["semgrep_findings_count"] == 4
    assert report["findings"] == [
        {"rule_id": "GNN-sql-injection", "cwe": "CWE-89"}
    ]
    assert report["combined_findings"] == [
        {"rule_id": "GNN-sql-injection", "cwe": "CWE-89"}
    ]
    assert report["suppressed_findings"] == [
        {
            "rule_id": "semgrep.sql",
            "scan_type": "SEMGREP",
            "file_path": "app.py",
            "line_number": 8,
            "cwe": "CWE-89",
            "gnn_filter_status": "suppressed_low_confidence",
            "gnn_filter_match_basis": "cwe",
            "gnn_filter_cwe": "CWE-89",
            "gnn_filter_vuln_type": "sql_injection",
            "gnn_filter_sink_line": 8,
            "gnn_filter_confidence": 0.4,
        }
    ]


def test_sanitize_report_keeps_osv_refresh_status():
    report = sanitize_report(
        "sca",
        {
            "stats": {
                "osv_update_status": {
                    "PyPI": {"status": "updated", "updated_at": "2026-12-17T00:00:00"},
                    "npm": {"status": "current"},
                    "Maven": {"status": "failed", "error": "Timeout"},
                }
            },
            "findings": [],
        },
    )

    assert report["stats"]["osv_update_status"]["PyPI"]["status"] == "updated"
    assert report["stats"]["osv_update_status"]["Maven"]["status"] == "failed"


def test_gnn_action_report_contains_only_gnn_findings(tmp_path, monkeypatch):
    import sys

    from OWASPGuard.cli import github_actions_scan

    class FakeOrchestrator:
        def __init__(self, **_kwargs):
            self.gnn_findings = [{"scan_type": "GNN", "cwe": "CWE-89"}]

        def scan_component(self, _component, prior_findings=None):
            return {
                "findings": list(prior_findings or []) + [
                    {"scan_type": "GNN", "cwe": "CWE-89"}
                ],
                "stats": {},
                "categorized": {},
            }

    monkeypatch.setenv("OWASPGUARD_GNN_ENABLED", "true")
    monkeypatch.setitem(
        sys.modules,
        "core.orchestrator",
        SimpleNamespace(ScanOrchestrator=FakeOrchestrator),
    )
    results = github_actions_scan.run_component(
        "gnn",
        tmp_path,
        prior_findings=[{"rule_id": "SAST-1"}],
    )

    assert results["findings"] == [{"scan_type": "GNN", "cwe": "CWE-89"}]
    assert results["combined_findings"] == [
        {"rule_id": "SAST-1", "scan_type": "SAST"},
        {"scan_type": "GNN", "cwe": "CWE-89"},
    ]
    assert results["stats"]["findings_count"] == 1


def test_gnn_suppresses_matching_low_confidence_code_findings_only(tmp_path, monkeypatch):
    from core import orchestrator

    source_file = tmp_path / "app.py"
    source_file.write_text("query = build_query(user_input)\n", encoding="utf-8")
    monkeypatch.setenv("OWASPGUARD_GNN_ENABLED", "true")
    monkeypatch.setattr(orchestrator, "GNN_ENABLED", True)
    monkeypatch.setattr(orchestrator, "GNN_AVAILABLE", True)
    monkeypatch.setattr(
        orchestrator,
        "scan_directory_gnn",
        lambda *_args, **_kwargs: (
            [],
            {
                "gnn_files_scanned": 1,
                "gnn_filter_candidates": [
                    {
                        "file_path": str(source_file),
                        "line_number": 2,
                        "path_lines": [1, 2],
                        "cwe": "CWE-89",
                        "vuln_type": "sql_injection",
                        "confidence": 0.42,
                        "threshold": 0.65,
                    }
                ],
            },
        ),
    )

    scanner = orchestrator.ScanOrchestrator(
        project_path=str(tmp_path),
        components={"gnn"},
    )
    result = scanner.scan_component(
        "gnn",
        prior_findings=[
            {
                "scan_type": "SEMGREP",
                "rule_id": "semgrep.sql",
                "file_path": str(source_file),
                "line_number": 1,
                "type": "sql_injection",
                "cwe": "CWE-704",
                "severity": "HIGH",
            },
            {
                "scan_type": "SEMGREP",
                "rule_id": "semgrep.xss",
                "file_path": str(source_file),
                "line_number": 1,
                "type": "xss",
                "cwe": "CWE-79",
                "severity": "HIGH",
            },
            {
                "scan_type": "SEMGREP",
                "rule_id": "semgrep.other-line",
                "file_path": str(source_file),
                "line_number": 3,
                "type": "sql_injection",
                "cwe": "CWE-89",
                "severity": "HIGH",
            },
            {
                "scan_type": "SAST",
                "rule_id": "owasp.sql",
                "file_path": str(source_file),
                "line_number": 1,
                "type": "sql_injection",
                "cwe": "CWE-89",
                "severity": "HIGH",
            },
            {
                "scan_type": "SECRETS",
                "rule_id": "secret.sql-like",
                "file_path": str(source_file),
                "line_number": 1,
                "type": "sql_injection",
                "cwe": "CWE-89",
                "severity": "HIGH",
            },
        ],
    )

    assert {finding["rule_id"] for finding in result["findings"]} == {
        "semgrep.xss",
        "semgrep.other-line",
        "secret.sql-like",
    }
    assert result["suppressed_findings"] == [
        {
            "rule_id": "semgrep.sql",
            "scan_type": "SEMGREP",
            "file_path": str(source_file),
            "line_number": 1,
            "cwe": "CWE-704",
            "severity": "HIGH",
            "gnn_filter_status": "suppressed_low_confidence",
            "gnn_filter_match_basis": "vulnerability_type",
            "gnn_filter_cwe": "CWE-89",
            "gnn_filter_vuln_type": "sql_injection",
            "gnn_filter_sink_line": 2,
            "gnn_filter_confidence": 0.42,
            "gnn_filter_threshold": 0.65,
        },
        {
            "rule_id": "owasp.sql",
            "scan_type": "SAST",
            "file_path": str(source_file),
            "line_number": 1,
            "cwe": "CWE-89",
            "severity": "HIGH",
            "gnn_filter_status": "suppressed_low_confidence",
            "gnn_filter_match_basis": "cwe",
            "gnn_filter_cwe": "CWE-89",
            "gnn_filter_vuln_type": "sql_injection",
            "gnn_filter_sink_line": 2,
            "gnn_filter_confidence": 0.42,
            "gnn_filter_threshold": 0.65,
        },
    ]
    assert result["stats"]["gnn_meta"]["gnn_code_findings_suppressed"] == 2
    assert result["stats"]["gnn_meta"]["gnn_semgrep_findings_suppressed"] == 1


def test_gnn_component_runs_when_explicitly_selected_and_surfaces_errors(tmp_path, monkeypatch):
    from core import orchestrator

    monkeypatch.setenv("OWASPGUARD_GNN_ENABLED", "false")
    monkeypatch.setattr(orchestrator, "GNN_ENABLED", False)
    monkeypatch.setattr(orchestrator, "GNN_AVAILABLE", True)
    monkeypatch.setattr(
        orchestrator,
        "scan_directory_gnn",
        lambda *_args, **_kwargs: ([], {"gnn_files_scanned": 1}),
    )

    scanner = orchestrator.ScanOrchestrator(
        project_path=str(tmp_path),
        components={"gnn"},
    )
    result = scanner.scan_component("gnn")
    assert result["stats"]["findings_count"] == 0
    assert result["stats"]["gnn_meta"]["gnn_files_scanned"] == 1
    assert result["stats"]["gnn_meta"]["gnn_findings_added"] == 0

    def fail_scan(*_args, **_kwargs):
        raise ValueError("scanner dependency is missing")

    monkeypatch.setattr(orchestrator, "scan_directory_gnn", fail_scan)
    try:
        scanner.scan_component("gnn")
    except RuntimeError as exc:
        assert "GNN component scan failed" in str(exc)
    else:
        raise AssertionError("GNN component failures should fail the scan")


def test_scan_service_runs_selected_components_in_pipeline_order(tmp_path, monkeypatch):
    from core import scan_service

    calls = {}

    class FakeOrchestrator:
        def __init__(self, **kwargs):
            calls["enabled"] = kwargs["components"]

        def scan_components(self, components):
            calls["components"] = components
            return {"findings": [], "stats": {}, "categorized": {}}

    monkeypatch.setattr(scan_service, "ScanOrchestrator", FakeOrchestrator)
    result = scan_service.run_scan(
        str(tmp_path),
        components=["gnn", "sast", "sast"],
    )

    assert calls["enabled"] == {"gnn", "sast"}
    assert calls["components"] == ["sast", "gnn"]
    assert result["findings"] == []


def test_osv_database_refreshes_when_cached_feed_is_stale(tmp_path, monkeypatch):
    from scanners.sca import osv_database

    database_path = tmp_path / "osv.db"
    original_update = osv_database.OSVDatabase.update_from_osv
    monkeypatch.setattr(
        osv_database.OSVDatabase,
        "update_from_osv",
        lambda self, force=False: setattr(self, "update_status", {}),
    )
    database = osv_database.OSVDatabase(str(database_path))
    database.conn.execute(
        "INSERT INTO vulnerabilities (id, ecosystem, package_name) VALUES (?, ?, ?)",
        ("OSV-TEST", "PyPI", "example"),
    )
    old_timestamp = (datetime.now() - timedelta(days=2)).isoformat()
    database.conn.execute(
        "INSERT OR REPLACE INTO metadata (key, value, updated_at) VALUES (?, ?, ?)",
        ("last_update_PyPI", old_timestamp, old_timestamp),
    )
    database.conn.commit()
    database.close()

    bundle = BytesIO()
    with zipfile.ZipFile(bundle, "w"):
        pass
    response = SimpleNamespace(status_code=200, content=bundle.getvalue())
    monkeypatch.setattr(osv_database.requests, "get", lambda *_args, **_kwargs: response)
    monkeypatch.setattr(osv_database.OSVDatabase, "update_from_osv", original_update)

    refreshed = osv_database.OSVDatabase(str(database_path))
    try:
        assert refreshed.update_status["PyPI"]["status"] == "updated"
        assert refreshed.update_status["npm"]["status"] == "updated"
        assert refreshed.update_status["Maven"]["status"] == "updated"
    finally:
        refreshed.close()
