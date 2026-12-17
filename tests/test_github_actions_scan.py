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
