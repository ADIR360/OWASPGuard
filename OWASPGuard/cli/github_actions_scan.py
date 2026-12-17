"""Run one OWASPGuard scanner and write a redacted JSON artifact."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

COMPONENTS = frozenset({"sast", "sca", "secrets", "cicd", "iac", "gnn"})
FINDING_FIELDS = frozenset({
    "rule_id",
    "type",
    "vuln_type",
    "severity",
    "severity_score",
    "owasp_category",
    "owasp_category_full",
    "cwe",
    "cwe_id",
    "file_path",
    "line_number",
    "scan_type",
    "cve_id",
    "package",
    "version",
    "confidence",
    "ml_confidence",
    "gnn_model",
    "recommendation",
})
STAT_FIELDS = frozenset({
    "files_scanned",
    "findings_count",
    "scan_duration",
    "osv_update_status",
    "semgrep_findings_count",
    "semgrep_errors_count",
    "combined_findings_count",
    "gnn_filtered_findings_count",
})
GNN_STAT_FIELDS = frozenset({
    "gnn_files_scanned",
    "gnn_files_skipped",
    "gnn_findings_emitted",
    "gnn_findings_added",
    "gnn_findings_deduplicated",
    "gnn_findings_suppressed",
    "gnn_filter_candidates_count",
    "gnn_code_findings_suppressed",
    "gnn_semgrep_findings_suppressed",
    "gnn_avg_taint_score",
    "gnn_total_elapsed_ms",
    "gnn_model_version",
    "gnn_learned_model_loaded",
})
SUPPRESSED_FINDING_FIELDS = frozenset({
    "rule_id",
    "scan_type",
    "file_path",
    "line_number",
    "cwe",
    "severity",
    "gnn_filter_status",
    "gnn_filter_match_basis",
    "gnn_filter_cwe",
    "gnn_filter_vuln_type",
    "gnn_filter_sink_line",
    "gnn_filter_confidence",
    "gnn_filter_threshold",
})


def sanitize_report(component: str, results: dict[str, Any]) -> dict[str, Any]:
    """Keep useful finding metadata while excluding source lines and matched values."""
    findings = results.get("findings", [])
    if not isinstance(findings, list) or not all(isinstance(item, dict) for item in findings):
        raise ValueError("Scan results must contain a list of finding objects")

    safe_findings = [
        {key: finding[key] for key in FINDING_FIELDS if key in finding}
        for finding in findings
    ]
    stats = results.get("stats", {})
    if not isinstance(stats, dict):
        raise ValueError("Scan results stats must be an object")

    safe_stats = {key: stats[key] for key in STAT_FIELDS if key in stats}
    gnn_meta = stats.get("gnn_meta")
    if isinstance(gnn_meta, dict):
        safe_stats["gnn_meta"] = {
            key: gnn_meta[key] for key in GNN_STAT_FIELDS if key in gnn_meta
        }

    report = {
        "schema_version": 1,
        "component": component,
        "stats": safe_stats,
        "findings": safe_findings,
    }
    if component == "gnn":
        combined_findings = results.get("combined_findings", [])
        suppressed_findings = results.get("suppressed_findings", [])
        if (
            not isinstance(combined_findings, list)
            or not all(isinstance(item, dict) for item in combined_findings)
        ):
            raise ValueError("Combined scan results must contain a list of finding objects")
        if (
            not isinstance(suppressed_findings, list)
            or not all(isinstance(item, dict) for item in suppressed_findings)
        ):
            raise ValueError("Suppressed scan results must contain a list of finding objects")
        report["combined_findings"] = [
            {key: finding[key] for key in FINDING_FIELDS if key in finding}
            for finding in combined_findings
        ]
        report["suppressed_findings"] = [
            {key: finding[key] for key in SUPPRESSED_FINDING_FIELDS if key in finding}
            for finding in suppressed_findings
        ]
    return report


def _read_prior_findings(path: Path) -> list[dict[str, Any]]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read prior scan report: {path}") from exc
    findings = report.get("findings") if isinstance(report, dict) else None
    if not isinstance(findings, list) or not all(isinstance(item, dict) for item in findings):
        raise ValueError("Prior scan report must contain a list of finding objects")
    return findings


def run_component(
    component: str,
    project_path: Path,
    prior_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if component not in COMPONENTS:
        raise ValueError(f"Unsupported scan component: {component}")
    if component == "gnn":
        os.environ["OWASPGUARD_GNN_ENABLED"] = "true"
        if prior_findings is not None:
            prior_findings = [
                {**finding, "scan_type": finding.get("scan_type") or "SAST"}
                for finding in prior_findings
            ]

    from core.orchestrator import ScanOrchestrator

    orchestrator = ScanOrchestrator(
        project_path=str(project_path),
        use_online_cve=True,
        components={component},
    )
    results = orchestrator.scan_component(component, prior_findings=prior_findings)
    if component == "gnn":
        results = dict(results)
        results["combined_findings"] = list(results.get("findings", []))
        results["findings"] = list(orchestrator.gnn_findings)
        results["stats"] = dict(results.get("stats", {}))
        results["stats"]["findings_count"] = len(results["findings"])
        results["stats"]["combined_findings_count"] = len(results["combined_findings"])
        results["stats"]["gnn_filtered_findings_count"] = len(
            results.get("suppressed_findings", [])
        )
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", choices=sorted(COMPONENTS), required=True)
    parser.add_argument("--project", type=Path, default=Path("."))
    parser.add_argument("--input-report", type=Path)
    parser.add_argument("--output", type=Path, default=Path("artifacts/owaspguard-results.json"))
    args = parser.parse_args()

    prior_findings = None
    if args.component == "gnn" and args.input_report is not None:
        prior_findings = _read_prior_findings(args.input_report)
    elif args.input_report is not None:
        parser.error("--input-report is only supported for the GNN stage")

    results = run_component(args.component, args.project.resolve(), prior_findings)
    report = sanitize_report(args.component, results)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[+] Redacted {args.component.upper()} report written to {args.output}")


if __name__ == "__main__":
    main()
