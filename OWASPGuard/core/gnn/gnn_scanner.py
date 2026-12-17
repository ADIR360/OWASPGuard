"""
GNN Scanner — Top-Level Interface
===================================

Orchestrates the full GNN vulnerability detection pipeline:

  1. Skip-pattern guard (no lock files, test files, migrations, etc.)
  2. Language detection
  3. Code Property Graph construction (graph_builder)
  4. Taint propagation (message_passing)
  5. Sink extraction + path reconstruction (taint_path)
  6. Confidence calibration:
       a) Learned GCN (Phase 4) — if models/gnn_learned.pt exists
       b) Deterministic calibrator (Phase 3 fallback)
  7. Finding emission in OWASPGuard-standard format

Feature flag:  OWASPGUARD_GNN_ENABLED=true   (default: false — staged rollout)
Threshold:     GNN_CONFIDENCE_THRESHOLD=0.65  (default)

Each finding carries:
  scan_type        = "GNN"
  ml_confidence    = calibrated taint score (learned or deterministic)
  traversal_path   = [{node_id, token, node_type, line, taint_score, ...}]
  gnn_model        = "gcn-learned-v{epoch}" | "deterministic-v1"
"""
from __future__ import annotations

import hashlib
import logging
import os
import time
from fnmatch import fnmatch
from pathlib import Path
from typing import Iterator

from core.gnn.vuln_patterns import GNN_SKIP_PATTERNS, TAINT_SINKS

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Feature flags
# ---------------------------------------------------------------------------

GNN_ENABLED = os.getenv("OWASPGUARD_GNN_ENABLED", "false").lower() == "true"
GNN_CONFIDENCE_THRESHOLD = float(os.getenv("GNN_CONFIDENCE_THRESHOLD", "0.65"))
GNN_MAX_FILE_BYTES = int(os.getenv("GNN_MAX_FILE_BYTES", str(200 * 1024)))  # 200 KB
GNN_HOPS = 3

# Language extension map
_EXT_LANG: dict[str, str] = {
    ".py":   "python",
    ".js":   "javascript",
    ".jsx":  "jsx",
    ".ts":   "typescript",
    ".tsx":  "tsx",
    ".mjs":  "javascript",
    ".cjs":  "javascript",
}

# GNN metadata for a single scan run
GNNScanMeta = dict  # typed alias for readability

# ---------------------------------------------------------------------------
# Learned GCN model — loaded once at first use (lazy singleton)
# ---------------------------------------------------------------------------
_learned_model       = None   # torch.nn.Module | None
_learned_model_epoch = 0
_learned_model_tried = False  # don't retry on every scan if PyG absent


def _load_learned_model():
    """
    Attempt to load the trained GCN checkpoint from gnn_trainer.
    Sets module-level _learned_model/_learned_model_epoch.
    Safe to call repeatedly — result is cached after first attempt.
    """
    global _learned_model, _learned_model_epoch, _learned_model_tried
    if _learned_model_tried:
        return
    _learned_model_tried = True
    try:
        from core.gnn_trainer import load_model
        result = load_model()
        if result is not None:
            _learned_model, _learned_model_epoch = result
            log.info("[GNN] Using learned GCN model (epoch=%d)", _learned_model_epoch)
        else:
            log.info("[GNN] No learned checkpoint — using deterministic weights")
    except Exception as exc:
        log.debug("[GNN] Could not load learned model: %s", exc)


# ---------------------------------------------------------------------------
# Skip guard
# ---------------------------------------------------------------------------

def should_skip_gnn(file_path: str) -> tuple[bool, str]:
    """
    Returns (True, reason) if GNN analysis should be skipped for *file_path*.
    """
    fname = os.path.basename(file_path).lower()
    fp_lower = file_path.lower().replace("\\", "/")

    for pattern in GNN_SKIP_PATTERNS:
        # Directory pattern (ends with /)
        if pattern.endswith("/"):
            if pattern.rstrip("/") in fp_lower:
                return True, f"GNN skip: dir pattern '{pattern}'"
        # Glob pattern
        elif fnmatch(fname, pattern):
            return True, f"GNN skip: file pattern '{pattern}'"
        # Path substring
        elif "/" in pattern and pattern in fp_lower:
            return True, f"GNN skip: path pattern '{pattern}'"

    return False, ""


# ---------------------------------------------------------------------------
# Language detection
# ---------------------------------------------------------------------------

def detect_lang(file_path: str) -> str | None:
    ext = Path(file_path).suffix.lower()
    return _EXT_LANG.get(ext)


# ---------------------------------------------------------------------------
# Core scan function
# ---------------------------------------------------------------------------

def scan_file_gnn(
    file_path: str | Path,
    source: str | None = None,
) -> tuple[list[dict], GNNScanMeta]:
    """
    Run GNN analysis on a single file.

    Returns (findings, meta).
    findings — list of OWASPGuard-format finding dicts (may be empty)
    meta     — GNNScanMeta dict with telemetry
    """
    from core.gnn.graph_builder import build_cpg
    from core.gnn.message_passing import propagate_taint
    from core.gnn.taint_path import reconstruct_taint_path, nearest_sanitizer_distance
    from core.gnn.confidence_calibrator import (
        calibrate_confidence, sink_severity, sink_vuln_type,
        sink_owasp, sink_cwe,
    )

    file_path = str(file_path)
    meta: GNNScanMeta = {
        "file_path": file_path,
        "skipped": False,
        "skip_reason": "",
        "lang": None,
        "nodes": 0,
        "edges": 0,
        "findings_emitted": 0,
        "findings_suppressed": 0,
        "gnn_filter_candidates": [],
        "elapsed_ms": 0,
        "gnn_model": "deterministic-v1",
    }

    t0 = time.monotonic()

    # ── Lazy-load learned model (once per process) ───────────────────────────
    _load_learned_model()
    meta["gnn_model"] = (
        f"gcn-learned-v{_learned_model_epoch}"
        if _learned_model is not None
        else "deterministic-v1"
    )

    # ── Skip guard ──────────────────────────────────────────────────────────
    skip, reason = should_skip_gnn(file_path)
    if skip:
        meta["skipped"] = True
        meta["skip_reason"] = reason
        return [], meta

    lang = detect_lang(file_path)
    if not lang:
        meta["skipped"] = True
        meta["skip_reason"] = "unsupported extension"
        return [], meta

    meta["lang"] = lang

    # ── Load source ─────────────────────────────────────────────────────────
    if source is None:
        try:
            file_size = os.path.getsize(file_path)
            if file_size > GNN_MAX_FILE_BYTES:
                meta["skipped"] = True
                meta["skip_reason"] = f"file too large ({file_size // 1024} KB)"
                return [], meta
            with open(file_path, encoding="utf-8", errors="replace") as fh:
                source = fh.read()
        except OSError as exc:
            meta["skipped"] = True
            meta["skip_reason"] = str(exc)
            return [], meta

    # ── Build CPG ───────────────────────────────────────────────────────────
    try:
        graph = build_cpg(source, lang, file_path)
    except Exception as exc:
        log.warning("[GNN] CPG build failed for %s: %s", file_path, exc)
        meta["skipped"] = True
        meta["skip_reason"] = f"CPG error: {exc}"
        return [], meta

    meta["nodes"] = graph.number_of_nodes()
    meta["edges"] = graph.number_of_edges()

    if graph.number_of_nodes() == 0:
        meta["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
        return [], meta

    # ── Taint propagation ───────────────────────────────────────────────────
    propagate_taint(graph, k=GNN_HOPS)

    # ── Extract vulnerable sinks ─────────────────────────────────────────────
    findings: list[dict] = []
    seen_dedup: set[str] = set()

    sink_nodes = [
        n for n, attrs in graph.nodes(data=True)
        if attrs.get("is_sink") and attrs.get("taint", 0.0) > 0
    ]

    for sink_nid in sink_nodes:
        attrs = graph.nodes[sink_nid]
        taint_score = attrs.get("taint", 0.0)
        sink_cat = attrs.get("sink_category", "UNKNOWN")
        line = attrs.get("line", 0)
        token = attrs.get("token", "")

        # Reconstruct source→sink path
        path = reconstruct_taint_path(graph, sink_nid, taint_threshold=0.05)
        if path is None:
            continue  # No reachable source — FP by structure

        path_len = len(path)
        san_dist = nearest_sanitizer_distance(graph, sink_nid)

        # ── Confidence calibration ──────────────────────────────────────────
        sev = sink_severity(sink_cat)

        # Try learned GCN first; fall back to deterministic calibrator
        learned_conf = None
        gnn_model_tag = "deterministic-v1"
        if _learned_model is not None:
            try:
                from core.gnn_trainer import infer_single
                learned_conf = infer_single(_learned_model, graph, _learned_model_epoch)
                if learned_conf is not None:
                    gnn_model_tag = f"gcn-learned-v{_learned_model_epoch}"
            except Exception as _inf_exc:
                log.debug("[GNN] Learned inference failed: %s", _inf_exc)

        if learned_conf is not None:
            confidence = learned_conf
        else:
            confidence = calibrate_confidence(
                taint_score=taint_score,
                path_length=path_len,
                sanitizer_proximity=san_dist,
                sink_severity=sev,
            )

        vuln_type = sink_vuln_type(sink_cat)
        owasp = sink_owasp(sink_cat)
        cwe = sink_cwe(sink_cat)
        if confidence < GNN_CONFIDENCE_THRESHOLD:
            meta["findings_suppressed"] += 1
            if cwe and line:
                path_lines = set()
                for node in path:
                    try:
                        node_line = int(node.get("line", 0))
                    except (TypeError, ValueError):
                        continue
                    if node_line > 0:
                        path_lines.add(node_line)
                meta["gnn_filter_candidates"].append({
                    "file_path": file_path,
                    "line_number": int(line),
                    "path_lines": sorted(path_lines),
                    "cwe": cwe,
                    "vuln_type": vuln_type,
                    "confidence": confidence,
                    "threshold": GNN_CONFIDENCE_THRESHOLD,
                })
            continue

        # Deduplication key — same file + line + vuln_type
        dedup_key = f"{file_path}:{line}:{vuln_type}:{token[:40]}"
        dedup_hash = hashlib.md5(dedup_key.encode()).hexdigest()[:12]
        if dedup_hash in seen_dedup:
            continue
        seen_dedup.add(dedup_hash)

        # Source token for description
        source_node = path[0] if path else {}
        source_tok = source_node.get("token", "user input")

        finding = {
            # Standard OWASPGuard fields
            "rule_id":          f"GNN-{vuln_type}-{line}-{dedup_hash}",
            "scan_type":        "GNN",
            "file_path":        file_path,
            "line_number":      line,
            "line_content":     token,
            "vuln_type":        vuln_type,
            "type":             vuln_type,
            "severity":         sev,
            "owasp_category":   owasp,
            "cwe":              cwe,
            "description": (
                f"GNN taint analysis: '{source_tok}' flows through "
                f"{path_len - 1} hop(s) to dangerous sink '{token}' "
                f"(sanitizer distance: {san_dist} hops)"
            ),
            "recommendation":   _recommendation(vuln_type),
            "confidence":       "high" if confidence >= 0.80 else "medium",
            "exploitability":   "high" if confidence >= 0.80 else "medium",
            # GNN-specific fields
            "ml_confidence":    confidence,
            "traversal_path":   path,
            "taint_score":      round(taint_score, 3),
            "path_length":      path_len,
            "sanitizer_distance": san_dist,
            "gnn_model":        gnn_model_tag,
            "inference_mode":   "learned" if learned_conf is not None else "deterministic",
            "verification_status": "UNVERIFIED",
        }

        findings.append(finding)
        meta["findings_emitted"] += 1
        log.info("[GNN] %s:%d — %s (conf=%.2f path=%d san_dist=%d)",
                 file_path, line, vuln_type, confidence, path_len, san_dist)

    meta["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    return findings, meta


# ---------------------------------------------------------------------------
# Directory scan
# ---------------------------------------------------------------------------

def scan_directory_gnn(
    directory: str | Path,
    langs: list[str] | None = None,
    max_files: int = 500,
) -> tuple[list[dict], dict]:
    """
    Recursively scan *directory* with GNN analysis.
    Returns (all_findings, aggregate_meta).
    """
    directory = Path(directory)
    all_findings: list[dict] = []
    agg_meta: dict = {
        "gnn_files_scanned": 0,
        "gnn_files_skipped": 0,
        "gnn_findings_emitted": 0,
        "gnn_findings_suppressed": 0,
        "gnn_filter_candidates": [],
        "gnn_total_elapsed_ms": 0,
        "gnn_avg_taint_score": 0.0,
        "gnn_model_version": f"gcn-learned-v{_learned_model_epoch}" if _learned_model else "deterministic-v1",
    }

    scanned = 0
    taint_scores: list[float] = []

    for file_path in _iter_scannable_files(directory, langs):
        if scanned >= max_files:
            break

        findings, meta = scan_file_gnn(str(file_path))

        if meta["skipped"]:
            agg_meta["gnn_files_skipped"] += 1
        else:
            agg_meta["gnn_files_scanned"] += 1
            scanned += 1

        agg_meta["gnn_findings_emitted"]    += meta["findings_emitted"]
        agg_meta["gnn_findings_suppressed"] += meta["findings_suppressed"]
        agg_meta["gnn_filter_candidates"].extend(meta["gnn_filter_candidates"])
        agg_meta["gnn_total_elapsed_ms"]    += meta["elapsed_ms"]

        for f in findings:
            taint_scores.append(f.get("taint_score", 0.0))

        all_findings.extend(findings)

    if taint_scores:
        agg_meta["gnn_avg_taint_score"] = round(
            sum(taint_scores) / len(taint_scores), 3
        )
    agg_meta["gnn_learned_model_loaded"] = _learned_model is not None
    agg_meta["gnn_model_version"] = (
        f"gcn-learned-v{_learned_model_epoch}"
        if _learned_model is not None
        else "deterministic-v1"
    )

    log.info("[GNN] Directory scan done — %d findings from %d files",
             len(all_findings), agg_meta["gnn_files_scanned"])
    return all_findings, agg_meta


def _iter_scannable_files(
    directory: Path,
    langs: list[str] | None,
) -> Iterator[Path]:
    """Yield scannable source files, respecting skip patterns."""
    for path in directory.rglob("*"):
        if not path.is_file():
            continue
        skip, _ = should_skip_gnn(str(path))
        if skip:
            continue
        lang = detect_lang(str(path))
        if lang is None:
            continue
        if langs and lang not in langs:
            continue
        yield path


# ---------------------------------------------------------------------------
# Recommendations
# ---------------------------------------------------------------------------

_RECS: dict[str, str] = {
    "sql_injection":          "Use parameterised queries or an ORM — never concatenate user input into SQL.",
    "command_injection":      "Use subprocess with an argument list, not shell=True. Apply shlex.quote() if shell is required.",
    "xss":                    "Escape output with html.escape() or use textContent instead of innerHTML.",
    "path_traversal":         "Validate and normalise paths with os.path.basename(). Use secure_filename() in Flask.",
    "ssrf":                   "Validate URLs against an allowlist. Block internal IP ranges (169.254.x.x, 10.x, etc.).",
    "unsafe_deserialization": "Replace pickle/yaml.load with json.loads or yaml.safe_load.",
    "open_redirect":          "Validate redirect targets with url_for() or is_safe_url().",
    "ssti":                   "Use render_template() with a template file, never render_template_string() with user input.",
}


def _recommendation(vuln_type: str) -> str:
    return _RECS.get(vuln_type, "Review and sanitize all user-controlled inputs before use in sensitive operations.")
