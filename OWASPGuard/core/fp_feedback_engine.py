"""
fp_feedback_engine.py
=====================
Self-learning false positive feedback loop for OWASPGuard.

Public API:
  record_fp_feedback(finding, user_id, reason, db)  → called when user marks FP
  check_fp_pattern(finding, db)                      → called at scan-time per finding
  get_fp_metrics(db)                                 → metrics for UI
  trigger_retrain_if_needed(db)                      → fires GNN retraining thread
"""

from __future__ import annotations

import ast as _ast
import hashlib
import json
import logging
import os
import re
import threading
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Thresholds (configurable via env)
# ---------------------------------------------------------------------------
SUSPECT_THRESHOLD    = int(os.getenv("FP_SUSPECT_THRESHOLD",    "2"))   # flag as suspected FP
SUPPRESS_THRESHOLD   = int(os.getenv("FP_SUPPRESS_THRESHOLD",   "3"))   # auto-suppress
WHITELIST_THRESHOLD  = int(os.getenv("FP_WHITELIST_THRESHOLD",  "10"))  # promote to candidate
RETRAIN_THRESHOLD    = int(os.getenv("GNN_RETRAIN_THRESHOLD",   "500")) # GNN retrain every N labels

# Decay schedule: dismissed_count → confidence_penalty (0.0–1.0)
_DECAY_SCHEDULE = {
    1: 0.10,
    2: 0.25,
    SUSPECT_THRESHOLD:  0.40,
    SUPPRESS_THRESHOLD: 0.80,
}

# ---------------------------------------------------------------------------
# Fingerprinting
# ---------------------------------------------------------------------------
# Keywords that indicate the pattern is in a "display" (non-runtime) context
_DISPLAY_KEYWORDS = frozenset([
    "legal", "privacy", "terms", "tos", "about", "href", "url", "link",
    "website", "refer", "contact", "faq", "help", "doc",
])

# Source-type node names that strongly suggest display context
_DISPLAY_AST_TYPES = frozenset([
    "JsxAttribute", "JsxElement", "JsxText", "JsxStringLiteral",
    "TemplateLiteral",  # template strings in JSX
    "Constant",         # Python string constants
])


def _file_extension(file_path: str) -> str:
    return Path(file_path).suffix.lower() if file_path else ""


def _extract_ast_node_type(finding: dict) -> str:
    """
    Best-effort AST node type extraction from context_window or code_snippet.
    Falls back to heuristics based on file extension and code content.
    """
    ctx = (finding.get("context_window") or finding.get("code_snippet") or "").strip()
    ext = _file_extension(finding.get("file_path", ""))

    # NVD / synthetic findings have no real source file — skip AST entirely
    fp = finding.get("file_path", "")
    if str(fp).startswith(("nvd://", "http://", "https://", "synthetic:", "")):
        if not ext:  # no file extension → not source code
            return "Unknown"

    # JSX/JS heuristics
    if ext in (".jsx", ".tsx"):
        if re.search(r'href\s*=|src\s*=|<a\s', ctx, re.I):
            return "JsxAttribute"
        if re.search(r'<\w+[^>]*>', ctx):
            return "JsxElement"
    # Python heuristics — only attempt on short, single-line snippets
    if ext == ".py" and ctx and len(ctx) < 300 and "\n" not in ctx:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = _ast.parse(ctx, mode="eval")
            return type(tree.body).__name__
        except Exception:
            pass
    # Generic string literal check
    if re.search(r'''["']https?://''', ctx):
        return "StringLiteral"
    return "Unknown"


def _normalize_token_pattern(finding: dict) -> str:
    """
    Produce a normalized token pattern string for fingerprinting.
    Strips variable names + literal values; keeps structural tokens only.
    E.g.: 'href="http://foo.com"' → 'ATTR(IDENT, STRING_LITERAL)'
    """
    ctx = (finding.get("context_window") or finding.get("code_snippet") or "").strip()
    if not ctx:
        return "EMPTY"

    # Remove string literal values → STRING_LITERAL
    ctx = re.sub(r'"[^"]*"', "STRING_LITERAL", ctx)
    ctx = re.sub(r"'[^']*'", "STRING_LITERAL", ctx)
    ctx = re.sub(r"`[^`]*`", "TEMPLATE_LITERAL", ctx)
    # Remove numbers
    ctx = re.sub(r'\b\d+\b', "NUMBER", ctx)
    # Remove variable names (camelCase, snake_case identifiers) → IDENT
    ctx = re.sub(r'\b[a-zA-Z_]\w+\b', "IDENT", ctx)
    # Collapse whitespace
    ctx = re.sub(r'\s+', " ", ctx).strip()
    # Keep only first 120 chars to avoid hash collisions from long contexts
    return ctx[:120]


def _extract_ast_context(finding: dict) -> dict:
    """
    Build a structured AST context dict for GNN training data storage.
    Determines whether the finding is in a display/runtime context.
    """
    ctx = (finding.get("context_window") or finding.get("code_snippet") or "").lower()
    file_path = (finding.get("file_path") or "").lower()
    ext = _file_extension(finding.get("file_path", ""))

    is_display = (
        any(kw in ctx for kw in _DISPLAY_KEYWORDS)
        or any(kw in file_path for kw in _DISPLAY_KEYWORDS)
        or ext in (".jsx", ".tsx", ".html", ".vue")
    )
    in_network_call = bool(re.search(
        r'\b(fetch|axios|http\.get|requests\.get|urllib|XmlHttpRequest)\b',
        ctx, re.I
    ))
    in_comment = bool(re.search(r'^\s*(//|#|/\*|\*)', ctx, re.M))
    reaches_sink = in_network_call and not in_comment

    return {
        "node_type":         _extract_ast_node_type(finding),
        "file_extension":    ext,
        "is_display_context": is_display,
        "in_network_call":   in_network_call,
        "in_comment":        in_comment,
        "data_flow_to_sink": reaches_sink,
        "rule_id":           finding.get("rule_id") or finding.get("vuln_type") or "",
    }


def compute_fingerprint(finding: dict) -> str:
    """
    SHA256( rule_id | file_ext | ast_node_type | normalized_token_pattern )

    This is the dedup key — identical patterns across repos map to the same
    fingerprint, enabling cross-repo learning.
    """
    rule_id      = (finding.get("rule_id") or finding.get("vuln_type") or "").strip().lower()
    file_ext     = _file_extension(finding.get("file_path", ""))
    ast_node     = _extract_ast_node_type(finding).lower()
    token_pat    = _normalize_token_pattern(finding)

    raw = f"{rule_id}|{file_ext}|{ast_node}|{token_pat}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Record FP Feedback
# ---------------------------------------------------------------------------

def record_fp_feedback(finding, user_id: int, reason: str, db) -> None:
    """
    Called when a user marks a finding as FALSE_POSITIVE.
    Creates FPFeedback record + upserts FPPattern + applies confidence decay.

    `finding` can be a Finding ORM object or a dict.
    """
    try:
        # Support both ORM objects and plain dicts
        if hasattr(finding, "__dict__"):
            f_dict = {
                "rule_id":        finding.rule_id or finding.vuln_type or "",
                "file_path":      finding.file_path or "",
                "code_snippet":   finding.code_snippet or "",
                "context_window": finding.context_window or "",
                "vuln_type":      finding.vuln_type or "",
            }
            finding_id = finding.id
        else:
            f_dict = finding
            finding_id = finding.get("id")

        fingerprint  = compute_fingerprint(f_dict)
        ast_ctx      = _extract_ast_context(f_dict)
        token_pat    = _normalize_token_pattern(f_dict)
        file_ext     = _file_extension(f_dict.get("file_path", ""))
        ast_node     = ast_ctx["node_type"]
        code_context = (f_dict.get("context_window") or f_dict.get("code_snippet") or "")[:500]

        # Lazy import to avoid circular imports
        from api.db import FPFeedback, FPPattern

        # 1. Create FPFeedback record (every dismissal is recorded individually)
        fb = FPFeedback(
            finding_id     = finding_id,
            user_id        = user_id,
            rule_id        = f_dict.get("rule_id") or f_dict.get("vuln_type") or "",
            file_extension = file_ext,
            ast_node_type  = ast_node,
            token_pattern  = token_pat,
            fingerprint    = fingerprint,
            dismiss_reason = reason,
            code_context   = code_context,
            ast_context    = ast_ctx,
        )
        db.add(fb)
        db.flush()

        # 2. Upsert FPPattern
        pattern = db.query(FPPattern).filter_by(fingerprint=fingerprint).first()
        now = datetime.now(timezone.utc)

        if pattern is None:
            pattern = FPPattern(
                fingerprint    = fingerprint,
                rule_id        = f_dict.get("rule_id") or f_dict.get("vuln_type") or "",
                file_extension = file_ext,
                ast_node_type  = ast_node,
                token_pattern  = token_pat,
                example_code   = code_context[:300],
                dismiss_count  = 1,
                repo_count     = 1,
                first_seen     = now,
                last_seen      = now,
            )
            db.add(pattern)
        else:
            pattern.dismiss_count += 1
            pattern.last_seen      = now
            # Track unique repo count (approximation — no join table yet)
            pattern.repo_count = db.query(FPFeedback).filter_by(
                fingerprint=fingerprint
            ).distinct(FPFeedback.finding_id).count()

        # 3. Apply confidence decay schedule
        count = pattern.dismiss_count
        decay = 0.0
        for threshold, penalty in sorted(_DECAY_SCHEDULE.items()):
            if count >= threshold:
                decay = penalty
        pattern.confidence_decay = decay

        # 4. Auto-suppress when threshold reached
        if count >= SUPPRESS_THRESHOLD and not pattern.auto_suppressed:
            pattern.auto_suppressed = True
            pattern.suppressed_at   = now
            log.info(
                "[FPFeedback] Pattern auto-suppressed after %d dismissals: rule=%s fp=%s…",
                count, pattern.rule_id, fingerprint[:12]
            )

        # 5. Promote to whitelist candidate when threshold reached
        if count >= WHITELIST_THRESHOLD and not pattern.whitelist_candidate:
            pattern.whitelist_candidate = True
            log.info(
                "[FPFeedback] Pattern promoted to whitelist candidate: rule=%s fp=%s…",
                pattern.rule_id, fingerprint[:12]
            )

        db.commit()

        # 6. Trigger GNN retraining if threshold crossed
        trigger_retrain_if_needed(db)

        log.info(
            "[FPFeedback] Recorded: rule=%s ext=%s node=%s dismissals=%d decay=%.0f%%",
            pattern.rule_id, file_ext, ast_node, count, decay * 100,
        )

    except Exception as exc:
        log.exception("[FPFeedback] record_fp_feedback failed: %s", exc)
        try:
            db.rollback()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Check FP Pattern (at scan time)
# ---------------------------------------------------------------------------

def check_fp_pattern(finding: dict, db) -> tuple[bool, float]:
    """
    Called for each new finding during scan persist.
    Returns (should_suppress, confidence_penalty).

    - should_suppress=True  → finding should be auto-suppressed as IGNORED
    - confidence_penalty    → 0.0–1.0 deducted from ml_confidence
    """
    try:
        from api.db import FPPattern
        fingerprint = compute_fingerprint(finding)
        pattern = db.query(FPPattern).filter_by(fingerprint=fingerprint).first()
        if pattern is None:
            return False, 0.0
        if pattern.whitelist_approved:
            return True, 1.0   # globally whitelisted — always suppress
        if pattern.auto_suppressed:
            return True, pattern.confidence_decay
        return False, pattern.confidence_decay
    except Exception as exc:
        log.warning("[FPFeedback] check_fp_pattern error (non-fatal): %s", exc)
        return False, 0.0


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def get_fp_metrics(db) -> dict:
    """
    Returns structured metrics for the AI Review / FP Metrics UI.
    """
    try:
        try:
            from api.db import FPFeedback, FPPattern, FPRetrainRun, Finding
        except ImportError:
            from OWASPGuard.api.db import FPFeedback, FPPattern, FPRetrainRun, Finding
        from sqlalchemy import func

        total_feedback  = db.query(FPFeedback).count()
        total_patterns  = db.query(FPPattern).count()
        auto_suppressed = db.query(FPPattern).filter_by(auto_suppressed=True).count()
        whitelist_cands = db.query(FPPattern).filter_by(whitelist_candidate=True, whitelist_approved=False).count()
        whitelisted     = db.query(FPPattern).filter_by(whitelist_approved=True).count()

        # Per-rule FP rate (top 10 noisiest rules)
        by_rule = (
            db.query(FPFeedback.rule_id, func.count(FPFeedback.id).label("count"))
            .group_by(FPFeedback.rule_id)
            .order_by(func.count(FPFeedback.id).desc())
            .limit(10)
            .all()
        )

        # Per-file-extension FP rate
        by_ext = (
            db.query(FPFeedback.file_extension, func.count(FPFeedback.id).label("count"))
            .filter(FPFeedback.file_extension.isnot(None))
            .group_by(FPFeedback.file_extension)
            .order_by(func.count(FPFeedback.id).desc())
            .limit(8)
            .all()
        )

        # Last 30-day trend (daily FP counts)
        from datetime import timedelta
        cutoff = datetime.now(timezone.utc) - timedelta(days=30)
        daily = (
            db.query(
                func.date(FPFeedback.created_at).label("day"),
                func.count(FPFeedback.id).label("count")
            )
            .filter(FPFeedback.created_at >= cutoff)
            .group_by(func.date(FPFeedback.created_at))
            .order_by(func.date(FPFeedback.created_at))
            .all()
        )

        # Last retraining run
        last_retrain = (
            db.query(FPRetrainRun)
            .order_by(FPRetrainRun.triggered_at.desc())
            .first()
        )

        # Suppressed patterns (for table UI) — top 20
        suppressed_patterns = (
            db.query(FPPattern)
            .filter_by(auto_suppressed=True)
            .order_by(FPPattern.dismiss_count.desc())
            .limit(20)
            .all()
        )

        whitelist_candidates = (
            db.query(FPPattern)
            .filter_by(whitelist_candidate=True, whitelist_approved=False)
            .order_by(FPPattern.dismiss_count.desc())
            .limit(20)
            .all()
        )

        # ── GNN model status ─────────────────────────────────────────────────
        gnn_status = _get_gnn_status(db)

        # ── GNN signal breakdown (live counts from DB) ────────────────────────
        n_fp_feedback = db.query(FPFeedback).filter(
            FPFeedback.finding_id.isnot(None)
        ).distinct(FPFeedback.finding_id).count()

        n_ai_fp = db.query(Finding).filter(
            Finding.ai_verdict == "FALSE_POSITIVE",
            Finding.ai_confidence >= 0.80,
        ).count() if _finding_model_available(db) else 0

        n_ai_tp = db.query(Finding).filter(
            Finding.ai_verdict == "TRUE_POSITIVE",
            Finding.ai_confidence >= 0.70,
        ).count() if _finding_model_available(db) else 0

        n_exploit = db.query(Finding).filter(
            Finding.exploit_confirmed == True  # noqa: E712
        ).count() if _finding_model_available(db) else 0

        # All FPRetrainRun entries
        retrain_runs = (
            db.query(FPRetrainRun)
            .order_by(FPRetrainRun.triggered_at.desc())
            .limit(10)
            .all()
        )

        # ── Build retrain_history: DB rows first, fall back to sidecar ───────
        db_history = [
            {
                "triggered_at":  r.triggered_at.isoformat(),
                "training_size": r.training_size,
                "f1_before":     r.f1_before,
                "f1_after":      r.f1_after,
                "model_swapped": r.model_swapped,
                "duration_s":    r.duration_s,
                "notes":         r.notes,
                "source":        "db",
            }
            for r in retrain_runs
        ]

        if not db_history:
            # No DB rows yet — pull from sidecar JSON so the dashboard isn't blank
            _sc_candidates = [
                Path(__file__).parent / "models" / "gnn_training_history.json",
                Path(__file__).parent.parent / "models" / "gnn_training_history.json",
            ]
            for _sc_path in _sc_candidates:
                if _sc_path.exists():
                    try:
                        import json as _json
                        _sc = _json.loads(_sc_path.read_text())
                        # Build synthetic history row from sidecar
                        if _sc.get("run_count", 0) > 0:
                            _note = (
                                f"Web-augmented — {_sc.get('web_samples',0):,} NVD + "
                                f"{_sc.get('local_samples',0):,} local samples "
                                f"({_sc.get('last_epochs',0)} epochs)"
                            )
                            db_history = [{
                                "triggered_at":  _sc.get("last_run_at"),
                                "training_size": _sc.get("last_samples", 0),
                                "f1_before":     _sc.get("last_f1_before"),
                                "f1_after":      _sc.get("last_f1_after"),
                                "model_swapped": True,
                                "duration_s":    _sc.get("last_duration_s"),
                                "notes":         _note,
                                "source":        "sidecar",
                                "run_count":     _sc.get("run_count", 0),
                            }]
                    except Exception:
                        pass
                    break

        return {
            "summary": {
                "total_feedback":       total_feedback,
                "total_patterns":       total_patterns,
                "auto_suppressed":      auto_suppressed,
                "whitelist_candidates": whitelist_cands,
                "whitelisted":          whitelisted,
                "next_retrain_at":      max(0, RETRAIN_THRESHOLD - (total_feedback % RETRAIN_THRESHOLD)) if RETRAIN_THRESHOLD > 0 else 0,
                "retrain_threshold":    RETRAIN_THRESHOLD,
            },
            "by_rule":       [{"rule": r, "count": c} for r, c in by_rule],
            "by_extension":  [{"ext": e or "unknown", "count": c} for e, c in by_ext],
            "daily_trend":   [{"day": str(d), "count": c} for d, c in daily],
            "last_retrain":  {
                "triggered_at":  last_retrain.triggered_at.isoformat() if last_retrain else None,
                "training_size": last_retrain.training_size if last_retrain else None,
                "f1_before":     last_retrain.f1_before if last_retrain else None,
                "f1_after":      last_retrain.f1_after if last_retrain else None,
                "model_swapped": last_retrain.model_swapped if last_retrain else None,
                "notes":         last_retrain.notes if last_retrain else None,
                "duration_s":    last_retrain.duration_s if last_retrain else None,
            } if last_retrain else (db_history[0] if db_history else None),
            "retrain_history": db_history,
            "gnn": gnn_status,
            "signal_breakdown": {
                "fp_feedback":       n_fp_feedback,
                "ai_verified_fp":    n_ai_fp,
                "ai_verified_tp":    n_ai_tp,
                "exploit_confirmed": n_exploit,
                "auto_suppressed":   auto_suppressed,
                "total_labels":      n_fp_feedback + n_ai_fp + n_ai_tp + n_exploit,
                # Include sidecar web+local for the UI "labels available" counter
                "gnn_web_samples":   gnn_status.get("web_samples", 0),
                "gnn_local_samples": gnn_status.get("local_samples", 0),
            },
            "suppressed_patterns": [
                {
                    "fingerprint":         p.fingerprint[:16] + "…",
                    "rule_id":             p.rule_id,
                    "file_extension":      p.file_extension,
                    "ast_node_type":       p.ast_node_type,
                    "dismiss_count":       p.dismiss_count,
                    "repo_count":          p.repo_count,
                    "suppressed_at":       p.suppressed_at.isoformat() if p.suppressed_at else None,
                    "example_code":        p.example_code,
                    "whitelist_candidate": p.whitelist_candidate,
                    "full_fingerprint":    p.fingerprint,
                }
                for p in suppressed_patterns
            ],
            "whitelist_candidates": [
                {
                    "fingerprint":      p.fingerprint[:16] + "…",
                    "rule_id":          p.rule_id,
                    "file_extension":   p.file_extension,
                    "dismiss_count":    p.dismiss_count,
                    "repo_count":       p.repo_count,
                    "example_code":     p.example_code,
                    "full_fingerprint": p.fingerprint,
                }
                for p in whitelist_candidates
            ],
        }
    except Exception as exc:
        log.exception("[FPFeedback] get_fp_metrics error: %s", exc)
        return {"error": str(exc)}


def _finding_model_available(db) -> bool:
    """Check whether the Finding table has the fields we need."""
    try:
        try:
            from api.db import Finding as _F
        except ImportError:
            from OWASPGuard.api.db import Finding as _F
        db.query(_F.ai_verdict).limit(1).all()
        return True
    except Exception:
        return False


def _get_gnn_status(db) -> dict:
    """
    Return current GNN model status for the FP Metrics dashboard.
    Shows active model version, checkpoint info, and live signal counts.
    Falls back to the sidecar JSON when the FPRetrainRun table is empty.
    """
    status = {
        "model_version":      "deterministic-v1",
        "checkpoint_exists":  False,
        "epoch":              0,
        "hidden_dim":         64,
        "trained_on":         0,
        "f1_score":           None,
        "retrain_count":      0,
        "next_retrain_in":    RETRAIN_THRESHOLD,
        "retrain_in_progress": False,
        # sidecar-derived extras
        "last_run_at":        None,
        "last_f1_before":     None,
        "last_f1_after":      None,
        "last_duration_s":    None,
        "last_samples":       0,
        "web_samples":        0,
        "local_samples":      0,
        "checkpoint_age_h":   None,
    }
    try:
        # Look for the checkpoint in canonical locations
        _candidates = [
            Path(__file__).parent / "models" / "gnn_learned.pt",
            Path(__file__).parent.parent / "models" / "gnn_learned.pt",
        ]
        checkpoint_path = next((p for p in _candidates if p.exists()), None)

        if checkpoint_path:
            status["checkpoint_exists"] = True
            # Checkpoint age
            import time as _time
            status["checkpoint_age_h"] = round((_time.time() - checkpoint_path.stat().st_mtime) / 3600, 1)
            try:
                import torch as _torch
                ckpt = _torch.load(str(checkpoint_path), map_location="cpu", weights_only=False)
                epoch = ckpt.get("epoch", 0)
                status["model_version"] = f"gcn-learned-v{epoch}"
                status["epoch"]         = epoch
                status["hidden_dim"]    = ckpt.get("hidden_dim", 64)
                status["trained_on"]    = ckpt.get("training_size", 0)
                status["f1_score"]      = ckpt.get("best_f1", None)
            except Exception:
                status["model_version"] = "gcn-learned (checkpoint present)"

        # Count total retrain runs from DB
        try:
            from api.db import FPRetrainRun as _FPRetrainRun, FPFeedback as _FPFeedback
        except ImportError:
            from OWASPGuard.api.db import FPRetrainRun as _FPRetrainRun, FPFeedback as _FPFeedback

        db_run_count = db.query(_FPRetrainRun).count()
        status["retrain_count"] = db_run_count

        # ── Enrich from sidecar JSON (always, not just when DB empty) ──────────────
        # web_samples/local_samples are only tracked in gnn_training_history.json.
        # The DB FPRetrainRun table doesn't store NVD augmentation counts,
        # so we always read them from the sidecar for display accuracy.
        _sidecar_candidates = [
            Path(__file__).parent / "models" / "gnn_training_history.json",
            Path(__file__).parent.parent / "models" / "gnn_training_history.json",
        ]
        for sc_path in _sidecar_candidates:
            if sc_path.exists():
                try:
                    import json as _json
                    sc = _json.loads(sc_path.read_text())
                    # Always pull NVD counts from sidecar
                    status["web_samples"]   = sc.get("web_samples", 0)
                    status["local_samples"] = sc.get("local_samples", 0)
                    status["last_samples"]  = sc.get("last_samples", 0)
                    # Only use sidecar for run metadata when DB table is empty
                    if db_run_count == 0:
                        status["retrain_count"]  = sc.get("run_count", 0)
                        status["last_run_at"]     = sc.get("last_run_at")
                        status["last_f1_before"]  = sc.get("last_f1_before")
                        status["last_f1_after"]   = sc.get("last_f1_after")
                        status["last_duration_s"] = sc.get("last_duration_s")
                    if not status["f1_score"]:
                        status["f1_score"]   = sc.get("last_f1_after")
                    if not status["trained_on"]:
                        status["trained_on"] = sc.get("last_samples", 0)
                except Exception:
                    pass
                break

        # Labels until next retrain
        total_feedback = db.query(_FPFeedback).count()
        status["next_retrain_in"] = max(0, RETRAIN_THRESHOLD - (total_feedback % RETRAIN_THRESHOLD)) if RETRAIN_THRESHOLD > 0 else 0

        # Is retrain currently running?
        status["retrain_in_progress"] = _retrain_in_progress

    except Exception as exc:
        log.debug("[FPMetrics] GNN status check failed (non-fatal): %s", exc)

    return status


# ---------------------------------------------------------------------------
# GNN Retraining Trigger
# ---------------------------------------------------------------------------
_retrain_lock = threading.Lock()
_retrain_in_progress = False


def trigger_retrain_if_needed(db) -> None:
    """
    Auto-trigger GNN retraining in a background thread every RETRAIN_THRESHOLD
    new FP labels. Guards against concurrent retraining with a lock.
    """
    global _retrain_in_progress
    try:
        from api.db import FPFeedback
        count = db.query(FPFeedback).count()
        if count == 0 or count % RETRAIN_THRESHOLD != 0:
            return

        with _retrain_lock:
            if _retrain_in_progress:
                log.info("[GNNRetrain] Retrain already in progress, skipping trigger")
                return
            _retrain_in_progress = True

        log.info("[GNNRetrain] Triggering background retraining at %d FP labels", count)
        # Log signal breakdown for observability
        try:
            _log_signal_breakdown(db)
        except Exception:
            pass

        def _run():
            global _retrain_in_progress
            try:
                from core.gnn_trainer import train_from_feedback
                train_from_feedback(count)
            except ImportError:
                log.info("[GNNRetrain] gnn_trainer not yet available — skipping")
            except Exception as exc:
                log.exception("[GNNRetrain] Training failed: %s", exc)
                _log_retrain_run(count, None, None, False, str(exc))
            finally:
                with _retrain_lock:
                    _retrain_in_progress = False

        t = threading.Thread(target=_run, daemon=True, name="gnn-retrain")
        t.start()

    except Exception as exc:
        log.warning("[GNNRetrain] trigger check failed: %s", exc)
        with _retrain_lock:
            _retrain_in_progress = False


def _log_retrain_run(training_size, f1_before, f1_after, swapped, notes=None, duration_s=None):
    """Log a retraining run to the FPRetrainRun table."""
    try:
        from api.db import SessionLocal, FPRetrainRun
        db = SessionLocal()
        try:
            run = FPRetrainRun(
                training_size = training_size,
                f1_before     = f1_before,
                f1_after      = f1_after,
                model_swapped = swapped,
                notes         = notes,
                duration_s    = duration_s,
            )
            db.add(run)
            db.commit()
        finally:
            db.close()
    except Exception as exc:
        log.warning("[GNNRetrain] Failed to log retrain run: %s", exc)


def _log_signal_breakdown(db) -> None:
    """
    Log a breakdown of available training labels across all 4 signal sources.
    Called before each retrain trigger for observability.
    """
    try:
        from api.db import FPFeedback, FPPattern, Finding

        n_fp_feedback = db.query(FPFeedback).filter(
            FPFeedback.finding_id.isnot(None)
        ).distinct(FPFeedback.finding_id).count()

        n_suppressed = db.query(FPPattern).filter_by(auto_suppressed=True).count()

        n_ai_tp = db.query(Finding).filter(
            Finding.ai_verdict == "TRUE_POSITIVE",
            Finding.ai_confidence >= 0.70,
        ).count()

        n_ai_fp = db.query(Finding).filter(
            Finding.ai_verdict == "FALSE_POSITIVE",
            Finding.ai_confidence >= 0.80,
        ).count()

        n_exploit = db.query(Finding).filter(
            Finding.exploit_confirmed == True  # noqa: E712
        ).count()

        log.info(
            "[GNNRetrain] Signal breakdown — "
            "FP Feedback: %d label-0 | "
            "Auto-suppressed patterns: %d label-0 | "
            "AI Triage TP: %d label-1 | AI Triage FP: %d label-0 | "
            "Exploitability confirmed: %d label-1",
            n_fp_feedback, n_suppressed, n_ai_tp, n_ai_fp, n_exploit,
        )
    except Exception as exc:
        log.debug("[GNNRetrain] Signal breakdown failed (non-fatal): %s", exc)


# ---------------------------------------------------------------------------
# Continuous GNN Training Daemon
# ---------------------------------------------------------------------------
_GNN_DAEMON_INTERVAL_H = float(os.getenv("GNN_RETRAIN_INTERVAL_H", "6"))  # retrain every N hours
_GNN_DAEMON_INITIAL_DELAY_S = int(os.getenv("GNN_INITIAL_DELAY_S", "30"))  # wait 30s after startup
_gnn_daemon_stop = threading.Event()
_gnn_daemon_started = False


def _gnn_continuous_loop() -> None:
    """
    Background daemon that continuously trains the GNN from all labeled findings
    already in the DB. Runs immediately on startup (after a short delay), then
    every GNN_RETRAIN_INTERVAL_H hours.

    Signal sources used:
      • User FP feedback (FPFeedback records)      → label 0
      • Auto-suppressed patterns (FPPattern)        → label 0
      • AI Triage verdicts (Finding.ai_verdict)    → label 0 or 1
      • Exploitability engine (exploit_confirmed)  → label 1
    """
    global _retrain_in_progress

    log.info(
        "[GNNDaemon] Continuous training daemon started — "
        "initial delay %ds, then every %.1fh",
        _GNN_DAEMON_INITIAL_DELAY_S, _GNN_DAEMON_INTERVAL_H,
    )

    # Wait for server to fully initialize before first run
    _gnn_daemon_stop.wait(_GNN_DAEMON_INITIAL_DELAY_S)
    if _gnn_daemon_stop.is_set():
        return

    interval_s = _GNN_DAEMON_INTERVAL_H * 3600

    while not _gnn_daemon_stop.is_set():
        # ── Collect label count from all sources ──────────────────────────────
        total_labels = 0
        try:
            from api.db import SessionLocal, FPFeedback, FPPattern, Finding
            db = SessionLocal()
            try:
                n_fp  = db.query(FPFeedback).count()
                n_pat = db.query(FPPattern).filter_by(auto_suppressed=True).count()
                n_ai  = db.query(Finding).filter(
                    Finding.ai_verdict.in_(["TRUE_POSITIVE", "FALSE_POSITIVE"])
                ).count()
                n_exp = db.query(Finding).filter(Finding.exploit_confirmed == True).count()  # noqa
                total_labels = n_fp + n_pat + n_ai + n_exp
                log.info(
                    "[GNNDaemon] Label inventory — FPFeedback: %d | Patterns: %d | "
                    "AI verdicts: %d | Exploit: %d | Total: %d",
                    n_fp, n_pat, n_ai, n_exp, total_labels,
                )
            finally:
                db.close()
        except Exception as exc:
            log.warning("[GNNDaemon] Label count failed: %s", exc)

        # ── Trigger training if we have enough labels ─────────────────────────
        if total_labels >= 30:
            with _retrain_lock:
                already = _retrain_in_progress
                if not already:
                    _retrain_in_progress = True

            if already:
                log.info("[GNNDaemon] Skipping — retrain already in progress")
            else:
                log.info("[GNNDaemon] Kicking off GNN training run (total_labels=%d)", total_labels)

                def _run_training(label_count=total_labels):
                    global _retrain_in_progress
                    try:
                        from core.gnn_trainer import train_from_feedback
                        train_from_feedback(label_count)
                    except ImportError:
                        log.warning("[GNNDaemon] PyTorch/PyG not installed — skipping training. "
                                    "Install with: pip install torch torch-geometric")
                    except Exception as exc:
                        log.exception("[GNNDaemon] Training run failed: %s", exc)
                    finally:
                        with _retrain_lock:
                            _retrain_in_progress = False

                t = threading.Thread(
                    target=_run_training, daemon=True, name="gnn-continuous-train"
                )
                t.start()
        else:
            log.info(
                "[GNNDaemon] Not enough labels (%d < 30) for training — will retry in %.1fh",
                total_labels, _GNN_DAEMON_INTERVAL_H,
            )

        # Sleep for the configured interval, wake up if stop is requested
        _gnn_daemon_stop.wait(interval_s)

    log.info("[GNNDaemon] Continuous training daemon stopped")


def start_gnn_continuous_trainer() -> None:
    """
    Start the continuous GNN training daemon thread.
    Safe to call multiple times — only starts one daemon.
    """
    global _gnn_daemon_started
    if _gnn_daemon_started:
        log.debug("[GNNDaemon] Daemon already running, skipping start")
        return
    _gnn_daemon_stop.clear()
    _gnn_daemon_started = True
    t = threading.Thread(
        target=_gnn_continuous_loop, daemon=True, name="gnn-daemon"
    )
    t.start()
    log.info("[GNNDaemon] Daemon thread launched")
