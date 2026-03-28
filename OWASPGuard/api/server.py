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
import json
import logging
import shutil
import tempfile
import threading
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from contextlib import asynccontextmanager

import sys
from fastapi import BackgroundTasks, FastAPI, HTTPException, Header, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

log = logging.getLogger(__name__)

# Ensure project root (OWASPGuard) is importable
_project_dir = Path(__file__).resolve().parent
project_root = _project_dir.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from core.scan_service import run_scan as run_scan_service  # noqa: E402
from reporting.pdf_report import PDFReportGenerator  # noqa: E402

from OWASPGuard.api.db import (  # noqa: E402
    init_db, get_db, User, UserRole,
    Repository, Scan, Finding, VulnerabilityEvent,
    VulnStatus, EventType, scan_findings,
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
    if url.startswith("https://github.com/"):
        path = url[len("https://github.com/"):].strip("/")
        parts = path.split("/")
        if len(parts) >= 2:
            owner, repo = parts[0], parts[1]
            repo = repo[:-4] if repo.endswith(".git") else repo
            return f"https://github.com/{owner}/{repo}.git"
        return url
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


def _inject_token_into_url(clone_url: str, token: str) -> str:
    if token and clone_url.startswith("https://github.com/"):
        repo_path = clone_url[len("https://github.com/"):]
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

class ScanGitHubRequest(BaseModel):
    repo_url: str = Field(..., description="GitHub repository URL")
    github_token: Optional[str] = Field(default=None)
    branch: Optional[str] = Field(default=None)
    scan_all_branches: bool = Field(default=False, description="Scan all remote branches")
    languages: List[str] = Field(default_factory=lambda: ["python", "javascript"])
    max_workers: int = Field(default=4, ge=1, le=32)
    use_online_cve: bool = Field(default=True)

class PdfReportRequest(BaseModel):
    results: Dict[str, Any] = Field(...)


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# FP filter helper: exclude findings with ai_verdict=FALSE_POSITIVE & confidence>79%
# ---------------------------------------------------------------------------
_FP_FILTER_THRESHOLD = 0.79

def _fp_base_query(db: Session):
    """Base query for findings EXCLUDING high-confidence false positives."""
    from sqlalchemy import or_, and_
    return db.query(Finding).filter(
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
    )


# ---------------------------------------------------------------------------
# Auto-scan background service
# ---------------------------------------------------------------------------
_auto_scan_stop = threading.Event()
_AUTO_SCAN_INTERVAL = 28800  # 8 hours between full cycles

def _auto_scan_worker():
    """Background thread: scans all repos, all branches, one by one."""
    import time
    time.sleep(10)  # Wait for server to fully start
    log.info("[AutoScan] Background scanner started")

    while not _auto_scan_stop.is_set():
        try:
            db = next(get_db())
            repos = db.query(Repository).all()
            if not repos:
                log.info("[AutoScan] No repos to scan, sleeping...")
                _auto_scan_stop.wait(_AUTO_SCAN_INTERVAL)
                continue

            log.info("[AutoScan] Starting cycle: %d repos", len(repos))

            for repo in repos:
                if _auto_scan_stop.is_set():
                    break

                repo_url = repo.url or repo.name
                if not repo_url or "github.com" not in repo_url:
                    continue

                log.info("[AutoScan] Scanning repo: %s", repo.name)

                # Clone and scan all branches
                temp_dir = tempfile.mkdtemp(prefix="owaspguard_autoscan_")
                try:
                    if not GIT_AVAILABLE:
                        log.warning("[AutoScan] GitPython not available, skipping")
                        continue

                    clone_url = _normalize_github_url(repo_url)
                    # Use per-repo GitHub token if available
                    repo_token = repo.github_token or None
                    auth_url = _inject_token_into_url(clone_url, repo_token) if repo_token else clone_url
                    try:
                        git_repo = git.Repo.clone_from(
                            url=auth_url, to_path=temp_dir,
                            no_single_branch=True,
                        )
                    except Exception as clone_exc:
                        log.warning("[AutoScan] Clone failed for %s: %s", repo.name, clone_exc)
                        continue

                    # Get all remote branches
                    try:
                        remote_refs = git_repo.remote().refs
                        branches = [
                            ref.remote_head for ref in remote_refs
                            if ref.remote_head != "HEAD"
                        ]
                    except Exception:
                        branches = ["HEAD"]
                    if not branches:
                        branches = ["HEAD"]

                    log.info("[AutoScan] %s has %d branches: %s", repo.name, len(branches), branches)

                    all_findings = []
                    all_stats = {}
                    branches_scanned = []

                    for branch_name in branches:
                        if _auto_scan_stop.is_set():
                            break

                        log.info("[AutoScan] Scanning %s @ %s", repo.name, branch_name)
                        if branch_name not in ("HEAD", "default"):
                            try:
                                git_repo.git.checkout(f"origin/{branch_name}", force=True)
                            except Exception as co_exc:
                                log.warning("[AutoScan] Cannot checkout %s: %s", branch_name, co_exc)
                                continue

                        try:
                            results = run_scan_service(
                                project_path=temp_dir,
                                languages=["python", "javascript"],
                                max_workers=2,
                                use_online_cve=True,
                            )
                        except Exception as scan_exc:
                            log.warning("[AutoScan] Scan failed on %s/%s: %s", repo.name, branch_name, scan_exc)
                            continue

                        branch_safe = _make_json_safe(results)
                        branch_findings = branch_safe.get("findings", [])
                        for f in branch_findings:
                            f["branch"] = branch_name
                        all_findings.extend(branch_findings)
                        branches_scanned.append(branch_name)

                        branch_stats = branch_safe.get("stats", {})
                        for k, v in branch_stats.items():
                            if isinstance(v, (int, float)):
                                all_stats[k] = all_stats.get(k, 0) + v
                            elif k not in all_stats:
                                all_stats[k] = v

                    # Persist scan results
                    if all_findings:
                        all_stats["repo_url"] = clone_url
                        all_stats["source"] = "github"
                        all_stats["branch"] = ", ".join(branches_scanned)
                        all_stats["branches_scanned"] = branches_scanned
                        all_stats["auto_scan"] = True

                        try:
                            scan_db = next(get_db())
                            scan_id = _persist_scan_findings(
                                all_findings, "github", clone_url, all_stats, scan_db,
                            )
                            log.info("[AutoScan] %s — %d findings saved (scan #%d, branches: %s)",
                                    repo.name, len(all_findings), scan_id, branches_scanned)
                        except Exception as persist_exc:
                            log.warning("[AutoScan] Persist failed: %s", persist_exc)

                finally:
                    shutil.rmtree(temp_dir, ignore_errors=True)

                # Small delay between repos
                if not _auto_scan_stop.is_set():
                    time.sleep(5)

            log.info("[AutoScan] Cycle complete. Sleeping %ds...", _AUTO_SCAN_INTERVAL)
        except Exception as exc:
            log.exception("[AutoScan] Unexpected error: %s", exc)

        _auto_scan_stop.wait(_AUTO_SCAN_INTERVAL)

    log.info("[AutoScan] Background scanner stopped")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    log.info("[API] Database initialized, server ready")
    # Start auto-scan background thread
    _auto_scan_stop.clear()
    scan_thread = threading.Thread(target=_auto_scan_worker, daemon=True, name="auto-scan")
    scan_thread.start()
    log.info("[API] Auto-scan background service started")
    yield
    _auto_scan_stop.set()
    log.info("[API] Server stopped, auto-scan signalled to stop")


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
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role.value if u.role else "VIEWER",
            "created_at": u.created_at.isoformat() if u.created_at else None,
        }
        for u in users
    ]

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

# ============================= SCANS LIST ==================================

@app.get("/api/scans")
def list_scans(
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return all scans ordered by most recent first, with real severity data."""
    scans = (
        db.query(Scan)
        .order_by(Scan.started_at.desc())
        .limit(limit)
        .all()
    )
    result = []
    for s in scans:
        repo = db.query(Repository).filter(Repository.id == s.repo_id).first()

        # Get real severity breakdown for this scan's findings (excluding FP >79%)
        scan_finding_ids = db.execute(
            scan_findings.select().where(scan_findings.c.scan_id == s.id)
        ).fetchall()
        fids = [r.finding_id for r in scan_finding_ids]

        severity_breakdown = {}
        if fids:
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                severity_breakdown[sev] = _fp_base_query(db).filter(
                    Finding.id.in_(fids),
                    Finding.severity == sev,
                ).count()

        result.append({
            "id": s.id,
            "repo": repo.name if repo else s.scan_path,
            "source": s.scan_source,
            "status": s.status,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "finished_at": s.finished_at.isoformat() if s.finished_at else None,
            "total_vulnerabilities": s.total_vulns,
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
    """Return all repositories."""
    repos = db.query(Repository).order_by(Repository.id.desc()).all()
    result = []
    for r in repos:
        scan_count = db.query(Scan).filter(Scan.repo_id == r.id).count()
        finding_count = db.query(Finding).filter(Finding.repo_id == r.id).count()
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


@app.post("/api/repos")
def add_repo(
    body: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_developer_or_admin),
):
    """Register a new repository."""
    name = body.get("name", "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="Repository name required")
    existing = db.query(Repository).filter(Repository.name == name).first()
    if existing:
        raise HTTPException(status_code=409, detail="Repository already registered")
    repo = Repository(
        name=name,
        url=f"https://github.com/{name}.git" if "/" in name else name,
        platform=body.get("platform", "github"),
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    return {"id": repo.id, "name": repo.name, "url": repo.url, "platform": repo.platform}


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
            # Update token if not set
            if not existing.github_token:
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
    return {
        "total_discovered": len(repos_data),
        "registered": len(registered),
        "skipped": len(skipped),
        "repos": [{
            "name": rd["name"],
            "url": rd["url"],
            "private": rd["private"],
            "language": rd.get("language"),
            "status": "registered" if rd["name"] in registered else "already_exists",
        } for rd in repos_data],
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

    try:
        from core.exploitability_engine import analyze_exploitability, run_exploit_verification

        # Step 1: Generate exploit analysis
        analysis = analyze_exploitability(finding_dict, use_llm=True)

        # Step 2: Verify through AI SAST
        analysis = run_exploit_verification(finding_dict, analysis)

        # Step 3: Persist results
        finding.exploit_analysis = _make_json_safe(analysis)
        finding.exploit_confirmed = analysis.get("final_verdict") == "TRUE_POSITIVE" or (
            analysis.get("exploitable") is True and analysis.get("confidence", 0) >= 0.7
        )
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


# ============================= DASHBOARD FINDINGS ===========================

@app.get("/api/dashboard/findings")
def dashboard_findings(
    limit: int = Query(500, ge=1, le=2000),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    scan_type: Optional[str] = Query(None),
    repo_id: Optional[int] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return all findings across all scans for the dashboard initial load."""
    q = _fp_base_query(db)
    if severity:
        q = q.filter(Finding.severity == severity.upper())
    if status:
        q = q.filter(Finding.status == status.upper())
    if scan_type:
        q = q.filter(Finding.scan_type == scan_type.upper())
    if repo_id:
        q = q.filter(Finding.repo_id == repo_id)
    total = q.count()
    findings = q.order_by(Finding.last_seen.desc()).offset(offset).limit(limit).all()

    # Severity summary
    sev_counts = {}
    base_q = _fp_base_query(db)
    if repo_id:
        base_q = base_q.filter(Finding.repo_id == repo_id)
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        sev_counts[sev] = base_q.filter(Finding.severity == sev).count()

    return {
        "total": total,
        "severity_summary": sev_counts,
        "findings": [_finding_to_dict(f) for f in findings],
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
    """Return all findings for a specific repository with severity summary."""
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")

    q = _fp_base_query(db).filter(Finding.repo_id == repo_id)
    if severity:
        q = q.filter(Finding.severity == severity.upper())
    total = q.count()
    findings = q.order_by(Finding.last_seen.desc()).offset(offset).limit(limit).all()

    # Severity summary
    sev_base = _fp_base_query(db).filter(Finding.repo_id == repo_id)
    sev_counts = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        sev_counts[sev] = sev_base.filter(Finding.severity == sev).count()

    return {
        "repo_id": repo_id,
        "repo_name": repo.name,
        "last_scan": repo.last_scan.isoformat() if repo.last_scan else None,
        "total": total,
        "severity_summary": sev_counts,
        "findings": [_finding_to_dict(f) for f in findings],
    }


# ============================= SCAN ========================================

def _persist_scan_findings(
    findings_list: list,
    source: str,
    source_path: str,
    stats: dict,
    db: Session,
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

    # Get existing OPEN findings for this repo
    existing_map = {}
    existing_findings = (
        db.query(Finding)
        .filter(Finding.repo_id == repo.id)
        .filter(Finding.status.in_([VulnStatus.OPEN, VulnStatus.FIXED]))
        .all()
    )
    for ef in existing_findings:
        key = (ef.file_path, ef.line_number, ef.vuln_type)
        existing_map[key] = ef

    seen_keys = set()
    for f_data in findings_list:
        fp = f_data.get("file_path", "") or ""
        ln = f_data.get("line_number", 0) or 0
        vt = f_data.get("vuln_type", "") or f_data.get("description", "unknown")
        key = (fp, ln, vt)
        seen_keys.add(key)

        existing = existing_map.get(key)
        if existing:
            # REDETECTED
            existing.last_seen = now
            existing.status = VulnStatus.OPEN
            existing.ml_confidence = f_data.get("ml_confidence") or existing.ml_confidence
            existing.ai_verdict = f_data.get("ai_verdict") or existing.ai_verdict
            existing.ai_confidence = f_data.get("ai_confidence") or existing.ai_confidence
            existing.ai_reasoning = f_data.get("ai_reasoning") or existing.ai_reasoning
            existing.severity = f_data.get("severity") or existing.severity
            existing.severity_score = f_data.get("severity_score") or existing.severity_score
            event = VulnerabilityEvent(
                finding_id=existing.id, event_type=EventType.REDETECTED,
                notes=f"Scan #{scan.id}",
            )
            db.add(event)
            db.execute(scan_findings.insert().values(scan_id=scan.id, finding_id=existing.id))
        else:
            # Check IGNORED
            ignored = (
                db.query(Finding)
                .filter(
                    Finding.repo_id == repo.id,
                    Finding.file_path == fp,
                    Finding.line_number == ln,
                    Finding.vuln_type == vt,
                    Finding.status == VulnStatus.IGNORED,
                )
                .first()
            )
            if ignored:
                db.execute(scan_findings.insert().values(scan_id=scan.id, finding_id=ignored.id))
                seen_keys.add(key)
                continue

            # NEW finding
            row = Finding(
                repo_id=repo.id,
                file_path=fp,
                line_number=ln,
                code_snippet=f_data.get("code_snippet") or f_data.get("line_content") or "",
                context_window=f_data.get("context_window") or "",
                vuln_type=vt,
                description=f_data.get("description") or "",
                owasp_category=f_data.get("owasp_category") or "",
                cwe_id=f_data.get("cwe_id") or "",
                cve_id=f_data.get("cve_id") or "",
                severity=f_data.get("severity") or "MEDIUM",
                severity_score=f_data.get("severity_score"),
                status=VulnStatus.OPEN,
                first_detected=now,
                last_seen=now,
                scan_type=f_data.get("scan_type") or "",
                rule_id=f_data.get("rule_id") or "",
                ml_confidence=f_data.get("ml_confidence"),
                ai_verdict=f_data.get("ai_verdict"),
                ai_confidence=f_data.get("ai_confidence"),
                ai_reasoning=f_data.get("ai_reasoning"),
                remediation=f_data.get("remediation") or f_data.get("recommendation") or "",
                exploit_example=f_data.get("exploit_example") or "",
                secure_fix=f_data.get("secure_fix") or "",
                package=f_data.get("package") or "",
                version=f_data.get("version") or "",
            )
            db.add(row)
            db.flush()
            event = VulnerabilityEvent(
                finding_id=row.id, event_type=EventType.DETECTED,
                notes=f"Scan #{scan.id}",
            )
            db.add(event)
            db.execute(scan_findings.insert().values(scan_id=scan.id, finding_id=row.id))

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
    db.commit()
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
    if status:
        q = q.filter(Finding.status == status)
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
    d = _finding_to_dict(f)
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


@app.post("/api/vulnerabilities/{vuln_id}/ignore")
def ignore_vulnerability(
    vuln_id: int,
    notes: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    f = db.query(Finding).filter(Finding.id == vuln_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    f.status = VulnStatus.IGNORED
    event = VulnerabilityEvent(
        finding_id=f.id, event_type=EventType.IGNORED,
        user_id=current_user.id,
        notes=notes or f"Manually ignored by {current_user.username}",
    )
    db.add(event)
    db.commit()
    return {"message": f"Vulnerability {vuln_id} ignored", "status": "IGNORED"}


def _finding_to_dict(f: Finding) -> dict:
    return {
        "id": f.id,
        "repo_id": f.repo_id,
        "file_path": f.file_path,
        "line_number": f.line_number,
        "code_snippet": f.code_snippet,
        "context_window": f.context_window,
        "vuln_type": f.vuln_type,
        "description": f.description,
        "owasp_category": f.owasp_category,
        "cwe_id": f.cwe_id,
        "cve_id": f.cve_id,
        "severity": f.severity,
        "severity_score": f.severity_score,
        "status": f.status.value if f.status else "OPEN",
        "first_detected": f.first_detected.isoformat() if f.first_detected else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
        "scan_type": f.scan_type,
        "rule_id": f.rule_id,
        "ml_confidence": f.ml_confidence,
        "ai_verdict": f.ai_verdict,
        "ai_confidence": f.ai_confidence,
        "ai_reasoning": f.ai_reasoning,
        "remediation": f.remediation,
        "exploit_example": f.exploit_example,
        "secure_fix": f.secure_fix,
        "package": f.package,
        "version": f.version,
        "exploit_analysis": f.exploit_analysis,
        "exploit_confirmed": f.exploit_confirmed,
    }


# ============================= ANALYTICS / STATS ===========================

@app.get("/api/stats")
def get_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Use FP-filtered queries to exclude false positives >79%
    base = _fp_base_query(db)
    total = base.count()
    open_c = base.filter(Finding.status == VulnStatus.OPEN).count()
    fixed_c = base.filter(Finding.status == VulnStatus.FIXED).count()
    ignored_c = base.filter(Finding.status == VulnStatus.IGNORED).count()
    repos = db.query(Repository).count()
    scans = db.query(Scan).count()

    sev_counts = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        sev_counts[sev] = base.filter(Finding.severity == sev).count()

    return {
        "total_findings": total,
        "open_findings": open_c,
        "fixed_findings": fixed_c,
        "ignored_findings": ignored_c,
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

    # Status distribution (excluding FP >79%)
    status_dist = {
        "OPEN": base.filter(Finding.status == VulnStatus.OPEN).count(),
        "FIXED": base.filter(Finding.status == VulnStatus.FIXED).count(),
        "IGNORED": base.filter(Finding.status == VulnStatus.IGNORED).count(),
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


# ============================= STATIC FILES ================================

_repo_root = project_root.parent
_candidates = [
    project_root / "frontend" / "dist",
    _repo_root / "frontend" / "dist",
    project_root / "web",
]
static_dir = next(
    (d for d in _candidates if d.exists() and (d / "index.html").exists()), None
)
if static_dir:
    # Catch-all for SPA routing — serve index.html for any non-API, non-file route
    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        file_path = static_dir / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(str(file_path))
        return FileResponse(str(static_dir / "index.html"))


def main():
    import uvicorn
    uvicorn.run("OWASPGuard.api.server:app", host="0.0.0.0", port=8000, reload=True)


if __name__ == "__main__":
    main()
