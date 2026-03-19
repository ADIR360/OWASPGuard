"""
FastAPI server for the AI-Driven SAST Platform.

Endpoints:
  # Auth
  POST /api/auth/signup            → create account
  POST /api/auth/login             → login, get JWT
  GET  /api/auth/me                → current user profile

  # Repositories
  POST /api/repos                  → register a repository
  GET  /api/repos                  → list all repos
  POST /api/repos/{id}/scan        → trigger manual scan

  # Scans
  GET  /api/scans                  → list recent scans
  GET  /api/scans/{id}             → scan details + status

  # Vulnerabilities
  GET  /api/vulnerabilities        → all vulns with filters
  GET  /api/vulnerabilities/{id}   → detail + events timeline
  POST /api/vulnerabilities/{id}/ignore → admin ignore

  # Analytics & Audit
  GET  /api/stats                  → dashboard metrics
  GET  /api/analytics              → charts data (severity, over time)
  GET  /api/audit-log              → filterable event history

  GET  /health                     → health check
"""
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import func, case, desc
from sqlalchemy.orm import Session

from db.models import (
    init_db, get_db, Repository, Scan, Finding,
    ScanStatus, Verdict, Severity, VulnStatus,
    User, UserRole, VulnerabilityEvent, EventType, scan_findings,
)
from api.auth import (
    SignupRequest, LoginRequest, TokenResponse, UserOut,
    signup as auth_signup, login as auth_login,
    get_current_user, require_admin,
)

log = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)


# ---------------------------------------------------------------------------
# App lifecycle
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown hooks."""
    init_db()
    try:
        from fetcher.scheduler import start_scheduler, stop_scheduler
        start_scheduler()
        log.info("[API] Scheduler started")
    except Exception as exc:
        log.warning("[API] Scheduler not started: %s", exc)
    log.info("[API] Server ready")
    yield
    try:
        from fetcher.scheduler import stop_scheduler
        stop_scheduler()
    except Exception:
        pass
    log.info("[API] Server stopped")


app = FastAPI(
    title="AI-Driven SAST Platform",
    description="Continuous security scanning with AI Security Council debate",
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


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------

class RepoCreate(BaseModel):
    name: str          # "owner/repo"
    platform: str = "github"
    token_env: Optional[str] = None


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "time": datetime.now(timezone.utc).isoformat()}


# ============================== AUTH ========================================

@app.post("/api/auth/signup", response_model=TokenResponse)
def api_signup(body: SignupRequest, db: Session = Depends(get_db)):
    return auth_signup(body, db)


@app.post("/api/auth/login", response_model=TokenResponse)
def api_login(body: LoginRequest, db: Session = Depends(get_db)):
    return auth_login(body, db)


@app.get("/api/auth/me")
def api_me(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role.value if current_user.role else "DEVELOPER",
        "created_at": current_user.created_at,
    }


# ============================== REPOSITORIES ================================

@app.post("/api/repos", status_code=201)
def register_repo(
    body: RepoCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    existing = db.query(Repository).filter(Repository.name == body.name).first()
    if existing:
        raise HTTPException(status_code=400, detail="Repository already registered")
    repo = Repository(
        name=body.name,
        url=f"https://{body.platform}.com/{body.name}",
        platform=body.platform,
        token_env=body.token_env,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    return {"id": repo.id, "name": repo.name, "platform": repo.platform}


@app.get("/api/repos")
def list_repos(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    repos = db.query(Repository).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "platform": r.platform,
            "active": r.active,
            "last_scan": r.last_scan,
            "created_at": r.created_at,
        }
        for r in repos
    ]


@app.post("/api/repos/{repo_id}/scan")
def trigger_scan(
    repo_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    try:
        from fetcher.scheduler import trigger_manual_scan
        trigger_manual_scan(repo.name, repo.platform)
    except Exception as exc:
        log.warning("[API] Manual trigger failed: %s", exc)
    return {"message": f"Scan enqueued for {repo.name}"}


# ============================== SCANS =======================================

@app.get("/api/scans")
def list_scans(
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scans = db.query(Scan).order_by(Scan.id.desc()).limit(limit).all()
    result = []
    for s in scans:
        result.append({
            "id": s.id,
            "repo": s.repository.name if s.repository else None,
            "commit_sha": s.commit_sha,
            "trigger": s.trigger,
            "status": s.status,
            "started_at": s.started_at,
            "finished_at": s.finished_at,
            "total_vulnerabilities": s.total_vulnerabilities,
        })
    return result


@app.get("/api/scans/{scan_id}")
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {
        "id": scan.id,
        "repo": scan.repository.name if scan.repository else None,
        "commit_sha": scan.commit_sha,
        "trigger": scan.trigger,
        "status": scan.status,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "meta": scan.scan_meta,
        "total_vulnerabilities": scan.total_vulnerabilities,
    }


# ============================== VULNERABILITIES =============================

@app.get("/api/vulnerabilities")
def list_vulnerabilities(
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    repo_id: Optional[int] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(Finding)
    if status:
        q = q.filter(Finding.status == status)
    if severity:
        q = q.filter(Finding.severity == severity)
    if repo_id:
        q = q.filter(Finding.repo_id == repo_id)

    total = q.count()
    findings = q.order_by(Finding.id.desc()).offset(offset).limit(limit).all()

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "findings": [
            {
                "id": f.id,
                "repo_id": f.repo_id,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "vuln_type": f.vuln_type,
                "severity": f.severity.value if f.severity else "MEDIUM",
                "status": f.status.value if f.status else "OPEN",
                "owasp_category": f.owasp_category,
                "cwe_id": f.cwe_id,
                "ml_confidence": f.ml_confidence,
                "verdict": f.verdict.value if f.verdict else None,
                "first_detected": f.first_detected,
                "last_seen": f.last_seen,
                "description": f.description,
            }
            for f in findings
        ],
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

    return {
        "id": f.id,
        "repo_id": f.repo_id,
        "file_path": f.file_path,
        "line_number": f.line_number,
        "col": f.col,
        "code_snippet": f.code_snippet,
        "context_window": f.context_window,
        "vuln_type": f.vuln_type,
        "severity": f.severity.value if f.severity else "MEDIUM",
        "status": f.status.value if f.status else "OPEN",
        "owasp_category": f.owasp_category,
        "cwe_id": f.cwe_id,
        "ml_confidence": f.ml_confidence,
        "ml_model": f.ml_model,
        "verdict": f.verdict.value if f.verdict else None,
        "council_confidence": f.council_confidence,
        "judge_reasoning": f.judge_reasoning,
        "description": f.description,
        "exploit_example": f.exploit_example,
        "secure_fix": f.secure_fix,
        "first_detected": f.first_detected,
        "last_seen": f.last_seen,
        "include_in_report": f.include_in_report,
        "events": [
            {
                "id": e.id,
                "event_type": e.event_type.value if e.event_type else None,
                "user_id": e.user_id,
                "username": e.user.username if e.user else None,
                "timestamp": e.timestamp,
                "notes": e.notes,
            }
            for e in events
        ],
    }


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
        finding_id=f.id,
        event_type=EventType.IGNORED,
        user_id=current_user.id,
        notes=notes or f"Ignored by {current_user.username}",
    )
    db.add(event)
    db.commit()
    return {"message": f"Vulnerability {vuln_id} marked as IGNORED", "status": "IGNORED"}


# ============================== DASHBOARD STATS ============================

@app.get("/api/stats")
def get_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total_repos    = db.query(Repository).count()
    total_scans    = db.query(Scan).count()
    total_findings = db.query(Finding).count()
    open_findings  = db.query(Finding).filter(Finding.status == VulnStatus.OPEN).count()
    fixed_findings = db.query(Finding).filter(Finding.status == VulnStatus.FIXED).count()
    ignored_count  = db.query(Finding).filter(Finding.status == VulnStatus.IGNORED).count()

    by_severity = {}
    for sev in Severity:
        by_severity[sev.value] = db.query(Finding).filter(Finding.severity == sev).count()

    high_severity = by_severity.get("CRITICAL", 0) + by_severity.get("HIGH", 0)

    return {
        "total_repos": total_repos,
        "total_scans": total_scans,
        "total_findings": total_findings,
        "open_findings": open_findings,
        "fixed_findings": fixed_findings,
        "ignored_findings": ignored_count,
        "high_severity": high_severity,
        "by_severity": by_severity,
    }


# ============================== ANALYTICS ==================================

@app.get("/api/analytics")
def get_analytics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Severity distribution
    severity_dist = {}
    for sev in Severity:
        severity_dist[sev.value] = db.query(Finding).filter(Finding.severity == sev).count()

    # Vulnerabilities over time (by scan)
    scans = (
        db.query(Scan)
        .filter(Scan.status == ScanStatus.DONE)
        .order_by(Scan.finished_at)
        .all()
    )
    over_time = []
    for s in scans:
        over_time.append({
            "scan_id": s.id,
            "date": s.finished_at.isoformat() if s.finished_at else None,
            "total": s.total_vulnerabilities,
            "repo": s.repository.name if s.repository else None,
        })

    # Status distribution
    status_dist = {
        "OPEN": db.query(Finding).filter(Finding.status == VulnStatus.OPEN).count(),
        "FIXED": db.query(Finding).filter(Finding.status == VulnStatus.FIXED).count(),
        "IGNORED": db.query(Finding).filter(Finding.status == VulnStatus.IGNORED).count(),
    }

    return {
        "severity_distribution": severity_dist,
        "vulnerabilities_over_time": over_time,
        "status_distribution": status_dist,
    }


# ============================== AUDIT LOG ==================================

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
        "offset": offset,
        "limit": limit,
        "events": [
            {
                "id": e.id,
                "finding_id": e.finding_id,
                "event_type": e.event_type.value if e.event_type else None,
                "user_id": e.user_id,
                "username": e.user.username if e.user else None,
                "timestamp": e.timestamp,
                "notes": e.notes,
                "vuln_type": e.finding.vuln_type if e.finding else None,
                "file_path": e.finding.file_path if e.finding else None,
            }
            for e in events
        ],
    }


# ---------------------------------------------------------------------------
# Run directly
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.server:app", host="0.0.0.0", port=8001, reload=True)
