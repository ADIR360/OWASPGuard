"""
FastAPI server for the AI-Driven SAST Platform.

Endpoints:
  GET  /health                  → health check
  POST /api/repos               → register a repository
  GET  /api/repos               → list all repos
  POST /api/repos/{id}/scan     → trigger manual scan
  GET  /api/scans               → list recent scans
  GET  /api/scans/{id}          → scan details + status
  GET  /api/scans/{id}/findings → paginated findings
  GET  /api/stats               → dashboard metrics
  GET  /api/findings/{id}       → single finding detail
"""
import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

from db.models import (
    init_db, get_db, Repository, Scan, Finding,
    ScanStatus, Verdict, Severity,
)
from fetcher.scheduler import start_scheduler, stop_scheduler, trigger_manual_scan

log = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)


# ---------------------------------------------------------------------------
# App lifecycle
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown hooks."""
    init_db()
    start_scheduler()
    log.info("[API] Server ready")
    yield
    stop_scheduler()
    log.info("[API] Server stopped")


app = FastAPI(
    title="AI-Driven SAST Platform",
    description="Continuous security scanning with AI Security Council debate",
    version="1.0.0",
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
    token_env: Optional[str] = None   # name of env var holding PAT


class ScanOut(BaseModel):
    id: int
    repo_name: str
    commit_sha: Optional[str]
    trigger: str
    status: str
    started_at: Optional[datetime]
    finished_at: Optional[datetime]
    finding_count: int

    class Config:
        from_attributes = True


class FindingOut(BaseModel):
    id: int
    file_path: str
    line_number: int
    vuln_type: str
    severity: str
    owasp_category: Optional[str]
    cwe_id: Optional[str]
    detected_by: list
    ml_confidence: Optional[float]
    verdict: Optional[str]
    council_confidence: Optional[float]
    include_in_report: bool
    description: Optional[str]
    exploit_example: Optional[str]
    secure_fix: Optional[str]
    judge_reasoning: Optional[str]

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "time": datetime.now(timezone.utc).isoformat()}


# ---- Repositories ----------------------------------------------------------

@app.post("/api/repos", status_code=201)
def register_repo(body: RepoCreate, db: Session = Depends(get_db)):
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
def list_repos(db: Session = Depends(get_db)):
    repos = db.query(Repository).all()
    return [{"id": r.id, "name": r.name, "platform": r.platform, "active": r.active}
            for r in repos]


@app.post("/api/repos/{repo_id}/scan")
def trigger_scan(repo_id: int, background_tasks: BackgroundTasks,
                 db: Session = Depends(get_db)):
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    trigger_manual_scan(repo.name, repo.platform)
    return {"message": f"Scan enqueued for {repo.name}"}


# ---- Scans -----------------------------------------------------------------

@app.get("/api/scans")
def list_scans(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)):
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
            "finding_count": len(s.findings),
        })
    return result


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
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
        "finding_count": len(scan.findings),
    }


@app.get("/api/scans/{scan_id}/findings")
def get_scan_findings(
    scan_id: int,
    verdict: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    include_fps: bool = Query(False),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    q = db.query(Finding).filter(Finding.scan_id == scan_id)

    if not include_fps:
        q = q.filter(Finding.include_in_report == True)  # noqa: E712
    if verdict:
        q = q.filter(Finding.verdict == verdict)
    if severity:
        q = q.filter(Finding.severity == severity)

    total = q.count()
    findings = q.order_by(Finding.id).offset(offset).limit(limit).all()

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "findings": [
            {
                "id": f.id,
                "file": f.file_path,
                "line": f.line_number,
                "type": f.vuln_type,
                "severity": f.severity,
                "owasp": f.owasp_category,
                "cwe": f.cwe_id,
                "detected_by": f.detected_by,
                "ml_confidence": f.ml_confidence,
                "verdict": f.verdict,
                "council_conf": f.council_confidence,
                "description": f.description,
                "exploit": f.exploit_example,
                "fix": f.secure_fix,
                "reasoning": f.judge_reasoning,
            }
            for f in findings
        ],
    }


# ---- Dashboard stats -------------------------------------------------------

@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    total_repos   = db.query(Repository).count()
    total_scans   = db.query(Scan).count()
    total_findings= db.query(Finding).count()
    true_positives = db.query(Finding).filter(Finding.verdict == Verdict.TRUE_POSITIVE).count()
    false_positives= db.query(Finding).filter(Finding.verdict == Verdict.FALSE_POSITIVE).count()

    by_severity = {}
    for sev in Severity:
        by_severity[sev.value] = db.query(Finding).filter(Finding.severity == sev).count()

    return {
        "repos": total_repos,
        "scans": total_scans,
        "findings": total_findings,
        "true_positives":  true_positives,
        "false_positives": false_positives,
        "fp_rate": round(false_positives / max(total_findings, 1), 3),
        "by_severity": by_severity,
    }


# ---------------------------------------------------------------------------
# Run directly
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.server:app", host="0.0.0.0", port=8001, reload=True)
