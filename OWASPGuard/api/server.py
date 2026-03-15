import json
import logging
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import sys
from fastapi import BackgroundTasks, FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

log = logging.getLogger(__name__)

# Ensure project root (OWASPGuard) is importable - resolve to absolute path
_project_dir = Path(__file__).resolve().parent
project_root = _project_dir.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from core.scan_service import run_scan as run_scan_service  # noqa: E402
from reporting.pdf_report import PDFReportGenerator  # noqa: E402

try:
    import git
    GIT_AVAILABLE = True
except ImportError:
    GIT_AVAILABLE = False


# ---------------------------------------------------------------------------
# JSON serialization helper
# ---------------------------------------------------------------------------

def _make_json_safe(obj: Any) -> Any:
    """
    Recursively convert an object tree into JSON-serializable types.
    Handles Path, bytes, sets, enums, and anything that can't be serialized.
    """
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
    # Enum, or anything with a .value attribute
    if hasattr(obj, "value"):
        return obj.value
    # Try direct JSON round-trip to catch any remaining issues
    try:
        json.dumps(obj)
        return obj
    except (TypeError, ValueError):
        return str(obj)


# ---------------------------------------------------------------------------
# URL normalizer
# ---------------------------------------------------------------------------

def _normalize_github_url(url: str) -> str:
    """Convert various GitHub URL formats (and deep links) to a clone URL."""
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
    """Embed a GitHub PAT into the clone URL for private repo access."""
    if token and clone_url.startswith("https://github.com/"):
        repo_path = clone_url[len("https://github.com/"):]
        return f"https://{token}@github.com/{repo_path}"
    return clone_url


# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    project_path: str = Field(
        ...,
        description="Absolute or relative path to the project to scan.",
    )
    languages: List[str] = Field(
        default_factory=lambda: ["python", "javascript"],
    )
    max_workers: int = Field(default=4, ge=1, le=32)
    use_online_cve: bool = Field(default=True)


class ScanGitHubRequest(BaseModel):
    repo_url: str = Field(
        ...,
        description="GitHub repository URL (e.g. https://github.com/owner/repo)",
    )
    github_token: Optional[str] = Field(
        default=None,
        description="GitHub Personal Access Token (for private repos / higher rate limits). "
                    "Can also be sent via X-GitHub-Token header.",
    )
    branch: Optional[str] = Field(
        default=None,
        description="Branch to clone. Default: default branch.",
    )
    languages: List[str] = Field(
        default_factory=lambda: ["python", "javascript"],
    )
    max_workers: int = Field(default=4, ge=1, le=32)
    use_online_cve: bool = Field(default=True)


class PdfReportRequest(BaseModel):
    results: Dict[str, Any] = Field(
        ...,
        description="Full scan results object as returned by /api/scan or /api/scan/github.",
    )


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="OWASPGuard API",
    description="FastAPI backend for OWASPGuard SAST/SCA/Config scanning.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/api/health")
async def health() -> dict:
    return {"status": "ok"}


@app.get("/api/info")
async def info() -> dict:
    return {
        "status": "ok",
        "version": "1.0.0",
        "github_scan": GIT_AVAILABLE,
        "endpoints": ["/api/scan", "/api/scan/github", "/api/report/pdf"],
    }


@app.post("/api/scan")
async def scan_project(request: ScanRequest) -> dict:
    """
    Run a full OWASPGuard scan for a given local project path.
    """
    project_path = Path(request.project_path).expanduser().resolve()
    if not project_path.exists():
        raise HTTPException(
            status_code=400,
            detail=f"Project path does not exist: {project_path}",
        )
    try:
        results = run_scan_service(
            project_path=str(project_path),
            languages=request.languages,
            max_workers=request.max_workers,
            use_online_cve=request.use_online_cve,
        )
        return _make_json_safe(results)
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
    """
    Clone a GitHub repository and run a full OWASPGuard scan.

    Accepts:
      - https://github.com/owner/repo
      - github.com/owner/repo
      - git@github.com:owner/repo.git

    Token priority: request.github_token → X-GitHub-Token header → public (unauthenticated)
    """
    if not GIT_AVAILABLE:
        raise HTTPException(
            status_code=500,
            detail="GitPython is required. Install with: pip install GitPython",
        )

    clone_url = _normalize_github_url(request.repo_url)
    if "github.com" not in clone_url:
        raise HTTPException(
            status_code=400,
            detail="Only GitHub repository URLs are supported",
        )

    # Resolve GitHub token (body → header → none)
    token = request.github_token or x_github_token
    if token:
        auth_clone_url = _inject_token_into_url(clone_url, token)
        log.info("[GitHub] Cloning with token auth: %s", clone_url)
    else:
        auth_clone_url = clone_url
        log.info("[GitHub] Cloning without auth (public): %s", clone_url)

    temp_dir = tempfile.mkdtemp(prefix="owaspguard_scan_")
    try:
        # Clone
        clone_opts: dict = {"url": auth_clone_url, "to_path": temp_dir, "depth": 1}
        if request.branch:
            clone_opts["branch"] = request.branch

        try:
            git.Repo.clone_from(**clone_opts)
        except git.GitCommandError as git_exc:
            err = str(git_exc)
            if "Authentication failed" in err or "could not read Username" in err:
                raise HTTPException(
                    status_code=401,
                    detail="GitHub authentication failed. For private repos, provide a GitHub token "
                           "via the github_token field or X-GitHub-Token header.",
                )
            if "Repository not found" in err or "not found" in err.lower():
                raise HTTPException(
                    status_code=404,
                    detail=f"Repository not found: {request.repo_url}",
                )
            raise HTTPException(
                status_code=422,
                detail=f"Failed to clone repository: {err[:300]}",
            )

        # Scan
        try:
            results = run_scan_service(
                project_path=temp_dir,
                languages=request.languages,
                max_workers=request.max_workers,
                use_online_cve=request.use_online_cve,
            )
        except Exception as scan_exc:
            log.exception("[/api/scan/github] Scan phase failed")
            raise HTTPException(
                status_code=500,
                detail=f"Scan failed after cloning: {scan_exc}",
            )

        # Enrich stats
        safe_results = _make_json_safe(results)
        if "stats" not in safe_results:
            safe_results["stats"] = {}
        safe_results["stats"]["repo_url"] = clone_url
        safe_results["stats"]["source"] = "github"
        safe_results["stats"]["branch"] = request.branch or "default"
        safe_results["stats"]["authenticated"] = bool(token)
        return safe_results

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@app.post("/api/report/pdf")
async def generate_pdf_report(
    request: PdfReportRequest,
    background_tasks: BackgroundTasks,
) -> FileResponse:
    """Generate a PDF report from scan results."""
    try:
        tmp_dir = tempfile.mkdtemp(prefix="owaspguard_pdf_")
        generator = PDFReportGenerator()
        safe_results = _make_json_safe(request.results)
        pdf_path = generator.generate(safe_results, output_dir=tmp_dir)
        background_tasks.add_task(shutil.rmtree, tmp_dir, ignore_errors=True)
        return FileResponse(
            path=pdf_path,
            media_type="application/pdf",
            filename=Path(pdf_path).name,
        )
    except Exception as exc:
        log.exception("[/api/report/pdf] PDF generation failed")
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF: {exc}")


# ---------------------------------------------------------------------------
# Serve frontend
# ---------------------------------------------------------------------------

_repo_root = project_root.parent
_candidates = [
    _repo_root / "frontend" / "dist",
    project_root / "frontend" / "dist",
    project_root / "web",
]
static_dir = next(
    (d for d in _candidates if d.exists() and (d / "index.html").exists()), None
)
if static_dir:
    app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="web")


def main():
    import uvicorn
    uvicorn.run("OWASPGuard.api.server:app", host="0.0.0.0", port=8000, reload=True)


if __name__ == "__main__":
    main()
