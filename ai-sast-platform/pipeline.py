"""
Main scan pipeline — orchestrates all phases for a single repository.

Flow:
  Fetch → SAST → Deduplicate → Context Expand → ML → Council → Persist
"""
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from sqlalchemy.orm import Session

from db.models import Scan, Finding, Repository, ScanStatus, Severity

log = logging.getLogger(__name__)


def run_pipeline(
    repo_name: str,
    platform: str = "github",
    trigger: str = "scheduled",
    db: Optional[Session] = None,
) -> dict:
    """
    Run the full scan pipeline for a repository.

    Args:
        repo_name: "owner/repo"
        platform:  "github" | "gitlab"
        trigger:   "scheduled" | "webhook" | "manual"
        db:        SQLAlchemy session (opened by caller)

    Returns:
        summary dict with finding counts
    """
    # ---- 0. Resolve / create DB repo record ----------------------------
    repo = db.query(Repository).filter(Repository.name == repo_name).first()
    if not repo:
        repo = Repository(name=repo_name, url=f"https://{platform}.com/{repo_name}", platform=platform)
        db.add(repo)
        db.commit()
        db.refresh(repo)

    scan = Scan(repo_id=repo.id, trigger=trigger, status=ScanStatus.RUNNING,
                started_at=datetime.now(timezone.utc))
    db.add(scan)
    db.commit()
    db.refresh(scan)

    log.info("[Pipeline] Scan #%d started — %s (%s)", scan.id, repo_name, trigger)

    try:
        # ---- 1. Fetch --------------------------------------------------
        clone_ctx = _fetch(repo_name, platform)
        scan.commit_sha = clone_ctx["commit_sha"]
        db.commit()

        repo_path = Path(clone_ctx["clone_path"])

        # ---- 2. SAST ---------------------------------------------------
        raw_findings = _run_sast(repo_path)
        log.info("[Pipeline] SAST: %d raw findings", len(raw_findings))

        # ---- 3. Deduplicate -------------------------------------------
        deduped = _deduplicate(raw_findings)
        log.info("[Pipeline] After dedup: %d unique findings", len(deduped))

        # ---- 4. Context expansion -------------------------------------
        expanded = _expand_context(deduped, repo_path)

        # ---- 5. ML classification -------------------------------------
        ml_scored = _run_ml(expanded)

        # ---- 6. AI Security Council (ambiguous findings only) ---------
        final = _run_council(ml_scored)

        # ---- 7. Persist -----------------------------------------------
        _persist_findings(scan.id, final, db)

        scan.status = ScanStatus.DONE
        scan.finished_at = datetime.now(timezone.utc)
        scan.scan_meta = {
            "raw": len(raw_findings),
            "deduped": len(deduped),
            "final": len(final),
        }
        db.commit()
        log.info("[Pipeline] Scan #%d complete — %d findings", scan.id, len(final))
        return {"scan_id": scan.id, "findings": len(final)}

    except Exception as exc:
        scan.status = ScanStatus.FAILED
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()
        log.error("[Pipeline] Scan #%d failed: %s", scan.id, exc)
        raise


# ---------------------------------------------------------------------------
# Phase implementations (each delegates to its dedicated module)
# ---------------------------------------------------------------------------

def _fetch(repo_name: str, platform: str) -> dict:
    if platform == "gitlab":
        from fetcher.gitlab_fetcher import GitLabFetcher
        return GitLabFetcher().fetch(repo_name)
    from fetcher.github_fetcher import GitHubFetcher
    return GitHubFetcher().fetch(repo_name)


def _run_sast(repo_path: Path) -> list[dict]:
    from scanners.semgrep_runner import SemgrepRunner
    from scanners.bandit_runner import BanditRunner
    from scanners.normalizer import normalize

    findings = []
    for runner_cls in [SemgrepRunner, BanditRunner]:
        try:
            raw = runner_cls().scan(repo_path)
            findings.extend(normalize(raw, scanner=runner_cls.__name__))
        except Exception as exc:
            log.warning("[SAST] %s failed: %s", runner_cls.__name__, exc)
    return findings


def _deduplicate(findings: list[dict]) -> list[dict]:
    from scanners.deduplicator import deduplicate
    return deduplicate(findings)


def _expand_context(findings: list[dict], repo_path: Path) -> list[dict]:
    from scanners.context_expander import expand_context
    return expand_context(findings, repo_path)


def _run_ml(findings: list[dict]) -> list[dict]:
    try:
        from ml.classifier import MLClassifier
        clf = MLClassifier()
        return clf.classify_batch(findings)
    except Exception as exc:
        log.warning("[ML] Classification skipped: %s", exc)
        return findings


def _run_council(findings: list[dict]) -> list[dict]:
    try:
        from council.debate import SecurityCouncil
        council = SecurityCouncil()
        return council.review_batch(findings)
    except Exception as exc:
        log.warning("[Council] Skipped: %s", exc)
        return findings


def _persist_findings(scan_id: int, findings: list[dict], db: Session) -> None:
    for f in findings:
        severity_str = f.get("severity", "MEDIUM").upper()
        try:
            sev = Severity[severity_str]
        except KeyError:
            sev = Severity.MEDIUM

        row = Finding(
            scan_id=scan_id,
            file_path=f.get("file", ""),
            line_number=f.get("line", 0),
            col=f.get("col", 0),
            code_snippet=f.get("code_snippet", ""),
            context_window=f.get("context_window", ""),
            vuln_type=f.get("vuln_type", "unknown"),
            owasp_category=f.get("owasp_category"),
            cwe_id=f.get("cwe_id"),
            severity=sev,
            detected_by=f.get("detected_by", []),
            ml_confidence=f.get("ml_confidence"),
            ml_model=f.get("ml_model"),
            verdict=f.get("verdict"),
            council_confidence=f.get("council_confidence"),
            fp_argument=f.get("fp_argument"),
            tp_argument=f.get("tp_argument"),
            fp_rebuttal=f.get("fp_rebuttal"),
            tp_rebuttal=f.get("tp_rebuttal"),
            judge_reasoning=f.get("judge_reasoning"),
            include_in_report=f.get("include_in_report", True),
            description=f.get("description"),
            exploit_example=f.get("exploit_example"),
            secure_fix=f.get("secure_fix"),
        )
        db.add(row)
    db.commit()
