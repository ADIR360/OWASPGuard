"""
Main scan pipeline — orchestrates all phases for a single repository.

Flow:
  Fetch → SAST → Deduplicate → Context Expand → ML → Council → Persist

Vulnerability lifecycle:
  - Dedup key: (repo_id, file_path, line_number, vuln_type)
  - New finding → status=OPEN, event=DETECTED
  - Existing finding in new scan → update last_seen, event=REDETECTED
  - Previous finding NOT in new scan → status=FIXED, event=FIXED
  - IGNORED findings → skipped in future scans
"""
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from sqlalchemy.orm import Session

from db.models import (
    Scan, Finding, Repository, ScanStatus, Severity,
    VulnStatus, EventType, VulnerabilityEvent, scan_findings,
)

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

        # ---- 7. Persist with lifecycle tracking -----------------------
        persisted_count = _persist_findings_with_lifecycle(
            scan_id=scan.id,
            repo_id=repo.id,
            findings=final,
            db=db,
        )

        scan.status = ScanStatus.DONE
        scan.finished_at = datetime.now(timezone.utc)
        scan.total_vulnerabilities = persisted_count
        scan.scan_meta = {
            "raw": len(raw_findings),
            "deduped": len(deduped),
            "final": len(final),
        }

        # Update repo last_scan
        repo.last_scan = datetime.now(timezone.utc)
        db.commit()

        log.info("[Pipeline] Scan #%d complete — %d findings", scan.id, persisted_count)
        return {"scan_id": scan.id, "findings": persisted_count}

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


# ---------------------------------------------------------------------------
# Vulnerability lifecycle persistence
# ---------------------------------------------------------------------------

def _make_dedup_key(f: dict) -> tuple:
    """Create deduplication key from finding dict."""
    return (
        f.get("file", ""),
        f.get("line", 0),
        f.get("vuln_type", "unknown"),
    )


def _persist_findings_with_lifecycle(
    scan_id: int,
    repo_id: int,
    findings: list[dict],
    db: Session,
) -> int:
    """
    Persist findings with full vulnerability lifecycle tracking.

    - Dedup by (repo_id, file_path, line_number, vuln_type)
    - New → OPEN + DETECTED event
    - Existing → update last_seen + REDETECTED event
    - Missing from scan → FIXED + FIXED event
    - IGNORED → skip
    """
    now = datetime.now(timezone.utc)

    # Get all existing OPEN findings for this repo
    existing_findings = (
        db.query(Finding)
        .filter(Finding.repo_id == repo_id)
        .filter(Finding.status.in_([VulnStatus.OPEN, VulnStatus.FIXED]))
        .all()
    )

    # Build lookup by dedup key
    existing_map = {}
    for ef in existing_findings:
        key = (ef.file_path, ef.line_number, ef.vuln_type)
        existing_map[key] = ef

    # Track which existing findings were seen in this scan
    seen_keys = set()
    persisted_count = 0

    for f_data in findings:
        severity_str = f_data.get("severity", "MEDIUM").upper()
        try:
            sev = Severity[severity_str]
        except KeyError:
            sev = Severity.MEDIUM

        key = _make_dedup_key(f_data)
        seen_keys.add(key)

        existing = existing_map.get(key)

        if existing:
            # --- REDETECTED: update existing finding ---
            existing.last_seen = now
            existing.status = VulnStatus.OPEN  # re-open if was FIXED
            existing.ml_confidence = f_data.get("ml_confidence") or existing.ml_confidence
            existing.verdict = f_data.get("verdict") or existing.verdict
            existing.council_confidence = f_data.get("council_confidence") or existing.council_confidence
            existing.code_snippet = f_data.get("code_snippet") or existing.code_snippet
            existing.context_window = f_data.get("context_window") or existing.context_window
            existing.description = f_data.get("description") or existing.description
            existing.exploit_example = f_data.get("exploit_example") or existing.exploit_example
            existing.secure_fix = f_data.get("secure_fix") or existing.secure_fix

            # Create REDETECTED event
            event = VulnerabilityEvent(
                finding_id=existing.id,
                event_type=EventType.REDETECTED,
                notes=f"Scan #{scan_id}",
            )
            db.add(event)

            # Link to scan
            db.execute(scan_findings.insert().values(scan_id=scan_id, finding_id=existing.id))
            persisted_count += 1
        else:
            # Check if IGNORED for this key
            ignored = (
                db.query(Finding)
                .filter(
                    Finding.repo_id == repo_id,
                    Finding.file_path == key[0],
                    Finding.line_number == key[1],
                    Finding.vuln_type == key[2],
                    Finding.status == VulnStatus.IGNORED,
                )
                .first()
            )
            if ignored:
                # Skip ignored vulnerabilities, but still link to scan
                db.execute(scan_findings.insert().values(scan_id=scan_id, finding_id=ignored.id))
                seen_keys.add(key)  # Don't mark as FIXED
                continue

            # --- NEW: create new finding ---
            row = Finding(
                repo_id=repo_id,
                file_path=f_data.get("file", ""),
                line_number=f_data.get("line", 0),
                col=f_data.get("col", 0),
                code_snippet=f_data.get("code_snippet", ""),
                context_window=f_data.get("context_window", ""),
                vuln_type=f_data.get("vuln_type", "unknown"),
                owasp_category=f_data.get("owasp_category"),
                cwe_id=f_data.get("cwe_id"),
                severity=sev,
                status=VulnStatus.OPEN,
                first_detected=now,
                last_seen=now,
                detected_by=f_data.get("detected_by", []),
                ml_confidence=f_data.get("ml_confidence"),
                ml_model=f_data.get("ml_model"),
                verdict=f_data.get("verdict"),
                council_confidence=f_data.get("council_confidence"),
                fp_argument=f_data.get("fp_argument"),
                tp_argument=f_data.get("tp_argument"),
                fp_rebuttal=f_data.get("fp_rebuttal"),
                tp_rebuttal=f_data.get("tp_rebuttal"),
                judge_reasoning=f_data.get("judge_reasoning"),
                include_in_report=f_data.get("include_in_report", True),
                description=f_data.get("description"),
                exploit_example=f_data.get("exploit_example"),
                secure_fix=f_data.get("secure_fix"),
            )
            db.add(row)
            db.flush()  # get row.id

            # Create DETECTED event
            event = VulnerabilityEvent(
                finding_id=row.id,
                event_type=EventType.DETECTED,
                notes=f"Scan #{scan_id}",
            )
            db.add(event)

            # Link to scan
            db.execute(scan_findings.insert().values(scan_id=scan_id, finding_id=row.id))
            persisted_count += 1

    # --- Mark FIXED: existing OPEN findings NOT seen in this scan ---
    for key, ef in existing_map.items():
        if key not in seen_keys and ef.status == VulnStatus.OPEN:
            ef.status = VulnStatus.FIXED
            event = VulnerabilityEvent(
                finding_id=ef.id,
                event_type=EventType.FIXED,
                notes=f"Not found in scan #{scan_id}",
            )
            db.add(event)

    db.commit()
    return persisted_count
