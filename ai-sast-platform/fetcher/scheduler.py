"""
APScheduler-based scan scheduler.

Triggers:
  - Daily automated scan at 02:00 local time
  - Webhook trigger via API (see api/server.py)
  - Manual trigger via CLI or API

The scheduler reads registered repos from the DB and feeds each
into the scanning pipeline.
"""
import logging
from datetime import datetime, timezone

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

log = logging.getLogger(__name__)

# Singleton scheduler instance (imported by the FastAPI lifespan)
_scheduler = BackgroundScheduler(timezone="UTC")


def get_scheduler() -> BackgroundScheduler:
    return _scheduler


# ---------------------------------------------------------------------------
# Job callbacks
# ---------------------------------------------------------------------------

def _daily_scan_job():
    """Entry point for the daily automated scan of all active repositories."""
    from db.models import SessionLocal, Repository
    from pipeline import run_pipeline   # full scan pipeline

    log.info("[Scheduler] Daily scan started at %s", datetime.now(timezone.utc).isoformat())
    db = SessionLocal()
    try:
        repos = db.query(Repository).filter(Repository.active == True).all()  # noqa: E712
        log.info("[Scheduler] Scanning %d repositories", len(repos))
        for repo in repos:
            try:
                run_pipeline(
                    repo_name=repo.name,
                    platform=repo.platform,
                    trigger="scheduled",
                    db=db,
                )
            except Exception as exc:
                log.error("[Scheduler] Failed to scan %s: %s", repo.name, exc)
    finally:
        db.close()
    log.info("[Scheduler] Daily scan complete")


def _threat_intel_job():
    """Daily threat intelligence update (runs after scans, at 03:00)."""
    from intel.nvd_fetcher import NVDFetcher
    from intel.cwe_parser import CWEParser

    log.info("[Scheduler] Threat intel update started")
    try:
        NVDFetcher().fetch_recent(days=1)
    except Exception as exc:
        log.error("[Scheduler] NVD update failed: %s", exc)
    try:
        CWEParser().update_mapping()
    except Exception as exc:
        log.error("[Scheduler] CWE update failed: %s", exc)
    log.info("[Scheduler] Threat intel update complete")


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

def start_scheduler():
    """Register jobs and start the scheduler. Called from FastAPI lifespan."""
    # Daily repo scan at 02:00 UTC
    _scheduler.add_job(
        _daily_scan_job,
        trigger=CronTrigger(hour=2, minute=0, timezone="UTC"),
        id="daily_scan",
        replace_existing=True,
    )

    # Threat intel update at 03:00 UTC (after scans finish)
    _scheduler.add_job(
        _threat_intel_job,
        trigger=CronTrigger(hour=3, minute=0, timezone="UTC"),
        id="threat_intel_update",
        replace_existing=True,
    )

    _scheduler.start()
    log.info("[Scheduler] Started — daily scan at 02:00 UTC, intel at 03:00 UTC")


def stop_scheduler():
    """Gracefully stop the scheduler. Called from FastAPI lifespan shutdown."""
    if _scheduler.running:
        _scheduler.shutdown(wait=False)
        log.info("[Scheduler] Stopped")


def trigger_manual_scan(repo_name: str, platform: str = "github"):
    """
    Immediately enqueue a manual scan as a one-shot job.
    Safe to call from async FastAPI endpoint via run_in_executor.
    """
    from db.models import SessionLocal
    from pipeline import run_pipeline

    def _run():
        db = SessionLocal()
        try:
            run_pipeline(repo_name=repo_name, platform=platform, trigger="manual", db=db)
        finally:
            db.close()

    _scheduler.add_job(
        _run,
        id=f"manual_{repo_name.replace('/', '_')}_{datetime.now().timestamp():.0f}",
        replace_existing=False,
    )
    log.info("[Scheduler] Manual scan enqueued for %s", repo_name)
