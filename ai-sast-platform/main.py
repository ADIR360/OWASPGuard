"""
AI-Driven SAST Platform — CLI entry point.

Usage:
  python main.py serve          # start the API server (port 8001)
  python main.py scan owner/repo [--platform github|gitlab]
  python main.py intel          # run threat intel update now
  python main.py setup          # install ollama models
"""
import os
import sys
import click
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger(__name__)

# Ensure the ai-sast-platform dir is on PYTHONPATH
sys.path.insert(0, os.path.dirname(__file__))


@click.group()
def cli():
    """AI-Driven SAST Platform."""
    pass


@cli.command()
@click.option("--host", default="0.0.0.0", help="Bind host")
@click.option("--port", default=8001, help="Bind port")
@click.option("--reload", is_flag=True, help="Enable auto-reload (dev)")
def serve(host, port, reload):
    """Start the FastAPI server."""
    import uvicorn
    uvicorn.run("api.server:app", host=host, port=port, reload=reload)


@cli.command()
@click.argument("repo")
@click.option("--platform", default="github", type=click.Choice(["github", "gitlab"]))
def scan(repo, platform):
    """Immediately scan a repository (blocking, no scheduler)."""
    from db.models import init_db, SessionLocal
    init_db()
    db = SessionLocal()
    try:
        from pipeline import run_pipeline
        log.info("Starting scan for %s (%s)...", repo, platform)
        result = run_pipeline(repo_name=repo, platform=platform, trigger="manual", db=db)
        click.echo(f"✅ Scan complete: {result['findings']} findings (scan_id={result['scan_id']})")
    except Exception as exc:
        click.echo(f"❌ Scan failed: {exc}", err=True)
        sys.exit(1)
    finally:
        db.close()


@cli.command()
@click.option("--days", default=1, help="Fetch CVEs from last N days")
def intel(days):
    """Run threat intelligence update (NVD + CWE)."""
    from db.models import init_db
    from intel.nvd_fetcher import NVDFetcher
    from intel.cwe_parser import CWEParser

    init_db()
    click.echo(f"Fetching CVEs from last {days} day(s)...")
    try:
        vulns = NVDFetcher().fetch_recent(days=days)
        click.echo(f"✅ Fetched {len(vulns)} CVEs from NVD")
    except Exception as exc:
        click.echo(f"⚠️  NVD failed: {exc}", err=True)

    click.echo("Updating CWE mapping...")
    try:
        mapping = CWEParser().update_mapping()
        click.echo(f"✅ CWE mapping updated: {len(mapping)} entries")
    except Exception as exc:
        click.echo(f"⚠️  CWE update failed: {exc}", err=True)


@cli.command()
def setup():
    """Pull all required Ollama models for the AI Security Council."""
    import subprocess
    models = [
        "mistral:7b",
        "deepseek-coder:7b",
        "phi3:mini",
        "starcoder2:7b",
    ]
    click.echo("Pulling Ollama models (this may take a while)...\n")
    for model in models:
        click.echo(f"  → {model}")
        result = subprocess.run(["ollama", "pull", model])
        if result.returncode == 0:
            click.echo(f"    ✅ {model} ready")
        else:
            click.echo(f"    ❌ Failed to pull {model}")
    click.echo("\nSetup complete. Start Ollama with: ollama serve")


@cli.command()
def initdb():
    """Initialize (or reset) the database schema."""
    from db.models import init_db
    init_db()
    click.echo("✅ Database initialized")


if __name__ == "__main__":
    cli()
