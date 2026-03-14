"""
Bandit scanner wrapper.

Runs bandit against Python files in a repository.
bandit must be installed: pip install bandit
"""
import json
import subprocess
import logging
from pathlib import Path

log = logging.getLogger(__name__)

# Bandit severity/confidence letter → string mapping
_SEV_MAP = {"H": "HIGH", "M": "MEDIUM", "L": "LOW"}


class BanditRunner:
    """Wraps the `bandit` CLI (Python security analysis tool)."""

    def __init__(self, timeout: int = 180):
        self.timeout = timeout

    def scan(self, repo_path: Path) -> list[dict]:
        """
        Run bandit recursively on `repo_path`.

        Returns:
            List of bandit issue dicts (raw from JSON output).
        """
        cmd = [
            "bandit",
            "-r", str(repo_path),
            "-f", "json",
            "--quiet",
            "-ll",   # low severity and above
        ]

        log.info("[Bandit] Scanning %s ...", repo_path)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired:
            log.error("[Bandit] Timed out after %ds", self.timeout)
            return []
        except FileNotFoundError:
            log.error("[Bandit] bandit not installed. Run: pip install bandit")
            return []

        try:
            data = json.loads(proc.stdout)
            results = data.get("results", [])
            log.info("[Bandit] Found %d issues", len(results))
            return results
        except json.JSONDecodeError:
            # bandit may print non-JSON warnings on stderr
            log.error("[Bandit] Failed to parse JSON: %s", proc.stderr[:200])
            return []

    @staticmethod
    def is_available() -> bool:
        try:
            subprocess.run(["bandit", "--version"], capture_output=True, check=True)
            return True
        except (FileNotFoundError, subprocess.CalledProcessError):
            return False
