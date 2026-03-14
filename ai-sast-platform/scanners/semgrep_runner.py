"""
Semgrep scanner wrapper.

Runs semgrep against a repository and returns raw JSON findings.
Semgrep must be installed: pip install semgrep
"""
import json
import subprocess
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)


class SemgrepRunner:
    """
    Wraps `semgrep` CLI.

    Used rulesets:
      --config auto        → community-maintained rules for common langs
      --config p/python    → Python-specific security rules
      --config p/javascript → JS/TS security rules
    """

    RULESETS = [
        "auto",           # broad multi-language
        "p/python",
        "p/javascript",
        "p/owasp-top-ten",
        "p/secrets",
    ]

    def __init__(self, extra_configs: Optional[list[str]] = None, timeout: int = 300):
        self.configs = self.RULESETS + (extra_configs or [])
        self.timeout = timeout

    def scan(self, repo_path: Path) -> list[dict]:
        """
        Run semgrep on `repo_path`.

        Returns:
            List of raw semgrep result dicts from `results[].extra`.
        """
        config_args = []
        for cfg in self.configs:
            config_args.extend(["--config", cfg])

        cmd = [
            "semgrep",
            "--json",
            "--no-git-ignore",
            "--max-chars-per-line", "500",
            "--timeout", str(self.timeout),
            *config_args,
            str(repo_path),
        ]

        log.info("[Semgrep] Scanning %s ...", repo_path)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout + 30,
            )
        except subprocess.TimeoutExpired:
            log.error("[Semgrep] Timed out after %ds", self.timeout)
            return []
        except FileNotFoundError:
            log.error("[Semgrep] semgrep not installed. Run: pip install semgrep")
            return []

        if proc.returncode not in (0, 1):  # semgrep exits 1 when findings exist
            log.warning("[Semgrep] Unexpected exit code %d: %s", proc.returncode, proc.stderr[:300])

        try:
            data = json.loads(proc.stdout)
            results = data.get("results", [])
            log.info("[Semgrep] Found %d results", len(results))
            return results
        except json.JSONDecodeError:
            log.error("[Semgrep] Failed to parse JSON output")
            return []

    @staticmethod
    def is_available() -> bool:
        """Check if semgrep is installed."""
        try:
            subprocess.run(["semgrep", "--version"], capture_output=True, check=True)
            return True
        except (FileNotFoundError, subprocess.CalledProcessError):
            return False
