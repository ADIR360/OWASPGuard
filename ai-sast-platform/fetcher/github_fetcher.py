"""
GitHub repository fetcher.

Responsibilities:
  - List repositories registered in the DB
  - Clone or pull the latest commit
  - Return a scan context dict for the pipeline
"""
import os
import subprocess
import tempfile
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)


class GitHubFetcher:
    """
    Clones / pulls a GitHub repository using a Personal Access Token (PAT).

    Token priority:
      1. token argument to __init__
      2. GITHUB_TOKEN environment variable
    """

    CLONE_BASE = Path(tempfile.gettempdir()) / "sast_scans"

    def __init__(self, token: Optional[str] = None):
        self.token = token or os.getenv("GITHUB_TOKEN")
        self.CLONE_BASE.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def fetch(self, repo_name: str) -> dict:
        """
        Clone or update a GitHub repository.

        Args:
            repo_name: "owner/repo"

        Returns:
            {
              "repo_id":   "owner/repo",
              "clone_path": "/tmp/sast_scans/owner_repo",
              "commit_sha": "abc123...",
              "platform":  "github",
            }
        """
        local_dir = self.CLONE_BASE / repo_name.replace("/", "_")

        if local_dir.exists():
            log.info("[GitHub] Pulling latest: %s", repo_name)
            self._git_pull(local_dir)
        else:
            log.info("[GitHub] Cloning: %s", repo_name)
            self._git_clone(repo_name, local_dir)

        commit_sha = self._get_head_sha(local_dir)

        return {
            "repo_id":    repo_name,
            "clone_path": str(local_dir),
            "commit_sha": commit_sha,
            "platform":   "github",
        }

    def list_user_repos(self, username: str) -> list[str]:
        """
        List public (and private, if token has scope) repos for a user.
        Returns ["owner/repo", ...].
        """
        try:
            from github import Github
            g = Github(self.token)
            user = g.get_user(username)
            return [r.full_name for r in user.get_repos()]
        except ImportError:
            log.warning("PyGithub not installed. Run: pip install PyGithub")
            return []
        except Exception as exc:
            log.error("Failed to list repos for %s: %s", username, exc)
            return []

    def list_org_repos(self, org_name: str) -> list[str]:
        """List repos for a GitHub organisation."""
        try:
            from github import Github
            g = Github(self.token)
            org = g.get_organization(org_name)
            return [r.full_name for r in org.get_repos()]
        except ImportError:
            log.warning("PyGithub not installed. Run: pip install PyGithub")
            return []
        except Exception as exc:
            log.error("Failed to list org repos for %s: %s", org_name, exc)
            return []

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _auth_url(self, repo_name: str) -> str:
        """Build an authenticated HTTPS clone URL."""
        base = f"https://github.com/{repo_name}.git"
        if self.token:
            return f"https://{self.token}@github.com/{repo_name}.git"
        return base

    def _git_clone(self, repo_name: str, dest: Path) -> None:
        url = self._auth_url(repo_name)
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, str(dest)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"git clone failed: {result.stderr}")

    def _git_pull(self, repo_dir: Path) -> None:
        result = subprocess.run(
            ["git", "pull", "--ff-only"],
            cwd=str(repo_dir), capture_output=True, text=True,
        )
        if result.returncode != 0:
            log.warning("git pull failed (may be up to date): %s", result.stderr)

    def _get_head_sha(self, repo_dir: Path) -> str:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_dir), capture_output=True, text=True,
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"
