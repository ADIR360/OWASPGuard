"""
GitLab repository fetcher.

Mirrors the GitHubFetcher interface so the pipeline can use both
interchangeably.

Token priority:
  1. token argument to __init__
  2. GITLAB_TOKEN environment variable
"""
import os
import subprocess
import tempfile
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)


class GitLabFetcher:
    """
    Clone / pull a GitLab repository using a Personal Access Token.
    Supports self-hosted GitLab via the `base_url` argument.
    """

    CLONE_BASE = Path(tempfile.gettempdir()) / "sast_scans"

    def __init__(self, token: Optional[str] = None, base_url: str = "https://gitlab.com"):
        self.token = token or os.getenv("GITLAB_TOKEN")
        self.base_url = base_url.rstrip("/")
        self.CLONE_BASE.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def fetch(self, repo_name: str) -> dict:
        """
        Clone or update a GitLab repository.

        Args:
            repo_name: "namespace/project" (e.g. "mygroup/myrepo")

        Returns:
            {
              "repo_id":    "namespace/project",
              "clone_path": "/tmp/sast_scans/namespace_project",
              "commit_sha": "abc123...",
              "platform":   "gitlab",
            }
        """
        local_dir = self.CLONE_BASE / repo_name.replace("/", "_")

        if local_dir.exists():
            log.info("[GitLab] Pulling latest: %s", repo_name)
            self._git_pull(local_dir)
        else:
            log.info("[GitLab] Cloning: %s", repo_name)
            self._git_clone(repo_name, local_dir)

        commit_sha = self._get_head_sha(local_dir)

        return {
            "repo_id":    repo_name,
            "clone_path": str(local_dir),
            "commit_sha": commit_sha,
            "platform":   "gitlab",
        }

    def list_group_repos(self, group_path: str) -> list[str]:
        """List all projects in a GitLab group."""
        try:
            import gitlab
            gl = gitlab.Gitlab(self.base_url, private_token=self.token)
            group = gl.groups.get(group_path)
            return [p.path_with_namespace for p in group.projects.list(all=True)]
        except ImportError:
            log.warning("python-gitlab not installed. Run: pip install python-gitlab")
            return []
        except Exception as exc:
            log.error("Failed to list GitLab group repos: %s", exc)
            return []

    def list_user_repos(self, username: str) -> list[str]:
        """List all projects for a GitLab user."""
        try:
            import gitlab
            gl = gitlab.Gitlab(self.base_url, private_token=self.token)
            user = gl.users.list(username=username)[0]
            return [p.path_with_namespace for p in user.projects.list(all=True)]
        except ImportError:
            log.warning("python-gitlab not installed. Run: pip install python-gitlab")
            return []
        except Exception as exc:
            log.error("Failed to list GitLab user repos: %s", exc)
            return []

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _auth_url(self, repo_name: str) -> str:
        """Build an authenticated HTTPS clone URL."""
        host = self.base_url.replace("https://", "")
        if self.token:
            return f"https://oauth2:{self.token}@{host}/{repo_name}.git"
        return f"{self.base_url}/{repo_name}.git"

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
            log.warning("git pull --ff-only failed: %s", result.stderr)

    def _get_head_sha(self, repo_dir: Path) -> str:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_dir), capture_output=True, text=True,
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"
