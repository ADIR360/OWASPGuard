"""
GitHub Integration Service — connects OWASPGuard to GitHub accounts.

Provides:
  - list_user_repos(token)           — enumerate repos via GitHub API
  - setup_webhook(token, repo, url)  — register a webhook on a repo
  - verify_webhook_signature(...)    — validate webhook authenticity
"""
import hashlib
import hmac
import logging
from typing import Any, Dict, List, Optional

import requests

log = logging.getLogger(__name__)

_GITHUB_API = "https://api.github.com"


def list_user_repos(token: str, include_private: bool = True) -> List[Dict[str, Any]]:
    """
    List all repositories accessible to the authenticated user.
    Returns list of dicts with keys: name, full_name, url, private, default_branch, language.
    """
    repos: List[Dict[str, Any]] = []
    page = 1
    per_page = 100

    while True:
        headers = {
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github+json",
        }
        params = {
            "per_page": per_page,
            "page": page,
            "visibility": "all" if include_private else "public",
            "affiliation": "owner,collaborator,organization_member",
            "sort": "updated",
        }

        try:
            resp = requests.get(f"{_GITHUB_API}/user/repos", headers=headers, params=params, timeout=15)
            if resp.status_code == 401:
                raise ValueError("Invalid GitHub token — authentication failed")
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            log.warning("[GitHub] API request failed: %s", exc)
            raise ValueError(f"GitHub API error: {exc}") from exc

        if not data:
            break

        for r in data:
            repos.append({
                "name": r.get("full_name", ""),
                "url": r.get("clone_url", ""),
                "html_url": r.get("html_url", ""),
                "private": r.get("private", False),
                "default_branch": r.get("default_branch", "main"),
                "language": r.get("language"),
                "description": r.get("description", ""),
                "updated_at": r.get("updated_at", ""),
            })

        if len(data) < per_page:
            break
        page += 1

    log.info("[GitHub] Found %d repos for authenticated user", len(repos))
    return repos


def setup_webhook(
    token: str,
    repo_full_name: str,
    callback_url: str,
    secret: str,
    events: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Register a webhook on a GitHub repository.
    Returns the created webhook info dict.
    """
    events = events or ["push", "pull_request"]
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
    }
    payload = {
        "name": "web",
        "active": True,
        "events": events,
        "config": {
            "url": callback_url,
            "content_type": "json",
            "secret": secret,
            "insecure_ssl": "0",
        },
    }

    url = f"{_GITHUB_API}/repos/{repo_full_name}/hooks"
    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=15)
        if resp.status_code == 401:
            raise ValueError("Invalid token — cannot create webhook")
        if resp.status_code == 404:
            raise ValueError(f"Repository {repo_full_name} not found or no admin access")
        resp.raise_for_status()
        data = resp.json()
        log.info("[GitHub] Webhook created on %s (id=%s)", repo_full_name, data.get("id"))
        return {"id": data.get("id"), "url": callback_url, "events": events, "active": True}
    except requests.RequestException as exc:
        log.warning("[GitHub] Webhook creation failed: %s", exc)
        raise ValueError(f"Failed to create webhook: {exc}") from exc


def verify_webhook_signature(payload_body: bytes, signature_header: str, secret: str) -> bool:
    """
    Verify the X-Hub-Signature-256 header from a GitHub webhook.
    Returns True if the signature is valid.
    """
    if not signature_header:
        return False

    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        payload_body,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(expected, signature_header)


def get_repo_info(token: str, repo_full_name: str) -> Dict[str, Any]:
    """Get details about a specific repository."""
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
    }
    try:
        resp = requests.get(f"{_GITHUB_API}/repos/{repo_full_name}", headers=headers, timeout=15)
        resp.raise_for_status()
        r = resp.json()
        return {
            "name": r.get("full_name", ""),
            "url": r.get("clone_url", ""),
            "private": r.get("private", False),
            "default_branch": r.get("default_branch", "main"),
            "language": r.get("language"),
        }
    except requests.RequestException as exc:
        raise ValueError(f"Cannot fetch repo info: {exc}") from exc
