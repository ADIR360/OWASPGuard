"""Discover and securely clone repositories connected to OWASPGuard."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

REPOSITORY_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
MAX_MATRIX_REPOSITORIES = 256


def _api_configuration() -> tuple[str, str]:
    api_base = os.getenv("OWASPGUARD_API_BASE_URL", "").rstrip("/")
    api_key = os.getenv("OWASPGUARD_ACTIONS_API_KEY", "")
    parsed = urlsplit(api_base)
    if parsed.scheme != "https" or not parsed.netloc or parsed.query or parsed.fragment:
        raise ValueError("OWASPGUARD_API_BASE_URL must be an HTTPS API base URL")
    if not api_key:
        raise ValueError("OWASPGUARD_ACTIONS_API_KEY is required")
    return api_base, api_key


def _api_get(path: str) -> Any:
    api_base, api_key = _api_configuration()
    request = Request(
        f"{api_base}{path}",
        headers={
            "Accept": "application/json",
            "X-OWASPGuard-Actions-Key": api_key,
        },
    )
    try:
        with urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except HTTPError as exc:
        raise RuntimeError(f"OWASPGuard repository API returned HTTP {exc.code}") from None
    except URLError as exc:
        raise RuntimeError("Could not reach the OWASPGuard repository API") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("OWASPGuard repository API returned invalid JSON") from exc


def _validate_repository(repository: Any) -> dict[str, Any]:
    if not isinstance(repository, dict):
        raise ValueError("Repository API returned an invalid repository entry")
    repo_id = repository.get("id")
    name = repository.get("name")
    url = repository.get("url")
    if isinstance(repo_id, bool) or not isinstance(repo_id, int) or repo_id < 1:
        raise ValueError("Repository API returned an invalid repository ID")
    if not isinstance(name, str) or not REPOSITORY_NAME.fullmatch(name):
        raise ValueError("Repository API returned an invalid GitHub repository name")
    parts = name.split("/")
    expected_url = f"https://github.com/{parts[0]}/{parts[1]}.git"
    if not isinstance(url, str):
        raise ValueError(f"Repository API returned an invalid URL for {name}")
    parsed_url = urlsplit(url)
    if (
        parsed_url.scheme != "https"
        or parsed_url.netloc.lower() != "github.com"
        or parsed_url.path.rstrip("/").removesuffix(".git") != f"/{name}"
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ValueError(f"Repository API returned an invalid URL for {name}")
    return {"id": repo_id, "name": name, "url": expected_url}


def discover_repositories() -> dict[str, list[dict[str, Any]]]:
    repositories = _api_get("/actions/repositories")
    if not isinstance(repositories, list) or not repositories:
        raise ValueError("OWASPGuard has no active GitHub repositories to scan")
    if len(repositories) > MAX_MATRIX_REPOSITORIES:
        raise ValueError(
            f"Found {len(repositories)} connected repositories; "
            f"GitHub Actions supports at most {MAX_MATRIX_REPOSITORIES} in this workflow"
        )
    validated = [_validate_repository(repository) for repository in repositories]
    return {"include": validated}


def clone_repository(
    repo_id: int,
    name: str,
    url: str,
    destination: Path,
) -> None:
    expected = _validate_repository({"id": repo_id, "name": name, "url": url})
    repository = _api_get(f"/actions/repositories/{repo_id}")
    actual = _validate_repository(repository)
    if (actual["id"], actual["name"], actual["url"]) != (
        expected["id"],
        expected["name"],
        expected["url"],
    ):
        raise ValueError("Repository changed between discovery and checkout")

    token = repository.get("github_token")
    if token is not None and (not isinstance(token, str) or not token.strip()):
        raise ValueError(f"Repository API returned an invalid clone credential for {name}")

    destination = destination.resolve()
    if destination.exists() and any(destination.iterdir()):
        raise ValueError(f"Checkout destination is not empty: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    clone_env = os.environ.copy()
    clone_env["GIT_TERMINAL_PROMPT"] = "0"
    for trace_setting in ("GIT_TRACE", "GIT_TRACE_CURL", "GIT_CURL_VERBOSE", "GIT_TRACE_PACKET"):
        clone_env.pop(trace_setting, None)

    with tempfile.TemporaryDirectory(prefix="owaspguard-askpass-") as askpass_dir:
        if token:
            askpass = Path(askpass_dir) / "askpass"
            askpass.write_text(
                "#!/bin/sh\n"
                "case \"$1\" in\n"
                "  *Username*) printf '%s\\n' 'x-access-token' ;;\n"
                "  *Password*) printf '%s\\n' \"$OWASPGUARD_GIT_TOKEN\" ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            askpass.chmod(0o700)
            clone_env["GIT_ASKPASS"] = str(askpass)
            clone_env["OWASPGUARD_GIT_TOKEN"] = token

        try:
            result = subprocess.run(
                ["git", "clone", "--depth=1", "--", expected["url"], str(destination)],
                capture_output=True,
                text=True,
                env=clone_env,
                check=False,
                timeout=600,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Cloning {name} exceeded the 600-second timeout") from exc
        if result.returncode:
            error = result.stderr.strip()
            if token:
                error = error.replace(token, "[redacted]")
            raise RuntimeError(
                f"Could not clone {name} (git exit {result.returncode}): {error[:300]}"
            )

    if not (destination / ".git").is_dir():
        shutil.rmtree(destination, ignore_errors=True)
        raise RuntimeError(f"Git clone did not produce a working tree for {name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("discover", help="Print connected repositories as a matrix")
    checkout_parser = subparsers.add_parser("checkout", help="Clone one connected repository")
    checkout_parser.add_argument("--repository-id", type=int, required=True)
    checkout_parser.add_argument("--repository-name", required=True)
    checkout_parser.add_argument("--repository-url", required=True)
    checkout_parser.add_argument("--destination", type=Path, default=Path("target"))
    args = parser.parse_args()

    if args.command == "discover":
        print(json.dumps(discover_repositories(), separators=(",", ":")))
        return

    clone_repository(
        args.repository_id,
        args.repository_name,
        args.repository_url,
        args.destination,
    )
    print(f"Checked out connected repository {args.repository_name}")


if __name__ == "__main__":
    main()
