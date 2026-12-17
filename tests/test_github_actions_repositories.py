import json
import subprocess
from pathlib import Path
from urllib.request import Request

import pytest
from fastapi import HTTPException

from OWASPGuard.cli import github_actions_repositories as actions_repositories
from OWASPGuard.api.server import require_actions_api_key


class _FakeResponse:
    def __init__(self, value):
        self.payload = json.dumps(value).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self):
        return self.payload


def _configure_api(monkeypatch, response):
    monkeypatch.setenv("OWASPGUARD_API_BASE_URL", "https://guard.example/api")
    monkeypatch.setenv("OWASPGUARD_ACTIONS_API_KEY", "actions-key")
    seen_requests = []

    def fake_urlopen(request, timeout):
        assert timeout == 30
        seen_requests.append(request)
        return _FakeResponse(response)

    monkeypatch.setattr(actions_repositories, "urlopen", fake_urlopen)
    return seen_requests


def test_discovery_outputs_validated_repository_matrix_without_tokens(monkeypatch):
    requests = _configure_api(monkeypatch, [
        {
            "id": 8,
            "name": "team/service",
            "url": "https://github.com/team/service.git",
            "github_token": "must-not-be-in-matrix",
        }
    ])

    matrix = actions_repositories.discover_repositories()

    assert matrix == {
        "include": [{
            "id": 8,
            "name": "team/service",
            "url": "https://github.com/team/service.git",
        }]
    }
    request = requests[0]
    assert isinstance(request, Request)
    assert request.full_url == "https://guard.example/api/actions/repositories"
    assert request.get_header("X-owaspguard-actions-key") == "actions-key"


def test_discovery_rejects_non_github_clone_urls(monkeypatch):
    _configure_api(monkeypatch, [
        {"id": 8, "name": "team/service", "url": "https://example.com/team/service.git"}
    ])

    with pytest.raises(ValueError, match="invalid URL"):
        actions_repositories.discover_repositories()


def test_clone_uses_askpass_without_putting_pat_in_command(monkeypatch, tmp_path):
    token = "github_pat_test_secret"
    _configure_api(monkeypatch, {
        "id": 8,
        "name": "team/service",
        "url": "https://github.com/team/service.git",
        "github_token": token,
    })
    destination = tmp_path / "target"

    def fake_run(command, **kwargs):
        assert token not in command
        assert token not in kwargs["env"]["GIT_ASKPASS"]
        assert kwargs["env"]["OWASPGUARD_GIT_TOKEN"] == token
        assert "github_pat_test_secret" not in Path(kwargs["env"]["GIT_ASKPASS"]).read_text()
        (destination / ".git").mkdir(parents=True)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(actions_repositories.subprocess, "run", fake_run)

    actions_repositories.clone_repository(
        8,
        "team/service",
        "https://github.com/team/service.git",
        destination,
    )

    assert (destination / ".git").is_dir()


def test_api_requires_https_and_shared_key(monkeypatch):
    monkeypatch.setenv("OWASPGUARD_API_BASE_URL", "http://guard.example/api")
    monkeypatch.setenv("OWASPGUARD_ACTIONS_API_KEY", "actions-key")

    with pytest.raises(ValueError, match="HTTPS"):
        actions_repositories._api_configuration()


def test_internal_api_key_guard_fails_closed(monkeypatch):
    monkeypatch.delenv("OWASPGUARD_ACTIONS_API_KEY", raising=False)
    with pytest.raises(HTTPException) as missing_key:
        require_actions_api_key("supplied-key")
    assert missing_key.value.status_code == 503

    monkeypatch.setenv("OWASPGUARD_ACTIONS_API_KEY", "expected-key")
    with pytest.raises(HTTPException) as invalid_key:
        require_actions_api_key("wrong-key")
    assert invalid_key.value.status_code == 401
    require_actions_api_key("expected-key")
