#!/usr/bin/env python3
"""
Single command to run OWASPGuard: builds frontend, frees port, starts API server.
Usage: python run_project.py
"""
import os
import sys
import time
import shutil
import webbrowser
import subprocess
from pathlib import Path

# Project root = parent of this script
ROOT = Path(__file__).resolve().parent
OWASP = ROOT / "OWASPGuard"
FRONTEND = OWASP / "frontend"
DIST = FRONTEND / "dist"
DEFAULT_PORT = 8000


def log(msg: str) -> None:
    print(f"[*] {msg}", flush=True)


def err(msg: str) -> None:
    print(f"[!] {msg}", file=sys.stderr, flush=True)


def kill_port(port: int) -> bool:
    """Try to kill process on given port. Returns True if freed or already free."""
    try:
        out = subprocess.run(
            ["lsof", "-ti", f":{port}"],
            capture_output=True,
            text=True,
        )
        pids = out.stdout.strip().split()
        if not pids:
            return True
        for pid in pids:
            if pid.isdigit():
                subprocess.run(["kill", "-9", pid], capture_output=True)
        time.sleep(0.5)
        return True
    except Exception:
        return False


def _find_npm() -> str:
    """Find npm binary across common install locations on macOS/Linux."""
    # Try PATH first
    npm_in_path = shutil.which("npm")
    if npm_in_path:
        return npm_in_path
    # Homebrew + common Node install locations
    candidates = [
        "/opt/homebrew/bin/npm",
        "/usr/local/bin/npm",
        "/opt/homebrew/lib/node_modules/npm/bin/npm",
        "/usr/local/lib/node_modules/npm/bin/npm",
        str(Path.home() / ".nvm" / "versions" / "node"),  # checked below
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    # Check nvm installs
    nvm_base = Path.home() / ".nvm" / "versions" / "node"
    if nvm_base.exists():
        for node_dir in sorted(nvm_base.iterdir(), reverse=True):
            npm_bin = node_dir / "bin" / "npm"
            if npm_bin.is_file():
                return str(npm_bin)
    return "npm"  # fallback — will raise FileNotFoundError if missing


def build_frontend() -> bool:
    """Always rebuild React frontend to pick up latest source changes."""
    if not (FRONTEND / "package.json").exists():
        log("No package.json found — skipping frontend build.")
        return True
    npm = _find_npm()
    log(f"Building frontend using {npm} (always rebuilding to pick up latest changes)...")

    # Extend PATH so npm can locate node (needed when run via Python subprocess)
    env = os.environ.copy()
    extra_paths = ["/opt/homebrew/bin", "/usr/local/bin", str(Path(npm).parent)]
    env["PATH"] = os.pathsep.join(extra_paths) + os.pathsep + env.get("PATH", "")

    try:
        result = subprocess.run(
            [npm, "run", "build"],
            cwd=FRONTEND,
            capture_output=True,
            text=True,
            env=env,
        )
        if result.returncode != 0:
            err(f"Frontend build failed:\n{result.stderr[-2000:]}")
            return False
        log("Frontend built successfully.")
        return True
    except FileNotFoundError:
        err(f"npm not found at '{npm}'. Install Node.js or run: brew install node")
        return True  # Still try to run backend


def start_server(port: int) -> None:
    """Start the API server (serves frontend + API)."""
    log(f"Starting OWASPGuard on http://localhost:{port}")

    # Inject both the inner source root (contains core/, api/, scanners/, …)
    # AND the outer package root (contains OWASPGuard/ as a package) so all
    # import styles work regardless of CWD.
    _inner = str(OWASP)   # …/OWASPGuard/OWASPGuard
    _outer = str(ROOT)    # …/OWASPGuard
    for _p in [_inner, _outer]:
        if _p not in sys.path:
            sys.path.insert(0, _p)

    try:
        import uvicorn
        uvicorn.run(
            "OWASPGuard.api.server:app",
            host="0.0.0.0",
            port=port,
            reload=os.environ.get("OWASPGUARD_RELOAD", "1") == "1",
        )
    except ImportError:
        err("uvicorn not found. Run: pip install uvicorn fastapi")
        sys.exit(1)


def main():
    os.chdir(ROOT)
    port = int(os.environ.get("OWASPGUARD_PORT", DEFAULT_PORT))

    # ── Enable GNN structural taint analysis (Phase 7) ──────────────────────
    # Set to "false" here to disable if GNN checkpoint is not yet trained.
    os.environ.setdefault("OWASPGUARD_GNN_ENABLED", "true")
    # FP suppression threshold: findings with GNN score ≤ 0.30 → IGNORED
    os.environ.setdefault("GNN_FP_THRESHOLD", "0.30")
    # Minimum F1 a retrained model must achieve before it replaces the current one
    os.environ.setdefault("GNN_MIN_F1_TO_USE", "0.70")
    # ────────────────────────────────────────────────────────────────────────

    log("OWASPGuard - single command launcher")

    if not kill_port(port):
        err(f"Could not free port {port}. Try another: OWASPGUARD_PORT=8001 python run_project.py")
        sys.exit(1)
    log(f"Port {port} is free.")

    if not build_frontend():
        sys.exit(1)

    url = f"http://localhost:{port}"
    log(f"Open {url} in your browser")
    try:
        webbrowser.open(url)
    except Exception:
        pass

    start_server(port)


if __name__ == "__main__":
    main()
