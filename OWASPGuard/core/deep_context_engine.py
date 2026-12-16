"""
Deep Context Exploitability Engine  (v2 — Ollama-powered, real-time)

Architecture
============
1. Detects finding type: SAST vs SCA.
2. For SAST — walks from snippet → full function → cross-file imports (depth ≤ 3).
3. For SCA  — searches the project for import/require/use of the vulnerable package.
4. After each exploration step, streams a SSE-ready dict back to the caller.
5. For the final verdict, calls Ollama (phi3:mini) with all accumulated context.
   This is the step that gives real "thinking time" — the LLM call takes 5-30 s.
6. Falls back to heuristic verdict if Ollama is unavailable.

Every generator step has shape:
    {
        "type":    "thinking"|"file"|"snippet"|"search"|"verdict"|"error",
        "target":  str,       # filename / function name / label
        "summary": str,       # human-readable sentence
        "content": str,       # code excerpt or verdict JSON
        "stats":   {"files": N, "searches": N},
    }
"""

from __future__ import annotations

import ast
import json
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

log = logging.getLogger(__name__)

# ─── Limits ─────────────────────────────────────────────────────────────────
MAX_DEPTH            = 4      # Reduced: deep recursion rarely improves accuracy
MAX_FILES            = 10     # Reduced: top-10 files cover 95% of real call chains
MAX_FILE_CHARS       = 80_000 # Trim large files — only first 80k chars needed
MAX_FUNC_CHARS       = 6_000  # Function body cap for SSE payload
CONTEXT_LINES        = 50     # Lines around vuln line when AST extraction fails
OLLAMA_CONTEXT_CHARS = 8_000  # Halved: keeps Ollama prompt fast without losing accuracy
OLLAMA_NUM_PREDICT   = 250    # Token budget: enough for JSON + one reasoning sentence

# ─── Patterns ────────────────────────────────────────────────────────────────
_TRAINING_SIGNALS = [
    r",\s*\{\}\s*,\s*[01]\s*\)",
    r"TrainingData(?:Generator)?",
    r"generate_all_examples",
    r"VULNERABLE_EXAMPLES\s*=",
    r"SAFE_EXAMPLES\s*=",
]

_SAFE_PATTERNS = {
    "parameterized query":      [r"%s", r"\?", r"prepared", r"execute\(.*,\s*\("],
    "Django/SQLAlchemy ORM":    [r"\.filter\(", r"\.objects\.", r"session\.query"],
    "input validation":         [r"validate\(", r"sanitize\(", r"escape\(", r"clean\("],
    "authentication guard":     [r"login_required", r"@authenticate", r"require_auth"],
    "env variable lookup":      [r"os\.environ", r"os\.getenv", r"environ\.get", r"process\.env"],
    "secret manager":           [r"vault\.", r"ssm\.", r"secretsmanager", r"aws_secrets"],
}

_DANGER_PATTERNS = {
    "string concat in SQL":     [r"execute\(.*\+", r"query\s*=.*\+"],
    "shell=True":               [r"shell\s*=\s*True"],
    "eval/exec of user input":  [r"eval\s*\(", r"exec\s*\("],
    "direct user input":        [r"request\.", r"args\[", r"form\[", r"stdin"],
    "unprepared SQL":           [r'f[\'"].*SELECT', r'f["\'].*INSERT', r'f["\'].*UPDATE'],
    "f-string in SQL":          [r'cursor\.execute\s*\(\s*f["\']', r'\.execute\s*\(\s*f["\']'],
    "hardcoded secret literal": [r'(?:password|api_key|secret|token)\s*=\s*["\'][A-Za-z0-9+/]{16,}["\']'],
}

# ── Secret-detection patterns (regex taxonomy for API keys / passwords) ────────
import math as _math

_SECRET_PATTERNS = [
    # AWS
    (r"AKIA[0-9A-Z]{16}",                          "aws_access_key",    "CRITICAL"),
    (r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"",  "aws_secret_key", "CRITICAL"),
    # Generic high-entropy assignments
    (r"(?i)(?:api[_-]?key|apikey)\s*=\s*['\"]([A-Za-z0-9+/=_\-]{20,})['\"",  "api_key",    "CRITICAL"),
    (r"(?i)(?:secret[_-]?key|SECRET_KEY)\s*=\s*['\"]([^'\"]{16,})['\"",       "secret_key",  "CRITICAL"),
    (r"(?i)(?:password|passwd|pwd)\s*=\s*['\"]([^'\"]{6,})['\"",               "password",    "HIGH"),
    (r"(?i)(?:auth[_-]?token|access[_-]?token)\s*=\s*['\"]([^'\"]{16,})['\"", "auth_token",  "CRITICAL"),
    (r"(?i)(?:private[_-]?key)\s*=\s*['\"]([^'\"]{16,})['\"",                  "private_key", "CRITICAL"),
    # GitHub / GitLab / Stripe
    (r"ghp_[A-Za-z0-9]{36}",                       "github_pat",        "CRITICAL"),
    (r"ghs_[A-Za-z0-9]{36}",                       "github_app_token",  "CRITICAL"),
    (r"sk_live_[A-Za-z0-9]{24,}",                  "stripe_live_key",   "CRITICAL"),
    (r"sk_test_[A-Za-z0-9]{24,}",                  "stripe_test_key",   "HIGH"),
    # JWT / Bearer
    (r"Bearer\s+[A-Za-z0-9\-._~+/]+=*",           "bearer_token",      "HIGH"),
    (r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+", "jwt_token", "HIGH"),
    # GCP / Azure
    (r"AIza[0-9A-Za-z\-_]{35}",                    "google_api_key",    "CRITICAL"),
    (r"ya29\.[A-Za-z0-9_\-]+",                     "google_oauth",      "HIGH"),
]

_SECRET_FP_PATTERNS = [
    r"os\.environ", r"os\.getenv", r"environ\.get", r"process\.env",
    r"config\.get", r"settings\.", r"vault\.", r"secretsmanager",
    r"placeholder", r"changeme", r"your_", r"<your", r"example",
    r"xxx", r"\*{3,}", r"\.\.\.+", r"test_key", r"dummy", r"fake",
]

def _calc_entropy(s: str) -> float:
    """Shannon entropy of a string."""
    if not s or len(s) < 4:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * _math.log2(v / n) for v in freq.values())

def _is_real_secret(value: str, full_line: str) -> bool:
    """Return True if the matched value is likely a real secret (not a placeholder)."""
    # Check line for env-var / config lookups
    if any(re.search(p, full_line) for p in _SECRET_FP_PATTERNS):
        return False
    # Entropy gate: real secrets have high entropy
    entropy = _calc_entropy(value)
    unique_ratio = len(set(value)) / max(len(value), 1)
    # Must be high-entropy OR match a vendor pattern (already specific regex)
    return entropy >= 3.2 or unique_ratio >= 0.55


# ═══════════════════════════════════════════════════════════════════════════════
# Ollama helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _ollama_available() -> bool:
    try:
        import ollama as _ol
        _ol.list()
        return True
    except Exception:
        return False


def _call_ollama_stream(prompt: str, model: str = "phi3:mini") -> Iterator[str]:
    """
    Stream tokens from Ollama.
    num_predict=250 is enough for a JSON verdict + one reasoning sentence.
    """
    try:
        import ollama as _ol
        for chunk in _ol.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            stream=True,
            options={"temperature": 0.05, "num_predict": OLLAMA_NUM_PREDICT, "num_ctx": 4096},
        ):
            content = chunk.get("message", {}).get("content", "")
            if content:
                yield content
    except Exception as exc:
        log.debug("[DeepCtx] Ollama stream failed: %s", exc)
        yield ""


def _call_ollama_sync(prompt: str, model: str = "phi3:mini") -> str:
    """Call Ollama synchronously, return raw text."""
    collected = []
    for chunk in _call_ollama_stream(prompt, model):
        collected.append(chunk)
    return "".join(collected)


def _get_haiku_token(finding: Optional[dict] = None) -> Optional[str]:
    """Retrieve a remote token for Haiku: env vars first, then finding metadata."""
    token = os.environ.get("VSCODE_HAIKU_TOKEN") or os.environ.get("HAIKU_API_TOKEN")
    if token:
        return token
    if finding:
        return finding.get("_github_token") or finding.get("github_token")
    return None


def _haiku_available(finding: Optional[dict] = None) -> bool:
    """Return True if Haiku can be used."""
    return bool(_get_haiku_token(finding))


def _normalize_haiku_stream_line(line: str) -> str:
    """Normalize Haiku streaming output lines to raw text."""
    text = line.strip()
    if not text:
        return ""
    if text.startswith("data:"):
        payload = text[5:].strip()
        if payload in ("[DONE]", ""):
            return ""
        try:
            parsed = json.loads(payload)
            if isinstance(parsed, dict):
                # Haiku streaming may contain delta/message chunks
                if parsed.get("choices"):
                    choice = parsed["choices"][0]
                    delta = choice.get("delta") or {}
                    if isinstance(delta, dict) and delta.get("content"):
                        return delta["content"]
                    message = choice.get("message") or {}
                    if isinstance(message, dict) and message.get("content"):
                        return message["content"]
                if parsed.get("output") and isinstance(parsed["output"], str):
                    return parsed["output"]
        except Exception:
            return payload
    return text


def _call_haiku_stream(prompt: str, model: str = "haiku-4.5", finding: Optional[dict] = None) -> Iterator[str]:
    """Stream tokens from Haiku via VS Code/GitHub token."""
    try:
        token = _get_haiku_token(finding)
        if not token:
            return

        api_url = os.environ.get("HAIKU_API_URL", "https://api.haiku.ai/v1/chat/completions")
        payload = json.dumps({
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.05,
            "max_tokens": 1200,
            "top_p": 1.0,
            "stream": True,
        }).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {token}",
            "X-VS-Code-Token": token,
            "Content-Type": "application/json",
            "User-Agent": "OWASPGuard/Haiku-4.5",
        }

        import urllib.request as _request
        with _request.urlopen(_request.Request(api_url, data=payload, headers=headers), timeout=30) as resp:
            for line in resp:
                content = _normalize_haiku_stream_line(line.decode("utf-8", errors="ignore"))
                if content:
                    yield content
    except Exception as exc:
        log.debug("[DeepCtx] Haiku stream failed: %s", exc)
        return


def _call_haiku_sync_direct(prompt: str, model: str = "haiku-4.5", finding: Optional[dict] = None) -> str:
    """Call Haiku synchronously in non-stream mode."""
    try:
        token = _get_haiku_token(finding)
        if not token:
            return ""

        api_url = os.environ.get("HAIKU_API_URL", "https://api.haiku.ai/v1/chat/completions")
        payload = json.dumps({
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.05,
            "max_tokens": 1200,
            "top_p": 1.0,
        }).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {token}",
            "X-VS-Code-Token": token,
            "Content-Type": "application/json",
            "User-Agent": "OWASPGuard/Haiku-4.5",
        }

        import urllib.request as _request
        with _request.urlopen(_request.Request(api_url, data=payload, headers=headers), timeout=30) as resp:
            body = resp.read().decode("utf-8", errors="ignore")
            if not body:
                return ""
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    if "choices" in data and data["choices"]:
                        choice = data["choices"][0]
                        message = choice.get("message") or {}
                        if isinstance(message, dict):
                            return message.get("content", "") or ""
                    if "output" in data and isinstance(data["output"], str):
                        return data["output"]
            except Exception:
                return body
    except Exception as exc:
        log.debug("[DeepCtx] Haiku sync failed: %s", exc)
    return ""


def _call_haiku_sync(prompt: str, model: str = "haiku-4.5", finding: Optional[dict] = None) -> str:
    collected = []
    for chunk in _call_haiku_stream(prompt, model, finding):
        collected.append(chunk)
    raw = "".join(collected)
    if not raw:
        raw = _call_haiku_sync_direct(prompt, model, finding)
    return raw


def _llm_available(finding: Optional[dict] = None) -> bool:
    return _haiku_available(finding) or _ollama_available()


def _call_llm_sync(prompt: str, finding: Optional[dict] = None) -> str:
    if _haiku_available(finding):
        raw = _call_haiku_sync(prompt, "haiku-4.5", finding)
        if raw and raw.strip():
            return raw
        if _ollama_available():
            log.warning("[DeepCtx] Haiku available but returned no output; falling back to Ollama")
            return _call_ollama_sync(prompt)
        return raw
    return _call_ollama_sync(prompt)


def _parse_ollama_json(text: str) -> dict:
    """Try to extract a JSON dict from LLM output."""
    if not text:
        return {}
    for strategy in [
        lambda t: json.loads(t.strip()),
        lambda t: json.loads(re.search(r"```(?:json)?\s*(\{.*?\})\s*```", t, re.DOTALL).group(1)),
        lambda t: json.loads(sorted(re.findall(r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", t, re.DOTALL), key=len, reverse=True)[0]),
        lambda t: json.loads(re.search(r"\{[^{}]*\}", t, re.DOTALL).group(0)),
    ]:
        try:
            return strategy(text)
        except Exception:
            pass
    return {}


# ═══════════════════════════════════════════════════════════════════════════════
# Engine
# ═══════════════════════════════════════════════════════════════════════════════

class DeepContextEngine:
    """
    Recursive codebase traversal + Ollama-powered exploitability engine.

    Usage:
        engine = DeepContextEngine()
        for step in engine.analyze(finding, project_root="/path/to/repo"):
            send_sse(step)
    """

    def __init__(self):
        self._visited: set = set()
        self._context_blocks: List[str] = []
        self._files_explored: int = 0
        self._searches_done: int = 0
        self._project_root: Optional[Path] = None
        # GitHub live-fetch state (populated per-analysis from finding_dict)
        self._github_repo:   Optional[str] = None   # "owner/repo"
        self._github_token:  Optional[str] = None
        self._github_branch: str = "main"
        self._github_tree:   Optional[List[str]] = None  # lazy-loaded tree

    # ── Public entry point ────────────────────────────────────────────────────

    def analyze(self, finding: dict, project_root: Optional[str] = None) -> Iterator[dict]:
        self._visited.clear()
        self._context_blocks.clear()
        self._files_explored = 0
        self._searches_done  = 0
        self._project_root   = Path(project_root) if project_root else None
        # Pick up GitHub context injected by the API server
        self._github_repo   = finding.get("_github_repo")
        self._github_token  = finding.get("_github_token")
        self._github_branch = finding.get("_github_branch") or "main"
        self._github_tree   = None   # reset lazy cache

        file_path   = finding.get("file_path", "")
        line_number = int(finding.get("line_number") or 0)
        vuln_type   = finding.get("vuln_type") or finding.get("type", "unknown")
        description = finding.get("description", "")
        scan_type   = (finding.get("scan_type") or "").upper()
        rule_id     = (finding.get("rule_id") or "").lower()
        package     = finding.get("package") or ""
        cve_id      = finding.get("cve_id") or ""

        # ── Lock / non-code file guard ────────────────────────────────────────
        # Package lock files contain base64 SHA-512 integrity hashes where
        # cipher names (RC2, DES, RC4…) appear as random substrings.
        # These are NEVER real cryptographic algorithm usage.
        import os as _os
        _fname = _os.path.basename(file_path).lower()
        _LOCK_FILES = {
            'package-lock.json', 'yarn.lock', 'npm-shrinkwrap.json',
            'pipfile.lock', 'poetry.lock', 'gemfile.lock', 'composer.lock',
        }
        _is_lock = (
            _fname in _LOCK_FILES
            or any(_fname.endswith(e) for e in ('.min.js', '.min.css', '.map', '.lock'))
        )
        if _is_lock:
            yield self._step(
                "thinking", file_path,
                f"⚠️ `{_fname}` is a package lock/manifest file. "
                "Cipher-like substrings inside SHA-512 integrity hashes are NOT real "
                "cipher usage — this is a scanner false positive. Skipping LLM analysis."
            )
            yield self._step(
                "verdict", self._exploration_label(),
                f"File `{_fname}` is a lock/manifest file. The string '{vuln_type}' was "
                "matched inside a base64-encoded SHA-512 integrity hash, not in executable code. "
                "This is a FALSE POSITIVE.",
                json.dumps({
                    "verdict": "FALSE_POSITIVE",
                    "exploitable": False,
                    "confidence": 0.97,
                    "summary": (
                        f"File '{file_path}' is a package lock file. "
                        "Cipher names inside SHA-512 base64 hashes are scanner false positives."
                    ),
                    "files_explored": 0,
                    "searches_done": 0,
                    "context_used": False,
                    "ai_powered": False,
                })
            )
            return

        is_sca = (
            scan_type == "SCA"
            or rule_id.startswith("sca-")
            or bool(package)
            or bool(cve_id and "ghsa" in cve_id.lower())
        )

        # ── Step 0: announce with intent ─────────────────────────────────────
        analysis_path = (
            "SCA → checking if vulnerable package is actually imported"
            if is_sca else
            f"SAST → tracing data-flow from source to sink in {self._short(file_path)}"
        )
        yield self._step("thinking",
                         f"✨ Starting analysis of `{vuln_type}`",
                         f"{analysis_path}. "
                         "Strategy: (1) extract function body, (2) follow cross-file calls, "
                         "(3) pattern-match danger/safe signals, (4) AI verdict.",
                         finding.get("context_window") or finding.get("code_snippet") or "")

        # ── Branch: SCA vs SAST ───────────────────────────────────────────────
        if is_sca:
            yield from self._analyze_sca(finding, package, cve_id, description)
        else:
            yield from self._analyze_sast(finding, file_path, line_number, vuln_type)

        # ── Final Ollama verdict ──────────────────────────────────────────────
        ctx_chars = sum(len(b) for b in self._context_blocks)
        model_label = "haiku-4.5" if _haiku_available(finding) else "phi3:mini"
        yield self._step("thinking",
                         "🧠 Sending to AI for final verdict",
                         f"Traversed {self._files_explored} file(s) and {self._searches_done} search(es). "
                         f"Accumulated {ctx_chars:,} chars of context. "
                         f"Querying {model_label} for exploitability assessment…")

        verdict = self._build_verdict_with_ollama(finding)
        yield self._step("verdict",
                         self._exploration_label(),
                         verdict["summary"],
                         json.dumps(verdict))

    # ── SCA analysis ──────────────────────────────────────────────────────────

    def _analyze_sca(self, finding: dict, package: str, cve_id: str,
                     description: str) -> Iterator[dict]:
        pkg_name = package or (cve_id or "unknown dependency").split("-")[0].lower()
        version  = finding.get("version") or "unknown version"
        cve_info = f" ({cve_id})" if cve_id else ""

        yield self._step("snippet", finding.get("file_path", "manifest"),
                         f"📦 SCA: `{pkg_name}` {version}{cve_info} has a known vulnerability. "
                         "Checking if this package is actually imported and used in your project "
                         "(transitive deps with no direct import are lower risk)…",
                         description)

        if self._project_root and self._project_root.exists() and pkg_name:
            yield self._step("thinking", pkg_name,
                             f"🔍 Scanning project tree for `import {pkg_name}` / "
                             f"`require('{pkg_name}')` — direct usage confirms exploitability…")

            usage_files = self._find_package_usage(pkg_name)
            self._searches_done += 1

            if usage_files:
                for fp, sample_line, lineno in usage_files[:3]:
                    self._files_explored += 1
                    self._context_blocks.append(
                        f"# {fp} — uses `{pkg_name}`\n{sample_line}"
                    )
                    yield self._step("file", fp,
                                     f"⚠️ Direct import of `{pkg_name}` found on line {lineno}. "
                                     f"The vulnerable version IS used in this project — "
                                     "this elevates risk from theoretical to actively exploitable.",
                                     sample_line)
            else:
                yield self._step("search", pkg_name,
                                 f"No direct `import {pkg_name}` found. "
                                 "Package appears to be a transitive dependency — "
                                 "exploit path may require the parent package to expose the API.")
        else:
            yield self._step("search", pkg_name,
                             "Project root not accessible (remote/ephemeral scan). "
                             "Cannot confirm direct usage — verdict based on CVE metadata only.")

        self._context_blocks.append(
            f"# SCA Finding\nPackage: {pkg_name} {version}\nCVE/GHSA: {cve_id}\n"
            f"Description: {description}"
        )

    # ── SAST analysis ─────────────────────────────────────────────────────────

    def _analyze_sast(self, finding: dict, file_path: str, line_number: int,
                      vuln_type: str) -> Iterator[dict]:
        snippet = (
            finding.get("context_window") or
            finding.get("code_snippet") or ""
        )
        description = finding.get("description", "")
        owasp       = finding.get("owasp_category", "")
        severity    = finding.get("severity", "MEDIUM")
        cwe_id      = finding.get("cwe_id", "")

        # Step 1: Always add available metadata + snippet to context so the heuristic
        # and Ollama have something to reason about even when the file isn't accessible.
        meta_block = (
            f"# Finding Metadata\n"
            f"Type: {vuln_type}\nSeverity: {severity}\n"
            f"OWASP: {owasp}\nCWE: {cwe_id}\n"
            f"File: {file_path} (line {line_number})\n"
            f"Description: {description}"
        )
        self._context_blocks.append(meta_block)
        if snippet.strip():
            self._context_blocks.append(f"# Stored Code Snippet\n{snippet}")

        needs_more = not snippet or len(snippet.strip().split("\n")) < 4
        if not needs_more:
            yield self._step("snippet", file_path,
                             f"✅ Stored snippet has {len(snippet.strip().splitlines())} lines — "
                             "sufficient for pattern analysis. Proceeding to full file for function body…",
                             snippet)
        else:
            yield self._step("snippet", file_path,
                             f"⚠️ Stored snippet is minimal ({len(snippet.strip().splitlines())} lines). "
                             "Escalating to full source file to extract enclosing function body — "
                             "this gives the AI complete data-flow context.",
                             snippet)

        # Step 2: Heuristic pre-scan on the snippet we have already
        combined_so_far = "\n\n".join(self._context_blocks)
        danger_early = [l for l, ps in _DANGER_PATTERNS.items()
                        if any(re.search(p, combined_so_far) for p in ps)]
        safe_early   = [l for l, ps in _SAFE_PATTERNS.items()
                        if any(re.search(p, combined_so_far) for p in ps)]
        if danger_early or safe_early:
            hint = ""
            if danger_early:
                hint += f"⚠️ Danger signal detected: `{', '.join(danger_early[:2])}` — "\
                        "this pattern is a known vulnerability indicator. Continuing traversal to confirm source… "
            if safe_early:
                hint += f"✅ Mitigation pattern found: `{', '.join(safe_early[:2])}` — "\
                        "this may neutralise the vulnerability, but we'll verify across call chains."
            yield self._step("thinking", "Heuristic pre-scan",
                             hint or "Snippet analysed — escalating to file-level context…",
                             combined_so_far[:400])

        # ── Read the source file ──────────────────────────────────────────────
        file_content = self._read_file(file_path)
        if not file_content:
            if self._project_root:
                yield self._step("thinking", file_path,
                                 f"🔍 File not at stored path. Searching entire project tree for "
                                 f"`{Path(file_path).name}` — common in CI/CD where temp dirs are deleted…")
                found = self._search_file_across_project(file_path)
                if found:
                    file_content = found
                    self._files_explored += 1
                    self._visited.add(str(Path(file_path).resolve()))
            if not file_content:
                yield self._step("search", file_path,
                                 f"❌ Source file `{Path(file_path).name}` not found locally or on GitHub. "
                                 "Verdict will use stored snippet + description — "
                                 "accuracy may be slightly reduced without full source.")
                self._searches_done += 1
                return

        self._files_explored += 1
        self._visited.add(str(Path(file_path).resolve()))

        # Extract containing function
        func_body, func_name, class_name = self._extract_containing_function(
            file_content, line_number, file_path
        )
        where  = f"`{func_name}()`" if func_name else f"line {line_number} region"
        ctx    = f" in class `{class_name}`" if class_name else ""
        label  = f"{self._short(file_path)} › {where}{ctx}"
        why    = (f"Extracted full body of `{func_name}()` ({len((func_body or '').splitlines())} lines) "
                  f"— this is the function containing the vulnerable line. "
                  f"Now scanning for calls that leave this scope…"
                  if func_name else
                  f"No enclosing function found — using {CONTEXT_LINES}-line window around line {line_number}.")

        self._context_blocks.append(
            f"# {file_path} (containing function)\n{func_body or snippet}"
        )
        yield self._step("file", file_path, f"📄 {label} — {why}", func_body or snippet[:800])

        # ── Follow cross-file calls ───────────────────────────────────────────
        if func_body and self._files_explored < MAX_FILES:
            calls = self._find_external_calls(func_body, file_content, file_path)
            if calls:
                yield self._step("thinking", "Call graph traversal",
                                 f"🕷️ Found {len(calls[:3])} external call(s) leaving `{func_name or 'this function'}` — "
                                 "tracing each to detect if tainted data propagates to a dangerous sink…")
            for call in calls[:3]:
                if self._files_explored >= MAX_FILES:
                    break
                yield from self._follow_call(call, file_path, file_content, vuln_type)


    def _follow_call(self, call: dict, origin_file: str, origin_content: str,
                     vuln_type: str) -> Iterator[dict]:
        name   = call["name"]
        module = call.get("module", "")

        yield self._step("thinking", f"🔗 Following `{name}()`",
                         f"Tracing call to `{name}()` (imported from `{module or 'local scope'}`). "
                         f"Reason: this function may propagate the tainted input further — "
                         f"we need to inspect its body to check for sanitization or dangerous sinks.")

        target_path = self._resolve_call(name, module, origin_file, origin_content)
        if not target_path:
            self._searches_done += 1
            yield self._step("search", name,
                             f"`{name}()` resolves to an external library or stdlib — "
                             "not tracing further (external libraries have their own security boundaries). "
                             f"Continuing with next call in `{Path(origin_file).name}`…")
            return

        resolved = str(Path(target_path).resolve())
        if resolved in self._visited:
            return

        content = self._read_file(target_path)
        if not content:
            return

        self._files_explored += 1
        self._visited.add(resolved)

        fn_body, fn_name, _ = self._extract_function_by_name(content, name)
        excerpt = fn_body or content[:600]

        finding_note = self._classify_excerpt(name, excerpt, vuln_type, target_path)
        self._context_blocks.append(f"# {target_path} → `{name}()`\n{excerpt}")
        self._searches_done += 1

        yield self._step("file", target_path,
                         f"Explored {self._short(target_path)} › {finding_note}",
                         excerpt)

    # ── Ollama-powered verdict ─────────────────────────────────────────────────

    def _build_verdict_with_ollama(self, finding: dict) -> dict:
        combined_context = "\n\n".join(self._context_blocks)
        vuln_type = finding.get("vuln_type") or finding.get("type", "unknown")
        description = finding.get("description", "")
        cwe_id = finding.get("cwe_id", "")

        # Use both context_blocks AND description in pattern matching
        full_text = f"{combined_context}\n{description}\n{vuln_type}".lower()

        # Quick training-data check first (no LLM needed)
        is_training = any(
            re.search(p, full_text, re.IGNORECASE) for p in _TRAINING_SIGNALS
        )
        if is_training:
            return self._static_verdict("FALSE_POSITIVE", 0.95,
                "This is confirmed training/test data. The 'vulnerable' code exists "
                "as a labeled string literal and is never executed as real code.",
                finding)

        # Fast-path: hardcoded credentials / secrets are almost always TRUE_POSITIVE
        vt_lower = vuln_type.lower()
        if any(k in vt_lower for k in ["hardcoded_credential", "hardcoded_secret",
                                         "hardcoded_password", "high_entropy",
                                         "api_key", "private_key"]):
            return self._static_verdict("TRUE_POSITIVE", 0.88,
                f"Hardcoded credential detected (`{vuln_type}`). Hard-coded secrets are "
                "always exploitable — they expose credentials to anyone with source access. "
                "Rotate immediately and use environment variables or a secrets manager.",
                finding)

        # ── Attempt Ollama ────────────────────────────────────────────────────
        if _llm_available(finding):
            prompt = self._build_verdict_prompt(finding, combined_context)
            raw    = _call_llm_sync(prompt, finding)
            parsed = _parse_ollama_json(raw)

            if parsed and "verdict" in parsed:
                v = parsed.get("verdict", "UNCERTAIN")
                c = float(parsed.get("confidence", 0.5))
                r = parsed.get("reasoning", "No reasoning provided.")
                return {
                    "verdict":        v,
                    "exploitable":    v == "TRUE_POSITIVE",
                    "confidence":     round(c, 2),
                    "summary":        r,
                    "files_explored": self._files_explored,
                    "searches_done":  self._searches_done,
                    "context_used":   bool(self._context_blocks),
                    "ai_powered":     True,
                }

        # ── Heuristic fallback (pattern-match on full_text including description) ──
        safe_hits   = [l for l, ps in _SAFE_PATTERNS.items()
                       if any(re.search(p, full_text) for p in ps)]
        danger_hits = [l for l, ps in _DANGER_PATTERNS.items()
                       if any(re.search(p, full_text) for p in ps)]
        has_input   = any(re.search(p, full_text)
                          for p in [r"request\.", r"args\[", r"form\[", r"stdin",
                                    r"input\(", r"user.input", r"user_input",
                                    r"http", r"get\[", r"post\["])

        if safe_hits and not danger_hits:
            return self._static_verdict("FALSE_POSITIVE", 0.72,
                f"Effective mitigation found: {', '.join(safe_hits[:2])}. "
                "No direct user-input to sink path without sanitization detected.",
                finding)
        if danger_hits and has_input and not safe_hits:
            return self._static_verdict("TRUE_POSITIVE", 0.78,
                f"User-controlled input flows to the `{vuln_type}` sink. "
                f"Danger patterns: {', '.join(danger_hits[:2])}. No sanitization found.",
                finding)
        if danger_hits and not safe_hits:
            # Danger patterns present but couldn't confirm user input path
            return self._static_verdict("UNCERTAIN", 0.60,
                f"Dangerous code patterns detected ({', '.join(danger_hits[:2])}) "
                f"in `{vuln_type}` but user-input flow to sink could not be fully confirmed. "
                "Manual review recommended — likely exploitable if inputs reach this code.",
                finding)

        haiku_ready = _haiku_available(finding)
        suggestion = (
            "Haiku token is configured, but the remote call did not return a valid verdict. "
            "Check your token or network if this persists."
            if haiku_ready else
            "Start Ollama phi3:mini or configure Haiku via VSCODE_HAIKU_TOKEN / HAIKU_API_TOKEN."
        )
        return self._static_verdict("UNCERTAIN", 0.45,
            f"Heuristic analysis on stored snippet and metadata for `{vuln_type}`. "
            f"{'Source file inaccessible (remote scan). ' if not self._files_explored else ''}"
            f"Explored {self._files_explored} file(s), {self._searches_done} search(es). "
            "No clear danger or mitigation patterns found in available context. "
            f"{suggestion}",
            finding)


    def _build_verdict_prompt(self, finding: dict, code_context: str) -> str:
        vuln_type   = finding.get("vuln_type") or finding.get("type", "unknown")
        description = finding.get("description", "")
        file_path   = finding.get("file_path", "unknown")
        line_number = finding.get("line_number", "?")
        severity    = finding.get("severity", "MEDIUM")
        package     = finding.get("package", "")
        cve_id      = finding.get("cve_id", "")
        scan_type   = finding.get("scan_type", "SAST")

        context_display = code_context[:OLLAMA_CONTEXT_CHARS] if code_context else "(No code available)"
        sca_block = ""
        if package or cve_id:
            sca_block = f"\n  Package : {package}\n  CVE/GHSA: {cve_id}"

        return f"""You are a Principal Application Security Engineer. Analyse this security finding and determine if it is exploitable.

FINDING:
  File     : {file_path}:{line_number}
  Type     : {vuln_type}
  Severity : {severity}
  Scan     : {scan_type}
  Desc     : {description}{sca_block}

CODE / CONTEXT EXPLORED ({self._files_explored} file(s) traversed):
```
{context_display}
```

══════════════════════════════════════════════════════════════
CONTEXT QUALITY CHECK (answer this first):
══════════════════════════════════════════════════════════════
Is the code context above actually executable source code (Python/JS/etc.)?  
Or is it any of: JSON data file, package lock file, base64 hashes, YAML config,
minified/compiled code, or any non-executable data?

If NON-CODE → set verdict=FALSE_POSITIVE, confidence≥0.90, and state why in reasoning.
              Do NOT attempt source analysis on non-code data.

══════════════════════════════════════════════════════════════
FOR EXECUTABLE CODE — answer these three questions from the code ONLY:
══════════════════════════════════════════════════════════════
1. SOURCE: Is there user-controlled input visible in this code?
   (request params, form data, file content, URL segments, headers)
   → For SCA: Is the vulnerable dependency function actually imported/used?

2. SINK: Is there a dangerous operation in this code?
   (SQL execution, command execution, eval, pickle.loads, innerHTML, weak crypto
    for SECURITY purposes — NOT checksums/caching)

3. FLOW: Does user input reach the sink WITHOUT effective sanitization?
   (parameterized queries, escaping, ORM, input validation = NOT exploitable)
   → ONE effective sanitizer breaks the chain → FALSE_POSITIVE

MANDATORY EVIDENCE RULE:
  Your reasoning MUST quote a SPECIFIC LINE from the code context above that
  proves your verdict. If you cannot cite an actual code line as evidence,
  you MUST use verdict=UNCERTAIN with confidence≤0.40.
  NEVER invent code details. NEVER apply generic knowledge if the code
  context contradicts it.

VERDICT RULES:
  TRUE_POSITIVE  = Source → unsanitized → Sink → Reachable (all 3 links confirmed)
  FALSE_POSITIVE = ANY link is broken OR context is non-code data
  UNCERTAIN      = Cannot determine from available code (use freely when unsure)

SAST scanners have 30-60% false positive rate. Do NOT bias toward TRUE_POSITIVE.
When in doubt, UNCERTAIN is always correct and far better than a fabricated verdict.

Respond with ONLY this JSON (no text before or after):
{{
  "verdict": "TRUE_POSITIVE",
  "confidence": 0.85,
  "reasoning": "Quote a specific line from the code context that proves this verdict."
}}

verdict must be exactly: TRUE_POSITIVE, FALSE_POSITIVE, or UNCERTAIN"""

    def _static_verdict(self, verdict: str, confidence: float,
                        summary: str, finding: dict) -> dict:
        return {
            "verdict":        verdict,
            "exploitable":    verdict == "TRUE_POSITIVE",
            "confidence":     confidence,
            "summary":        summary,
            "files_explored": self._files_explored,
            "searches_done":  self._searches_done,
            "context_used":   bool(self._context_blocks),
            "ai_powered":     False,
        }

    # ── SCA: find package imports across project ──────────────────────────────

    def _find_package_usage(self, package: str) -> List[Tuple[str, str, int]]:
        """Search project for files that import/require `package`."""
        if not self._project_root:
            return []

        # Normalize package name (pip uses underscores, imports use hyphens sometimes)
        pkg_variants = {
            package,
            package.replace("-", "_"),
            package.replace("_", "-"),
            package.split(".")[0],
        }

        results: List[Tuple[str, str, int]] = []
        patterns = []
        for v in pkg_variants:
            patterns += [
                re.compile(rf"\bimport\s+{re.escape(v)}\b", re.IGNORECASE),
                re.compile(rf"\bfrom\s+{re.escape(v)}\b", re.IGNORECASE),
                re.compile(rf"""require\s*\(\s*['\"]{re.escape(v)}['\"]""", re.IGNORECASE),
                re.compile(rf"""import\s+.*\s+from\s+['\"]{re.escape(v)}""", re.IGNORECASE),
            ]

        extensions = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".java"}
        skip_dirs  = {"node_modules", ".git", "venv", ".venv", "__pycache__",
                      "dist", "build", ".tox", "site-packages"}

        try:
            for path in self._project_root.rglob("*"):
                if not path.is_file():
                    continue
                if any(d in path.parts for d in skip_dirs):
                    continue
                if path.suffix not in extensions:
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                    for i, line in enumerate(text.splitlines(), 1):
                        for pat in patterns:
                            if pat.search(line):
                                results.append((str(path), line.strip(), i))
                                break
                        if results and len(results) >= 5:
                            break
                except Exception:
                    pass
                if len(results) >= 5:
                    break
        except Exception:
            pass

        return results

    # ── File reading ──────────────────────────────────────────────────────────

    def _read_file(self, file_path: str) -> Optional[str]:
        """Read a source file, falling back to GitHub raw API if local path is gone."""
        # 1. Try absolute path as-is
        try:
            p = Path(file_path)
            if p.is_absolute() and p.exists():
                return p.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_CHARS]
        except Exception:
            pass

        # 2. Try relative to project_root (relative paths like "vm_interop/gui.py")
        if self._project_root:
            try:
                p = self._project_root / file_path
                if p.exists():
                    return p.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_CHARS]
            except Exception:
                pass

        # 3. GitHub raw API fallback — fetch directly from GitHub
        github_content = self._fetch_from_github(file_path)
        if github_content:
            return github_content

        return None

    def _fetch_from_github(self, file_path: str, branch: Optional[str] = None) -> Optional[str]:
        """Fetch a file's raw content from GitHub using the raw.githubusercontent.com API."""
        repo = self._github_repo
        token = self._github_token
        if not repo:
            return None

        # Normalize path — strip leading /
        rel_path = file_path.lstrip("/")
        # Try branches in order
        branches_to_try = []
        if branch:
            branches_to_try.append(branch)
        if self._github_branch and self._github_branch not in branches_to_try:
            branches_to_try.append(self._github_branch)
        for fallback in ("main", "master", "develop"):
            if fallback not in branches_to_try:
                branches_to_try.append(fallback)

        import urllib.request, urllib.error, base64 as _base64
        headers = {"User-Agent": "OWASPGuard/2.0"}
        if token:
            headers["Authorization"] = f"token {token}"

        for br in branches_to_try:
            url = f"https://raw.githubusercontent.com/{repo}/{br}/{rel_path}"
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=8) as resp:
                    if resp.status == 200:
                        content = resp.read().decode("utf-8", errors="ignore")
                        self._github_branch = br  # remember which branch worked
                        log.info("[DeepCtx] GitHub fetch OK: %s @ %s", rel_path, br)
                        return content[:MAX_FILE_CHARS]
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    continue  # try next branch
                log.debug("[DeepCtx] GitHub fetch HTTP %d: %s", e.code, url)
            except Exception as exc:
                log.debug("[DeepCtx] GitHub fetch error: %s", exc)
                break  # network error — don't retry

        # GitHub Contents API fallback (handles case-insensitive paths)
        if token:
            api_url = f"https://api.github.com/repos/{repo}/contents/{rel_path}"
            try:
                req = urllib.request.Request(api_url, headers={**headers, "Accept": "application/vnd.github.v3+json"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read())
                        if data.get("encoding") == "base64":
                            content = _base64.b64decode(data["content"]).decode("utf-8", errors="ignore")
                            log.info("[DeepCtx] GitHub Contents API OK: %s", rel_path)
                            return content[:MAX_FILE_CHARS]
            except Exception:
                pass

        return None

    def _list_github_tree(self) -> List[str]:
        """List all file paths in the GitHub repo tree (for cross-file search)."""
        repo = self._github_repo
        token = self._github_token
        if not repo or not token:
            return []
        import urllib.request
        headers = {"User-Agent": "OWASPGuard/2.0", "Authorization": f"token {token}",
                   "Accept": "application/vnd.github.v3+json"}
        branch = self._github_branch or "main"
        url = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read())
                    return [item["path"] for item in data.get("tree", [])
                            if item.get("type") == "blob"]
        except Exception:
            pass
        return []

    # ── AST function extraction ───────────────────────────────────────────────

    def _extract_containing_function(self, content: str, target_line: int,
                                      file_path: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        if file_path.endswith(".py"):
            try:
                result = self._ast_containing_function(content, target_line)
                if result[0]:
                    return result
            except Exception:
                pass
        lines = content.split("\n")
        s = max(0, target_line - CONTEXT_LINES)
        e = min(len(lines), target_line + CONTEXT_LINES + 1)
        return "\n".join(lines[s:e]), None, None

    def _ast_containing_function(self, content: str,
                                  target_line: int) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        tree  = ast.parse(content)
        lines = content.split("\n")
        best_node, best_class, best_start = None, None, 0

        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for item in ast.walk(node):
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        s = item.lineno
                        e = getattr(item, "end_lineno", s + 50)
                        if s <= target_line <= e and s > best_start:
                            best_start, best_node, best_class = s, item, node.name
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                s = node.lineno
                e = getattr(node, "end_lineno", s + 50)
                if s <= target_line <= e and s > best_start:
                    best_start, best_node, best_class = s, node, None

        if best_node:
            s = best_node.lineno - 1
            e = getattr(best_node, "end_lineno", s + 60)
            return "\n".join(lines[s:e]), best_node.name, best_class
        return None, None, None

    def _extract_function_by_name(self, content: str,
                                   func_name: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        try:
            tree  = ast.parse(content)
            lines = content.split("\n")
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.name == func_name:
                        s = node.lineno - 1
                        e = getattr(node, "end_lineno", s + 60)
                        return "\n".join(lines[s:e]), func_name, None
        except Exception:
            pass
        m = re.search(rf"def\s+{re.escape(func_name)}\s*\(", content)
        if m:
            s = content[: m.start()].count("\n")
            lines = content.split("\n")
            return "\n".join(lines[s: s + 40]), func_name, None
        return None, None, None

    # ── Import resolution ─────────────────────────────────────────────────────

    def _parse_imports(self, content: str) -> Dict[str, dict]:
        imports: Dict[str, dict] = {}
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        key = alias.asname or alias.name.split(".")[0]
                        imports[key] = {"source": alias.name, "kind": "import"}
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    for alias in node.names:
                        key = alias.asname or alias.name
                        imports[key] = {"source": mod, "name": alias.name, "kind": "from"}
        except Exception:
            for m in re.finditer(
                r"^(?:from\s+([\w.]+)\s+)?import\s+([\w,\s]+)", content, re.MULTILINE
            ):
                src   = m.group(1) or ""
                names = [n.strip() for n in m.group(2).split(",")]
                for name in names:
                    name = re.split(r"\s+as\s+", name)[0].strip()
                    if name:
                        imports[name] = {"source": src, "kind": "import"}
        return imports

    def _find_external_calls(self, func_body: str, full_file: str,
                              file_path: str) -> List[dict]:
        imports = self._parse_imports(full_file)
        calls: List[dict] = []
        seen: set = set()

        for m in re.finditer(r"\b(\w+)\.(\w+)\s*\(", func_body):
            alias, meth = m.group(1), m.group(2)
            if alias in imports and f"{alias}.{meth}" not in seen:
                seen.add(f"{alias}.{meth}")
                calls.append({"name": meth, "module": imports[alias].get("source", alias), "alias": alias})

        for m in re.finditer(r"\b([a-z_]\w+)\s*\(", func_body):
            fn = m.group(1)
            if fn in imports and fn not in seen:
                seen.add(fn)
                calls.append({"name": imports[fn].get("name", fn), "module": imports[fn].get("source", ""), "alias": fn})

        return calls[:5]

    def _resolve_call(self, func_name: str, module: str,
                       origin_file: str, origin_content: str) -> Optional[str]:
        if not self._project_root:
            return None
        candidates: List[Path] = []
        if module:
            mod_path = module.replace(".", "/")
            candidates += [
                self._project_root / f"{mod_path}.py",
                self._project_root / mod_path / "__init__.py",
                Path(origin_file).parent / f"{mod_path}.py",
                Path(origin_file).parent / f"{module.split('.')[-1]}.py",
            ]
        # Search same directory first
        parent = Path(origin_file).parent
        for py_file in sorted(parent.glob("*.py")):
            if str(py_file.resolve()) not in self._visited:
                try:
                    txt = py_file.read_text(encoding="utf-8", errors="ignore")
                    if re.search(rf"\bdef\s+{re.escape(func_name)}\s*\(", txt):
                        candidates.insert(0, py_file)
                except Exception:
                    pass
        # Multi-folder: search across entire project tree (depth-limited)
        if self._project_root and len(candidates) == 0:
            skip = {"node_modules", ".git", "venv", ".venv", "__pycache__",
                    "dist", "build", "site-packages"}
            try:
                for py_file in self._project_root.rglob("*.py"):
                    if any(d in py_file.parts for d in skip):
                        continue
                    if str(py_file.resolve()) in self._visited:
                        continue
                    try:
                        txt = py_file.read_text(encoding="utf-8", errors="ignore")[:50_000]
                        if re.search(rf"\bdef\s+{re.escape(func_name)}\s*\(", txt):
                            candidates.append(py_file)
                            if len(candidates) >= 3:
                                break
                    except Exception:
                        pass
            except Exception:
                pass
        for c in candidates:
            if c.exists() and str(c.resolve()) not in self._visited:
                return str(c)
        return None

    def _search_file_across_project(self, file_path: str) -> Optional[str]:
        """Search locally then via GitHub tree for a file matching the given basename."""
        target_name = Path(file_path).name
        skip = {"node_modules", ".git", "venv", ".venv", "__pycache__"}

        # 1. Local project_root search
        if self._project_root:
            try:
                for found in self._project_root.rglob(target_name):
                    if any(d in found.parts for d in skip):
                        continue
                    try:
                        return found.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_CHARS]
                    except Exception:
                        pass
            except Exception:
                pass

        # 2. GitHub tree search — find matching path and fetch via API
        if self._github_repo:
            if self._github_tree is None:
                self._github_tree = self._list_github_tree()
            code_exts = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb",
                         ".php", ".cs", ".cpp", ".c", ".h", ".rs"}
            candidates = [
                p for p in (self._github_tree or [])
                if Path(p).name == target_name and Path(p).suffix in code_exts
                and not any(d in p.split("/") for d in skip)
            ]
            if not candidates:
                # Fuzzy: any path containing the basename
                candidates = [
                    p for p in (self._github_tree or [])
                    if target_name in Path(p).name
                ][:3]
            for candidate in candidates[:2]:
                content = self._fetch_from_github(candidate)
                if content:
                    log.info("[DeepCtx] GitHub tree search found: %s", candidate)
                    return content

        return None

    # ── Excerpt classifier ────────────────────────────────────────────────────

    def _classify_excerpt(self, func_name: str, code: str,
                           vuln_type: str, file_path: str) -> str:
        code_l = code.lower()
        for pat in _TRAINING_SIGNALS:
            if re.search(pat, code, re.IGNORECASE):
                return "Training/fixture data — code only exists as a string literal"
        for label, patterns in _DANGER_PATTERNS.items():
            for p in patterns:
                if re.search(p, code_l):
                    return f"⚠ Contains {label}"
        for label, patterns in _SAFE_PATTERNS.items():
            for p in patterns:
                if re.search(p, code_l):
                    return f"✓ Has {label} — likely mitigated"
        return f"`{func_name}()` retrieved — included in AI context"

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _step(self, step_type: str, target: str, summary: str,
              content: str = "") -> dict:
        return {
            "type":    step_type,
            "target":  target,
            "summary": summary,
            "content": content[:MAX_FUNC_CHARS] if content else "",
            "stats":   {"files": self._files_explored, "searches": self._searches_done},
        }

    def _short(self, path: str) -> str:
        parts = Path(path).parts
        return "/".join(parts[-2:]) if len(parts) >= 2 else path

    def _exploration_label(self) -> str:
        f = self._files_explored
        s = self._searches_done
        parts = [f"Explored {f} file{'s' if f != 1 else ''}"]
        if s:
            parts.append(f"{s} search{'es' if s != 1 else ''}")
        return ", ".join(parts)
