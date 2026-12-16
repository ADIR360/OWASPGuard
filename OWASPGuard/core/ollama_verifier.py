"""
Ollama AI Verifier — Deep Logic-Driven Per-Finding Verification for OWASPGuard
===============================================================================
Architecture (four independent layers, all must agree to flip a verdict):

  Layer 0 — Pre-screen  : Fast deterministic checks. Lock files, comment lines,
                           integrity hashes, minified assets, test fixtures.
                           Anything obviously non-code is auto-FP before any LLM
                           token is spent.

  Layer 1 — Class Engine : Each vulnerability class (SQLi, XSS, CMDi, SSRF,
                            PathTraversal, HardcodedSecret, WeakCrypto, Deserial,
                            CSRF, SCA, IaC, CiCd, AccessControl, XXE, OpenRedirect,
                            RaceCondition, InsecureDeser, ReDoS, LDAP, XPath,
                            TemplateInjection, BufferOverflow, FormatString,
                            BusinessLogic, InsecureConfig) has its own
                            deterministic analyzer that returns:
                              - evidence[]      : concrete lines / patterns found
                              - mitigations[]   : concrete mitigations found
                              - taint_score     : 0.0–1.0  (source→sink reachability)
                              - mitigation_score: 0.0–1.0  (strength of protections)
                              - class_verdict   : TP / FP / UNCERTAIN
                              - class_confidence: float

  Layer 2 — Taint Tracer: Intra-function syntactic taint analysis.
                           Tracks variable assignments backwards from the sink
                           to determine if user-controlled data reaches it.
                           Does NOT require an AST — works on text tokens.

  Layer 3 — LLM CoT     : Only invoked when Layers 1+2 disagree or land on
                           UNCERTAIN. Sends a highly structured chain-of-thought
                           prompt that forces the model to answer 8 binary
                           sub-questions before issuing a verdict. The prompt
                           embeds the class engine's evidence so the LLM does
                           NOT have to rediscover it.

  Ensemble              : Weighted vote across layers with explicit override rules.
                           Class engine can veto LLM verdict if evidence is strong.
                           Contradiction detector catches reasoning-vs-verdict mismatch.

Requires: ollama serve  (starts automatically after install)
Model:    phi3:mini OR llama3:8b (phi3:mini is default — fast; llama3:8b for higher accuracy)
"""

from __future__ import annotations

import ast
import hashlib
import json
import logging
import math
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Constants & Tuning
# ─────────────────────────────────────────────────────────────────────────────

_DEFAULT_MODEL       = "phi3:mini"
_FALLBACK_MODEL      = "llama3:8b"          # used if phi3:mini unavailable
_MIN_ML_CONFIDENCE   = 0.20                  # lowered: verify more findings
_MAX_FINDINGS        = 120
_FP_SUPPRESS_THRESHOLD = 0.80              # raised: require higher confidence before auto-suppressing
_PARALLEL_WORKERS    = 6
_AI_LEARN_THRESHOLD  = 0.80
_LLM_TIMEOUT_SEC     = 90

# Ensemble weights — base (rebalanced dynamically when GNN model is active)
_W_CLASS_ENGINE      = 0.40
_W_TAINT_TRACER      = 0.20
_W_GNN               = 0.15   # GNN TP classifier — active only when gnn_learned.pt has F1 >= 0.50
_W_LLM               = 0.25

# When class engine confidence ≥ this, it can VETO the LLM verdict
_CLASS_ENGINE_VETO_THRESHOLD = 0.85

# When taint tracer clears the finding (no user input reaches sink),
# override to FP unless class engine is very confident of TP
_TAINT_CLEAR_FP_THRESHOLD = 0.93           # harder to trigger: needs very high class confidence

# ─────────────────────────────────────────────────────────────────────────────
# Data Structures
# ─────────────────────────────────────────────────────────────────────────────

class Verdict(str, Enum):
    TRUE_POSITIVE  = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNCERTAIN      = "UNCERTAIN"


@dataclass
class Evidence:
    """A concrete piece of evidence supporting a verdict."""
    kind:        str    # "source", "sink", "mitigation", "context", "taint"
    description: str
    line:        str = ""
    weight:      float = 1.0


@dataclass
class ClassEngineResult:
    verdict:     Verdict
    confidence:  float
    evidence:    list[Evidence] = field(default_factory=list)
    mitigations: list[Evidence] = field(default_factory=list)
    taint_score: float = 0.5      # 0=no taint, 1=fully tainted path confirmed
    mit_score:   float = 0.5      # 0=no mitigation, 1=fully mitigated


@dataclass
class TaintResult:
    """Result of the syntactic taint tracer."""
    has_user_source:   bool = False    # found a user-controlled source
    reaches_sink:      bool = False    # source variable reaches sink
    is_sanitized:      bool = False    # sanitization between source and sink
    source_patterns:   list[str] = field(default_factory=list)
    sink_patterns:     list[str] = field(default_factory=list)
    sanitizer_patterns:list[str] = field(default_factory=list)
    tainted_vars:      set[str] = field(default_factory=set)
    confidence:        float = 0.5


@dataclass
class LLMResult:
    verdict:    Verdict
    confidence: float
    reasoning:  str
    sub_answers: dict = field(default_factory=dict)   # answers to 8 CoT questions


@dataclass
class EnsembleResult:
    verdict:            Verdict
    confidence:         float
    reasoning:          str
    class_result:       Optional[ClassEngineResult] = None
    taint_result:       Optional[TaintResult]       = None
    llm_result:         Optional[LLMResult]         = None
    verification_status:str = "UNVERIFIED"
    evidence_summary:   list[str] = field(default_factory=list)


# ─────────────────────────────────────────────────────────────────────────────
# Utility helpers
# ─────────────────────────────────────────────────────────────────────────────

def _norm(s: str) -> str:
    """Normalise a string for matching: lowercase, collapse whitespace."""
    return re.sub(r'\s+', ' ', (s or '').lower().strip())


def _lines(code: str) -> list[str]:
    return code.splitlines() if code else []


def _has_any(text: str, patterns: list[str]) -> list[str]:
    """Return list of patterns that match (case-insensitive substring)."""
    t = _norm(text)
    return [p for p in patterns if p.lower() in t]


def _has_any_regex(text: str, patterns: list[str]) -> list[str]:
    """Return patterns that match as regex (case-insensitive)."""
    return [p for p in patterns if re.search(p, text, re.IGNORECASE)]


def _extract_string_values(line: str) -> list[str]:
    """Extract string literal values from a line of code."""
    return re.findall(r'(?:"([^"]{2,})")|(?:\'([^\']{2,})\')|(?:`([^`]{2,})`)', line)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in freq.values())


def _is_lock_or_generated_file(file_path: str) -> bool:
    name = os.path.basename(file_path).lower()
    lock_names = {
        'package-lock.json', 'yarn.lock', 'npm-shrinkwrap.json',
        'pipfile.lock', 'poetry.lock', 'gemfile.lock', 'composer.lock',
        'cargo.lock', 'go.sum', 'pnpm-lock.yaml', 'packages.lock.json',
        'package.resolved', 'flake.lock',
    }
    if name in lock_names:
        return True
    for ext in ('.min.js', '.min.css', '.map', '.pyc', '.lock', '.min.jsx',
                '.bundle.js', '.chunk.js'):
        if name.endswith(ext):
            return True
    # dist/build/vendor directories
    for seg in ('/dist/', '/build/', '/vendor/', '/node_modules/', '/.venv/',
                '/site-packages/', '/__pycache__/', '/compiled/'):
        if seg in file_path.lower():
            return True
    return False


def _is_test_file(file_path: str) -> bool:
    name = os.path.basename(file_path).lower()
    return (
        name.startswith('test_') or
        name.endswith(('_test.py', '.test.js', '.test.ts', '.spec.js', '.spec.ts',
                        '_test.go', '_test.rb', 'test.java', 'spec.rb')) or
        any(seg in file_path.lower() for seg in [
            '/test/', '/tests/', '/spec/', '/specs/',
            '/__tests__/', '/mocks/', '/__mocks__/', '/fixtures/', '/mock/',
        ])
    )


def _is_example_file(file_path: str) -> bool:
    name = os.path.basename(file_path).lower()
    return (
        name.endswith(('.example', '.sample', '.template', '.tpl')) or
        name in {'.env.example', '.env.sample', '.env.template'} or
        any(seg in file_path.lower() for seg in ['/examples/', '/example/', '/demo/', '/samples/'])
    )


def _is_comment_line(line: str) -> bool:
    s = line.strip()
    return bool(
        s.startswith('#') and not s.startswith('#!') or
        s.startswith('//') or
        s.startswith('/*') or
        s.startswith('*') or
        s.startswith('"""') or
        s.startswith("'''") or
        s.startswith('<!--')
    )


def _is_integrity_hash_line(line: str) -> bool:
    return bool(
        re.search(r'(?:sha\d+|md5)-[A-Za-z0-9+/=]{20,}', line, re.IGNORECASE) or
        re.search(r'"[A-Za-z0-9+/=]{60,}"', line) or
        re.search(r'"(resolved|version|integrity|checksum)"\s*:', line)
    )


# ─────────────────────────────────────────────────────────────────────────────
# Layer 0 — Pre-screen (deterministic, no LLM)
# ─────────────────────────────────────────────────────────────────────────────

def prescreen(finding: dict) -> Optional[EnsembleResult]:
    """
    Return an EnsembleResult(FP) if the finding is obviously non-exploitable,
    or None if it should proceed to deeper analysis.

    FAST-PATH: High-confidence jinject AST findings with a taint chain skip
    ALL heuristic vetoes and go straight to TRUE_POSITIVE. AST + taint tracking
    is already ground truth — second-guessing it with heuristics causes FP noise.
    """
    file_path  = finding.get('file_path') or ''
    line_text  = finding.get('line_content') or finding.get('code_snippet') or ''
    vuln_type  = _norm(finding.get('type') or finding.get('vuln_type') or '')

    # ── FAST-PATH: High-confidence jinject findings bypass vetoes ────────────
    # High-confidence jinject findings (confidence >= 0.75) are fast-pathed as TRUE_POSITIVE.
    # This prevents heuristic vetoes from overriding highly accurate AST matches.
    _HIGH_RISK_VULN_TYPES = {
        'sql_injection', 'command_injection', 'code_injection', 'ssti',
        'insecure_deserialization', 'path_traversal', 'ssrf', 'xxe_injection',
        'ldap_injection', 'nosql_injection', 'open_redirect', 'header_injection',
    }
    if (
        finding.get('source') == 'jinject'
        and finding.get('confidence', 0) >= 0.75
        and any(k in vuln_type for k in _HIGH_RISK_VULN_TYPES)
    ):
        taint_desc = f" Taint path: {' → '.join(finding['taint_chain'][:3])}." if finding.get('taint_chain') else ""
        return EnsembleResult(
            verdict=Verdict.TRUE_POSITIVE,
            confidence=min(0.96, finding.get('confidence', 0.75) + 0.08),
            reasoning=(
                f"High-confidence jinject scanner match ({vuln_type}) with "
                f"confidence {finding.get('confidence', 0.75):.2f}.{taint_desc} "
                f"Bypassing heuristic vetoes."
            ),
            verification_status="PRESCREEN_FAST_PATH"
        )

    # ── 1. Non-executable files ──────────────────────────────────────────────
    if _is_lock_or_generated_file(file_path):
        return EnsembleResult(
            verdict=Verdict.FALSE_POSITIVE, confidence=0.97,
            reasoning="Lock/generated/minified file — no executable code to exploit.",
            verification_status="PRESCREEN"
        )

    # ── 2. Comment-only line (non-import) ────────────────────────────────────
    if _is_comment_line(line_text):
        return EnsembleResult(
            verdict=Verdict.FALSE_POSITIVE, confidence=0.93,
            reasoning="Finding is on a comment line — not executable.",
            verification_status="PRESCREEN"
        )

    # ── 3. Integrity hashes / base64 data ────────────────────────────────────
    if _is_integrity_hash_line(line_text):
        return EnsembleResult(
            verdict=Verdict.FALSE_POSITIVE, confidence=0.96,
            reasoning="Line is an integrity hash or base64 data value, not code.",
            verification_status="PRESCREEN"
        )

    # ── 4. Example / sample / template files ─────────────────────────────────
    if _is_example_file(file_path):
        return EnsembleResult(
            verdict=Verdict.FALSE_POSITIVE, confidence=0.88,
            reasoning="Example/sample/template file — not production code.",
            verification_status="PRESCREEN"
        )

    # ── 5. Env-var lookup for secret findings ────────────────────────────────
    secret_types = {'hardcoded', 'secret', 'api_key', 'credential', 'password', 'token', 'entropy'}
    if any(k in vuln_type for k in secret_types):
        env_patterns = [
            r'os\.environ', r'os\.getenv', r'environ\.get',
            r'process\.env\.', r'dotenv', r'config\.get\(',
            r'vault\.', r'ssm\.', r'secretsmanager', r'keyring\.',
            r'getenv\(', r'System\.getenv\(', r'\$_ENV\[', r'\$_SERVER\[',
            r'ENV\[', r'Rails\.application\.credentials',
        ]
        if _has_any_regex(line_text, env_patterns):
            return EnsembleResult(
                verdict=Verdict.FALSE_POSITIVE, confidence=0.94,
                reasoning="Secret is read from environment variable or secret manager — not hardcoded.",
                verification_status="PRESCREEN"
            )

        # Recognisable placeholder values
        vals = [v for triple in _extract_string_values(line_text) for v in triple if v]
        placeholder_words = {
            'changeme', 'change_me', 'placeholder', 'replace_me', 'replace-me',
            'your_password', 'your_key', 'your_token', 'your-token', 'your-key',
            'xxx', '***', '...', 'todo', 'fixme', 'insert_here',
            'example', 'sample', 'test', 'dummy', 'fake', 'mock', 'demo',
            '<api_key>', '<secret>', '<token>', '<password>', 'none', 'null',
            'undefined', 'empty', 'notset', 'not-set', 'n/a', 'na',
        }
        for v in vals:
            if v.lower().strip() in placeholder_words or len(v.strip()) < 4:
                return EnsembleResult(
                    verdict=Verdict.FALSE_POSITIVE, confidence=0.91,
                    reasoning=f"Value '{v[:40]}' is a recognisable placeholder — not a real secret.",
                    verification_status="PRESCREEN"
                )

    # ── 6. DEBUG=True in dev/local settings ──────────────────────────────────
    if 'debug' in vuln_type:
        fname = os.path.basename(file_path).lower()
        dev_words = ('dev', 'local', 'test', 'staging', 'sandbox', 'ci', 'debug', 'development')
        if any(w in fname for w in dev_words):
            return EnsembleResult(
                verdict=Verdict.FALSE_POSITIVE, confidence=0.89,
                reasoning=f"DEBUG enabled in a dev/staging settings file ('{fname}') — expected behaviour.",
                verification_status="PRESCREEN"
            )

    # ── 7. SSL verify=False — only dangerous in HTTP client calls ─────────────
    if 'ssl' in vuln_type or 'tls' in vuln_type or 'verify' in vuln_type:
        if 'verify=false' in _norm(line_text) or 'verify = false' in _norm(line_text):
            http_tokens = ['requests.', 'httpx.', '.get(', '.post(', '.put(',
                           'session.', 'urllib.request', 'urlopen(', 'aiohttp.',
                           'http.get(', 'axios.', 'fetch(']
            if not _has_any(line_text, http_tokens):
                return EnsembleResult(
                    verdict=Verdict.FALSE_POSITIVE, confidence=0.82,
                    reasoning="verify=False not in HTTP client context — SSL config, not a live request.",
                    verification_status="PRESCREEN"
                )

    # ── 8. eval/exec on string literal constants ──────────────────────────────
    if any(k in vuln_type for k in ('code_injection', 'command_injection')):
        if re.search(r'\b(?:eval|exec)\s*\(\s*["\'][^"\']*["\']\s*\)', line_text):
            return EnsembleResult(
                verdict=Verdict.FALSE_POSITIVE, confidence=0.80,
                reasoning="eval/exec called with a hardcoded string literal — no injection vector.",
                verification_status="PRESCREEN"
            )

    # ── 9. Logging / insufficient-logging FPs (biggest noise source) ─────────
    _LOG_TYPES = ('logging_fail', 'insufficient_log', 'missing_log', 'a09', 'log_fail')
    if any(k in vuln_type for k in _LOG_TYPES):
        # Rule A09-LOG-002 fires on any word 'login'/'authenticate' — kill it if
        # the line is just a function def, import, comment, or URL fragment.
        fp_log_signals = [
            r'^\s*def\s+', r'^\s*class\s+', r'^\s*#', r'^\s*//','@app.route',
            r'url\s*=', r'path\s*=', r'/login', r'/auth', r'=\s*["\']login',
            r'import\s+', r'from\s+\w+\s+import', r'\bdef\s+login\b',
            r'\bdef\s+authenticate\b', r'\bdef\s+authorize\b',
        ]
        if _has_any_regex(line_text, fp_log_signals):
            return EnsembleResult(
                verdict=Verdict.FALSE_POSITIVE, confidence=0.90,
                reasoning="Logging finding on a function/class definition, import, or route decorator — "
                          "not an actual missing-log call site.",
                verification_status="PRESCREEN"
            )
        # Also kill bare-except findings when the except block is in a test file or retry wrapper
        if 'a09-log-001' in (finding.get('rule_id') or '').lower():
            if any(k in file_path.lower() for k in ('test_', '_test', '/tests/', '/spec/')):
                return EnsembleResult(
                    verdict=Verdict.FALSE_POSITIVE, confidence=0.88,
                    reasoning="Bare except in test file — acceptable pattern for test harness code.",
                    verification_status="PRESCREEN"
                )

    # ── 10. Safe ORM patterns flagged as SQL Injection ────────────────────────
    if any(k in vuln_type for k in ('sql_injection', 'sqli')):
        safe_orm_patterns = [
            r'\.filter_by\s*\(',      # SQLAlchemy ORM
            r'\.filter\s*\(',         # Loosened filter
            r'\.get\s*\(',            # Loosened get
            r'\.exclude\s*\(',        # Django/SQLAlchemy exclude
            r'\.update\s*\(',         # Django/SQLAlchemy update
            r'\.annotate\s*\(',       # Django/SQLAlchemy annotate
            r'\.aggregate\s*\(',      # Django/SQLAlchemy aggregate
            r'\.order_by\s*\(',       # Django/SQLAlchemy order_by
            r'objects\.\w+\(',         # Django ORM
            r'Model\.objects\.',
            r'session\.query\s*\(',
            r'db\.session\.query',
            r'\.select_related\(',
            r'\.prefetch_related\(',
        ]
        if _has_any_regex(line_text, safe_orm_patterns):
            # Only FP if there's NO raw string concat/format alongside it
            dangerous = [r'\+\s*[a-zA-Z_]', r'%s', r'f["\'].*\{', r'\.format\s*\(']
            if not _has_any_regex(line_text, dangerous):
                return EnsembleResult(
                    verdict=Verdict.FALSE_POSITIVE, confidence=0.88,
                    reasoning="ORM query using parameterized safe method — "
                              "no raw string concatenation/formatting detected.",
                    verification_status="PRESCREEN"
                )

    # ── 11. HTTP response headers flagged as injection ────────────────────────
    if any(k in vuln_type for k in ('header_injection', 'http_response_split', 'xss')):
        safe_header_patterns = [
            r'response\s*\[\s*["\']Content-Type["\']',
            r'response\.headers\[',
            r'make_response\s*\(\s*["\']',
            r'jsonify\s*\(',
            r'Response\s*\(\s*["\']',
        ]
        if _has_any_regex(line_text, safe_header_patterns):
            if not _has_any_regex(line_text, [r'request\.', r'req\.', r'\+\s*[a-zA-Z_]']):
                return EnsembleResult(
                    verdict=Verdict.FALSE_POSITIVE, confidence=0.84,
                    reasoning="HTTP header set from a static/constant value — no user-controlled data in header.",
                    verification_status="PRESCREEN"
                )

    return None  # proceed to deeper analysis



# ─────────────────────────────────────────────────────────────────────────────
# Layer 1 — Class Engines (one per vulnerability category)
# ─────────────────────────────────────────────────────────────────────────────

# ── Source patterns — things that introduce user-controlled data ──────────────
_USER_SOURCES = [
    # Web frameworks (Python)
    r'request\.(args|form|json|data|files|values|cookies|headers|get_json)',
    r'request\[', r'req\.(body|query|params|headers|cookies)',
    # Django / Flask / FastAPI
    r'self\.request\.', r'kwargs\[', r'request\.POST\[', r'request\.GET\[',
    r'request\.data\[', r'request\.FILES\[',
    # Node / Express
    r'req\.body\.', r'req\.query\.', r'req\.params\.', r'req\.headers\.',
    # PHP
    r'\$_GET\[', r'\$_POST\[', r'\$_REQUEST\[', r'\$_COOKIE\[', r'\$_FILES\[',
    r'\$_SERVER\[',
    # Java
    r'getParameter\(', r'getHeader\(', r'getCookies\(', r'getInputStream\(',
    r'request\.getAttribute\(', r'servletRequest\.',
    # Spring
    r'@RequestParam', r'@PathVariable', r'@RequestBody', r'@RequestHeader',
    # Ruby/Rails
    r'params\[', r'request\.params', r'params\[:',
    # Go
    r'r\.FormValue\(', r'r\.URL\.Query\(', r'r\.Header\.Get\(',
    # Generic
    r'user_input', r'user_data', r'user_provided', r'input\s*=',
    r'stdin\.read', r'sys\.argv\[', r'os\.args\[',
    # CLI / env (can be user-controlled in some contexts)
    r'argv\[', r'input\(',
    # File uploads
    r'request\.files', r'UploadedFile', r'multipart',
    # WebSocket
    r'websocket\.recv\(', r'ws\.message', r'socket\.on\(',
    # GraphQL
    r'info\.context\.request', r'resolve\(', r'graphql_input',
]

# ── Sanitizer / mitigation patterns (generic across classes) ─────────────────
_GENERIC_SANITIZERS = [
    r'escape\(', r'sanitize\(', r'clean\(', r'purify\(', r'strip\(',
    r'htmlspecialchars\(', r'htmlentities\(', r'html\.escape\(',
    r'markupsafe\.escape', r'bleach\.clean\(', r'dompurify\.sanitize\(',
    r'encode\(', r'quote\(', r'urlencode\(',
    r'parameterize\(', r'parameterized', r'prepared_statement',
    r'\.prepare\(', r'stmt\.set', r'bindParam\(', r'bindValue\(',
    r'validators\.', r'validate\(', r'is_valid\(', r'clean_data\(',
    r'werkzeug\.utils\.secure_filename', r'secure_filename\(',
    r'shlex\.quote\(', r'shlex\.split\(',
    r're\.escape\(', r'regex_escape\(',
    r'jwt\.decode\(', r'hmac\.compare_digest\(',
    r'secrets\.compare_digest\(',
    r'bcrypt\.', r'argon2\.', r'pbkdf2\(', r'hashpw\(',
]


def _detect_user_sources(code: str) -> list[str]:
    """Return list of matched user-source patterns in the code."""
    found = []
    for pat in _USER_SOURCES:
        if re.search(pat, code, re.IGNORECASE):
            found.append(pat)
    return found


def _detect_sanitizers(code: str, extra: list[str] = None) -> list[str]:
    """Return matched sanitizer patterns."""
    patterns = _GENERIC_SANITIZERS + (extra or [])
    found = []
    for pat in patterns:
        if re.search(pat, code, re.IGNORECASE):
            found.append(pat)
    return found


# ─────────────────────────────────────────────────────────────────────────────
# Individual Class Engines
# ─────────────────────────────────────────────────────────────────────────────

def _engine_sqli(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """SQL Injection class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    # ── Sinks ────────────────────────────────────────────────────────────────
    sinks = [
        (r'\.execute\s*\(', "Direct .execute() call"),
        (r'\.raw\s*\(', "Django raw() query"),
        (r'cursor\.(execute|callproc)\s*\(', "Cursor execute/callproc"),
        (r'db\.query\s*\(', "db.query()"),
        (r'connection\.query\s*\(', "connection.query()"),
        (r'sequelize\.query\s*\(', "Sequelize raw query"),
        (r'knex\.raw\s*\(', "Knex raw()"),
        (r'session\.execute\s*\(', "SQLAlchemy session.execute()"),
        (r'text\s*\(', "SQLAlchemy text()"),
        (r'engine\.execute\s*\(', "SQLAlchemy engine.execute()"),
        (r'\.query\s*\(.*["\'].*SELECT', "Direct SELECT query string"),
        (r'PreparedStatement.*execute', "Java PreparedStatement execute"),
        (r'Statement.*execute(?:Query|Update)', "Java Statement.execute"),
        (r'mysqli_query\s*\(', "PHP mysqli_query"),
        (r'pg_query\s*\(', "PHP pg_query"),
    ]
    sink_found = False
    for pat, desc in sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=2.0))
            sink_found = True

    # ── String construction patterns (source → sink bridge) ──────────────────
    concat_patterns = [
        (r'["\'].*\+\s*\w', "String concatenation into query"),
        (r'f["\'].*\{', "f-string interpolation into query"),
        (r'%s.*%\s*\(', "%-format into query"),
        (r'\.format\s*\(', ".format() into query"),
        (r'string\.join.*SELECT', "String join in SQL context"),
        (r'\+\s*(?:str\s*\()?\s*(?:request|req|param|user|id|name)', "Variable concatenated into query"),
        (r'\"\"\".*SELECT.*\{', "Multiline f-string SQL"),
    ]
    concat_found = False
    for pat, desc in concat_patterns:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("source", desc, weight=1.5))
            concat_found = True

    # ── Mitigations ───────────────────────────────────────────────────────────
    safe_patterns = [
        (r'%s.*\[.*\]', "Parameterised query with tuple/list"),
        (r'\?\s*,', "? placeholder (JDBC/SQLite style)"),
        (r':param\b', "Named :param placeholder"),
        (r'bindParam\s*\(', "bindParam()"),
        (r'bindValue\s*\(', "bindValue()"),
        (r'prepared_statement', "Prepared statement"),
        (r'\.objects\.filter\s*\(', "Django ORM filter (safe)"),
        (r'\.objects\.get\s*\(', "Django ORM get (safe)"),
        (r'\.objects\.all\s*\(', "Django ORM all (safe)"),
        (r'sqlalchemy.*orm', "SQLAlchemy ORM"),
        (r'session\.query\s*\(\s*\w+\s*\)', "SQLAlchemy session.query(Model)"),
        (r'ActiveRecord::', "Rails ActiveRecord ORM"),
        (r'\.where\s*\(["\'].*\?', "Rails .where with ? placeholder"),
        (r'pg\.escape\(', "pg.escape()"),
        (r'mysql\.escape\(', "mysql.escape()"),
        (r'sqlize\(', "SQL escape helper"),
    ]
    for pat, desc in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=2.0))

    # ── Framework ORM detection in file path ──────────────────────────────────
    if 'django' in file_path.lower():
        mit.append(Evidence("context", "Django ORM auto-parameterises queries", weight=1.5))
    if 'rails' in file_path.lower() or 'activerecord' in file_path.lower():
        mit.append(Evidence("context", "Rails ActiveRecord used", weight=1.5))

    # ── Verdict ───────────────────────────────────────────────────────────────
    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User-controlled source: {sources[0]}", weight=2.0))

    taint = 0.1
    mit_score = 0.1
    if sink_found:
        taint += 0.4
    if concat_found:
        taint += 0.35
    if sources:
        taint += 0.15
    taint = min(1.0, taint)

    if mit:
        mit_score = min(1.0, 0.3 + len(mit) * 0.2)

    if taint >= 0.7 and mit_score < 0.5:
        v, c = Verdict.TRUE_POSITIVE, min(0.90, 0.50 + taint * 0.40)
    elif mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.88, 0.45 + mit_score * 0.40)
    elif taint >= 0.4 and not mit:
        v, c = Verdict.TRUE_POSITIVE, 0.62
    elif not sink_found:
        v, c = Verdict.FALSE_POSITIVE, 0.70
    else:
        v, c = Verdict.UNCERTAIN, 0.45

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_xss(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Cross-Site Scripting class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    # ── DOM / template sinks ─────────────────────────────────────────────────
    dom_sinks = [
        (r'innerHTML\s*=', "innerHTML assignment"),
        (r'outerHTML\s*=', "outerHTML assignment"),
        (r'document\.write\s*\(', "document.write()"),
        (r'document\.writeln\s*\(', "document.writeln()"),
        (r'\.insertAdjacentHTML\s*\(', "insertAdjacentHTML()"),
        (r'dangerouslySetInnerHTML', "React dangerouslySetInnerHTML"),
        (r'v-html\s*=', "Vue v-html directive"),
        (r'\$\s*\(\s*["\'].*["\'].*\)\.html\s*\(', "jQuery .html()"),
        (r'\.html\s*\(\s*[^"\']+\)', "jQuery .html(variable)"),
        (r'eval\s*\(', "eval() with dynamic content"),
        (r'setTimeout\s*\(\s*[^"\',]+,', "setTimeout(string, …)"),
        (r'setInterval\s*\(\s*[^"\',]+,', "setInterval(string, …)"),
        (r'location\.href\s*=', "location.href assignment"),
        (r'location\.replace\s*\(', "location.replace()"),
        (r'location\.assign\s*\(', "location.assign()"),
        # Server-side template
        (r'render_template_string\s*\(', "Flask render_template_string (SSTI risk)"),
        (r'Markup\s*\(', "Flask Markup() — bypasses Jinja2 autoescape"),
        (r'\|safe\b', "Jinja2 |safe filter — suppresses escaping"),
        (r'raw\s+', "Django/Twig raw tag"),
        (r'<%=\s*(?!h\s)', "ERB/EJS unescaped output"),
        (r'\{\{\s*\w+\s*\}\}\s*\|', "Template with unsafe filter"),
    ]
    sink_found = False
    for pat, desc in dom_sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=2.0))
            sink_found = True

    # ── Safe output methods ───────────────────────────────────────────────────
    safe_patterns = [
        (r'textContent\s*=', "textContent (safe, no HTML parsing)"),
        (r'createTextNode\s*\(', "createTextNode (safe)"),
        (r'\.text\s*\(\s*\w', "jQuery .text() (safe)"),
        (r'html\.escape\s*\(', "Python html.escape()"),
        (r'markupsafe\.escape', "Markupsafe.escape()"),
        (r'bleach\.clean\s*\(', "bleach.clean()"),
        (r'DOMPurify\.sanitize\s*\(', "DOMPurify.sanitize()"),
        (r'xss\s*\(', "XSS sanitizer library"),
        (r'sanitizeHtml\s*\(', "sanitize-html library"),
        (r'Content-Security-Policy', "CSP header present"),
        (r'autoescape\s*=\s*True', "Jinja2 autoescape=True"),
        (r'{%\s*autoescape\s+on', "Template autoescape on"),
        (r'httponly\s*=\s*true', "HttpOnly cookie flag"),
        (r'samesite\s*=\s*(?:strict|lax)', "SameSite cookie flag"),
    ]
    # React JSX auto-escapes
    if file_path.endswith(('.jsx', '.tsx')):
        mit.append(Evidence("context",
                             "React JSX auto-escapes all {} interpolations unless dangerouslySetInnerHTML",
                             weight=2.0))
    # Angular
    if file_path.endswith(('.ts', '.html')) and 'angular' in file_path.lower():
        mit.append(Evidence("context", "Angular auto-sanitises template output", weight=1.5))

    for pat, desc in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=1.8))

    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User-controlled source: {sources[0]}", weight=1.5))

    taint = 0.1
    mit_score = 0.1
    if sink_found:
        taint += 0.45
    if sources:
        taint += 0.25
    taint = min(1.0, taint)

    if mit:
        mit_score = min(1.0, 0.2 + len(mit) * 0.25)

    # React without dangerouslySetInnerHTML → almost always FP
    if file_path.endswith(('.jsx', '.tsx')) and not re.search(r'dangerouslySetInnerHTML', code):
        return ClassEngineResult(
            verdict=Verdict.FALSE_POSITIVE, confidence=0.88,
            evidence=ev, mitigations=mit, taint_score=taint, mit_score=0.9
        )

    if taint >= 0.65 and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.88, 0.50 + taint * 0.38)
    elif mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.86, 0.45 + mit_score * 0.38)
    elif not sink_found:
        v, c = Verdict.FALSE_POSITIVE, 0.72
    else:
        v, c = Verdict.UNCERTAIN, 0.45

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_cmdi(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Command Injection class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    # ── Dangerous sinks ───────────────────────────────────────────────────────
    danger_sinks = [
        (r'os\.system\s*\(', "os.system()"),
        (r'os\.popen\s*\(', "os.popen()"),
        (r'subprocess\.call\s*\(.*shell\s*=\s*True', "subprocess.call(shell=True)"),
        (r'subprocess\.run\s*\(.*shell\s*=\s*True', "subprocess.run(shell=True)"),
        (r'subprocess\.Popen\s*\(.*shell\s*=\s*True', "subprocess.Popen(shell=True)"),
        (r'subprocess\.check_output\s*\(.*shell\s*=\s*True', "subprocess.check_output(shell=True)"),
        (r'commands\.getoutput\s*\(', "commands.getoutput()"),
        (r'exec\s*\((?!(?:["\']|b["\']))', "exec() with dynamic content"),
        (r'eval\s*\((?!["\'])', "eval() with dynamic content"),
        # Node.js
        (r'child_process\.exec\s*\(', "Node child_process.exec()"),
        (r'child_process\.execSync\s*\(', "Node child_process.execSync()"),
        (r'child_process\.spawn\s*\(.*shell\s*:\s*true', "spawn(shell:true)"),
        (r'require\s*\(["\']child_process["\'].*exec\s*\(', "child_process.exec"),
        # Ruby
        (r'`[^`]*#\{', "Ruby backtick with interpolation"),
        (r'system\s*\(.*#\{', "Ruby system() with interpolation"),
        (r'exec\s*\(.*#\{', "Ruby exec() with interpolation"),
        (r'IO\.popen\s*\(.*#\{', "Ruby IO.popen with interpolation"),
        # PHP
        (r'shell_exec\s*\(', "PHP shell_exec()"),
        (r'passthru\s*\(', "PHP passthru()"),
        (r'system\s*\(\s*\$_', "PHP system() with superglobal"),
        (r'exec\s*\(\s*\$_', "PHP exec() with superglobal"),
        (r'proc_open\s*\(', "PHP proc_open()"),
        # Java
        (r'Runtime\.getRuntime\(\)\.exec\s*\(', "Java Runtime.exec()"),
        (r'ProcessBuilder\s*\(', "Java ProcessBuilder"),
    ]
    sink_found = False
    for pat, desc in danger_sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=2.5))
            sink_found = True

    # ── Safe patterns ─────────────────────────────────────────────────────────
    safe_patterns = [
        (r'subprocess\.(run|call|Popen|check_output)\s*\(\s*\[', "subprocess with list (no shell=True)"),
        (r'shlex\.quote\s*\(', "shlex.quote() sanitization"),
        (r'shlex\.split\s*\(', "shlex.split() (safer parsing)"),
        (r'pipes\.quote\s*\(', "pipes.quote()"),
        (r'shell\s*=\s*False', "shell=False explicitly set"),
        (r'subprocess\.run\s*\(\s*\[', "subprocess.run with list args"),
        # Constant-only eval/exec
    ]
    for pat, desc in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=2.0))

    # eval/exec on a STRING LITERAL is much less dangerous
    if re.search(r'\b(?:eval|exec)\s*\(\s*["\'][^"\']*["\']\s*\)', code):
        mit.append(Evidence("mitigation", "eval/exec called with static string literal", weight=1.5))

    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User-controlled source: {sources[0]}", weight=2.0))

    taint = 0.05
    mit_score = 0.05
    if sink_found:
        taint += 0.50
    if sources:
        taint += 0.30
    if re.search(r'f["\']|\.format\s*\(|%\s*\w|\+\s*\w', code):
        taint += 0.15   # string interpolation into command
    taint = min(1.0, taint)

    if mit:
        mit_score = min(1.0, 0.2 + len(mit) * 0.25)

    if not sink_found:
        return ClassEngineResult(
            verdict=Verdict.FALSE_POSITIVE, confidence=0.75,
            evidence=ev, mitigations=mit, taint_score=taint, mit_score=mit_score
        )

    if taint >= 0.7 and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.92, 0.50 + taint * 0.40)
    elif mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.85, 0.45 + mit_score * 0.38)
    else:
        v, c = Verdict.UNCERTAIN, 0.50

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_ssrf(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Server-Side Request Forgery class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    http_sinks = [
        (r'requests\.(get|post|put|delete|patch|head|request)\s*\(', "requests.*()"),
        (r'urllib\.request\.(urlopen|urlretrieve)\s*\(', "urllib.request"),
        (r'urlopen\s*\(', "urlopen()"),
        (r'httpx\.(get|post|put|delete|request|AsyncClient)', "httpx client"),
        (r'aiohttp\.ClientSession', "aiohttp.ClientSession"),
        (r'fetch\s*\(', "JS fetch()"),
        (r'axios\.(get|post|put|delete|request)\s*\(', "axios request"),
        (r'http\.(get|request)\s*\(', "Node http.get/request"),
        (r'got\s*\(', "got() HTTP library"),
        (r'node-fetch', "node-fetch"),
        (r'HttpClient\.(get|post|put|delete)\s*\(', "HttpClient (Java/Angular)"),
        (r'OkHttpClient', "OkHttpClient"),
        (r'curl_exec\s*\(', "PHP curl_exec"),
        (r'file_get_contents\s*\(\s*\$', "PHP file_get_contents with variable"),
    ]
    sink_found = False
    for pat, desc in http_sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=1.5))
            sink_found = True

    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User-controlled URL source: {sources[0]}", weight=2.0))

    # Hardcoded URL detection (FP signal)
    hardcoded_url = bool(re.search(
        r'["\']https?://(localhost|127\.0\.0\.1|::1|0\.0\.0\.0|internal\.|private\.|api\.example)',
        code, re.IGNORECASE
    ))
    full_hardcoded = bool(re.search(r'["\']https?://[a-z0-9\-\.]+\.[a-z]{2,}/[^"\']*["\']', code, re.IGNORECASE))

    if hardcoded_url:
        mit.append(Evidence("mitigation", "URL is hardcoded to localhost/internal — not user-controlled", weight=2.5))
    elif full_hardcoded and not sources:
        mit.append(Evidence("mitigation", "URL appears to be a hardcoded constant", weight=2.0))

    # Allowlist / validation
    allow_patterns = [
        (r'allowlist|whitelist|allowedurls|allowed_hosts|valid_hosts', "URL allowlist check"),
        (r'urlparse\s*\(.*netloc', "URL parsed and netloc checked"),
        (r're\.match\s*\(.*http', "URL validated with regex"),
        (r'validators\.url\s*\(', "URL validator library"),
        (r'is_safe_url\s*\(', "is_safe_url() (Django)"),
        (r'validate_host\s*\(', "validate_host()"),
    ]
    for pat, desc in allow_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=2.0))

    taint = 0.1
    mit_score = 0.1
    if sink_found:
        taint += 0.35
    if sources:
        taint += 0.40
    if hardcoded_url or full_hardcoded:
        taint = max(0.0, taint - 0.35)
    taint = min(1.0, taint)

    if mit:
        mit_score = min(1.0, 0.2 + len(mit) * 0.22)

    if not sink_found:
        v, c = Verdict.FALSE_POSITIVE, 0.72
    elif taint >= 0.6 and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.87, 0.50 + taint * 0.35)
    elif mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.85, 0.45 + mit_score * 0.38)
    else:
        v, c = Verdict.UNCERTAIN, 0.48

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_path_traversal(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Path Traversal / LFI class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    file_sinks = [
        (r'open\s*\(', "open()"),
        (r'os\.path\.join\s*\(', "os.path.join()"),
        (r'os\.open\s*\(', "os.open()"),
        (r'pathlib\.Path\s*\(', "pathlib.Path()"),
        (r'readFile\s*\(', "readFile()"),
        (r'fs\.open\s*\(', "fs.open()"),
        (r'fs\.readFileSync\s*\(', "fs.readFileSync()"),
        (r'file_get_contents\s*\(', "file_get_contents()"),
        (r'include\s*\(', "PHP include()"),
        (r'require\s*\(\s*\$', "PHP require with variable"),
        (r'FileInputStream\s*\(', "Java FileInputStream"),
        (r'new\s+File\s*\(', "Java new File()"),
        (r'Files\.readAllBytes\s*\(', "Java Files.readAllBytes"),
        (r'send_file\s*\(', "send_file()"),
        (r'send_from_directory\s*\(', "send_from_directory()"),
        (r'FileResponse\s*\(', "FileResponse()"),
        (r'StaticFiles\s*\(', "StaticFiles()"),
    ]
    sink_found = False
    for pat, desc in file_sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=1.5))
            sink_found = True

    safe_patterns = [
        (r'os\.path\.basename\s*\(', "os.path.basename() strips directory"),
        (r'os\.path\.realpath\s*\(', "os.path.realpath() resolves traversal"),
        (r'os\.path\.abspath\s*\(', "os.path.abspath() resolves traversal"),
        (r'secure_filename\s*\(', "werkzeug secure_filename()"),
        (r'Path\s*\(.*\)\.resolve\s*\(', "Path.resolve()"),
        (r'\.resolve\s*\(\)', ".resolve() called"),
        (r'startswith\s*\(.*base', "Prefix check against base path"),
        (r're\.match\s*\(["\'][a-z0-9_\-\.]+["\']', "Filename validated with regex"),
        (r'whitelist|allowlist|allowed_extensions|allowed_files', "Filename allowlist check"),
        (r'send_from_directory\s*\(', "Flask send_from_directory (validates path)"),
    ]
    for pat, desc in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=1.8))

    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User-controlled path source: {sources[0]}", weight=2.0))

    taint = 0.1
    mit_score = 0.1
    if sink_found:
        taint += 0.35
    if sources:
        taint += 0.40
    taint = min(1.0, taint)

    if mit:
        mit_score = min(1.0, 0.2 + len(mit) * 0.25)

    if not sink_found:
        v, c = Verdict.FALSE_POSITIVE, 0.70
    elif taint >= 0.65 and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.88, 0.50 + taint * 0.38)
    elif mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.85, 0.45 + mit_score * 0.38)
    else:
        v, c = Verdict.UNCERTAIN, 0.50

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_hardcoded_secret(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Hardcoded Secret / High-Entropy String class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    # ── Vendor-specific patterns (very high precision) ────────────────────────
    vendor_patterns = [
        (r'AKIA[0-9A-Z]{16}',                            "AWS Access Key ID"),
        (r'(A3T[A-Z0-9]|AGPA|AIDA|AROA|ASCA|ASIA)[A-Z0-9]{16}', "AWS IAM credential"),
        (r'ghp_[A-Za-z0-9]{36}',                          "GitHub Personal Access Token"),
        (r'ghs_[A-Za-z0-9]{36}',                          "GitHub App Secret"),
        (r'github_pat_[A-Za-z0-9_]{82}',                  "GitHub Fine-grained PAT"),
        (r'sk_live_[A-Za-z0-9]{24,}',                     "Stripe Live Secret Key"),
        (r'rk_live_[A-Za-z0-9]{24,}',                     "Stripe Restricted Key"),
        (r'AIza[0-9A-Za-z\-_]{35}',                       "Google API Key"),
        (r'ya29\.[0-9A-Za-z\-_]+',                        "Google OAuth Access Token"),
        (r'eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+', "JWT token"),
        (r'xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[A-Za-z0-9]{24,}', "Slack Token"),
        (r'-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----', "Private key material"),
        (r'-----BEGIN CERTIFICATE-----',                   "X.509 certificate"),
        (r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}', "SendGrid API Key"),
        (r'AC[a-f0-9]{32}',                                "Twilio Account SID"),
        (r'SK[a-f0-9]{32}',                                "Twilio Auth Token"),
        (r'npm_[A-Za-z0-9]{36}',                           "NPM Access Token"),
        (r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com', "Google OAuth Client ID"),
        (r'[A-Za-z0-9]{40}(?=["\'`\s])',                   "40-char hex — likely API key or secret"),
    ]
    vendor_match = False
    for pat, desc in vendor_patterns:
        if re.search(pat, code):
            ev.append(Evidence("source", f"Vendor pattern matched: {desc}", weight=3.0))
            vendor_match = True
            break   # one match is sufficient

    # ── High-entropy string analysis ──────────────────────────────────────────
    vals = [v for triple in _extract_string_values(line) for v in triple if v]
    best_entropy = 0.0
    best_val     = ""
    for v in vals:
        e = _shannon_entropy(v)
        if e > best_entropy and len(v) >= 12:
            best_entropy = e
            best_val     = v

    high_entropy = best_entropy >= 3.5 and len(best_val) >= 16
    mod_entropy  = best_entropy >= 2.8 and len(best_val) >= 12
    if high_entropy:
        ev.append(Evidence("source",
                            f"High-entropy string (entropy={best_entropy:.2f}, len={len(best_val)}): '{best_val[:30]}…'",
                            weight=2.0))
    elif mod_entropy:
        ev.append(Evidence("source",
                            f"Moderate-entropy string (entropy={best_entropy:.2f}, len={len(best_val)})",
                            weight=1.2))

    # ── Context (variable name suggests secret) ────────────────────────────────
    secret_var_names = re.search(
        r'\b(api_key|apikey|secret|password|passwd|pwd|token|auth_token|access_token|'
        r'refresh_token|private_key|client_secret|credentials?|passphrase|'
        r'encryption_key|signing_key|jwt_secret|db_password|database_password|'
        r'smtp_password|oauth_secret|bearer_token|bearer|pat|personal_access)\s*=',
        code, re.IGNORECASE
    )
    if secret_var_names:
        ev.append(Evidence("context",
                            f"Variable name '{secret_var_names.group(1)}' strongly suggests a secret",
                            weight=1.5))

    # ── Mitigations ────────────────────────────────────────────────────────────
    env_patterns = [
        (r'os\.environ', "os.environ lookup"),
        (r'os\.getenv\s*\(', "os.getenv()"),
        (r'process\.env\.', "process.env"),
        (r'dotenv', "dotenv library"),
        (r'config\.get\s*\(', "config.get()"),
        (r'vault\.', "HashiCorp Vault"),
        (r'ssm\.', "AWS SSM Parameter Store"),
        (r'secretsmanager', "AWS Secrets Manager"),
        (r'keyring\.', "Python keyring"),
        (r'getenv\s*\(', "getenv()"),
        (r'System\.getenv\s*\(', "Java System.getenv()"),
        (r'ENV\[', "Ruby ENV[]"),
        (r'Rails\.application\.credentials', "Rails credentials"),
        (r'Settings\.\w+', "Settings object (likely env-backed)"),
        (r'django\.conf\.settings', "Django settings"),
    ]
    for pat, desc in env_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=3.0))

    # Placeholder detection
    placeholder_re = re.compile(
        r'["\']('
        r'changeme|change_me|placeholder|replace_me|replace-me|'
        r'your_password|your_key|your_token|your-token|your-key|'
        r'xxx+|\*{3,}|\.{3,}|todo|fixme|insert_here|'
        r'example|sample|test|dummy|fake|mock|demo|'
        r'<[a-z_]+>|none|null|undefined|empty|notset|not.set|n/?a'
        r')["\']',
        re.IGNORECASE
    )
    if placeholder_re.search(code):
        mit.append(Evidence("mitigation", "Placeholder / example value detected", weight=3.0))

    # ── Compute verdict ────────────────────────────────────────────────────────
    taint = 0.05
    mit_score = 0.05

    if vendor_match:
        taint += 0.70
    if high_entropy:
        taint += 0.40
    elif mod_entropy:
        taint += 0.20
    if secret_var_names:
        taint += 0.20
    taint = min(1.0, taint)

    if mit:
        mit_score = min(1.0, 0.3 + len(mit) * 0.30)

    if mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.92, 0.45 + mit_score * 0.45)
    elif vendor_match and mit_score < 0.3:
        v, c = Verdict.TRUE_POSITIVE, min(0.95, 0.65 + taint * 0.30)
    elif taint >= 0.65 and mit_score < 0.3:
        v, c = Verdict.TRUE_POSITIVE, min(0.87, 0.50 + taint * 0.35)
    elif taint < 0.3:
        v, c = Verdict.FALSE_POSITIVE, 0.65
    else:
        v, c = Verdict.UNCERTAIN, 0.50

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_weak_crypto(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Weak Cryptography class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    weak_algos = [
        (r'\bmd5\b', "MD5"),
        (r'\bsha1\b|\bsha-1\b', "SHA-1"),
        (r'\bdes\b|\b3des\b|\btriple.?des\b', "DES/3DES"),
        (r'\brc2\b|\brc4\b', "RC2/RC4"),
        (r'\bmd4\b|\bmd2\b', "MD4/MD2"),
        (r'\bblowfish\b', "Blowfish (legacy)"),
        (r'\becb\s*mode\b|\bECB\b', "ECB mode (insecure)"),
        (r'AES-128\b', "AES-128 (acceptable but weak relative to AES-256)"),
        (r'\bRSA\b.*\b(?:512|1024)\b|\b(?:512|1024)\s*bit.*\bRSA\b', "RSA < 2048-bit"),
    ]
    algo_found = []
    for pat, algo in weak_algos:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", f"Weak algorithm: {algo}", weight=1.5))
            algo_found.append(algo)

    # ── Security-critical usage ────────────────────────────────────────────────
    security_ops = [
        (r'password|passwd|pwd|auth', "Password hashing context"),
        (r'hmac|sign|verify|token|jwt', "Cryptographic signing context"),
        (r'encrypt|decrypt|cipher', "Encryption/decryption context"),
        (r'key_deriv|kdf|pbkdf|scrypt|bcrypt', "Key derivation context"),
        (r'random.*secret|secret.*random', "Random secret generation"),
    ]
    sec_critical = False
    for pat, desc in security_ops:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("context", f"Security-critical use: {desc}", weight=1.8))
            sec_critical = True

    # ── Non-security uses (FP signals) ────────────────────────────────────────
    nonsec_patterns = [
        (r'checksum|etag|cache|fingerprint|content.?hash|file.?hash', "Non-security checksum/cache"),
        (r'git.?hash|commit.?hash|content.?id|dedup|deduplicate', "Git/deduplication hash"),
        (r'integrity.?check|data.?integrity', "Data integrity check (not auth)"),
        (r'#\s*nosec|#\s*noqa', "Suppressed by nosec/noqa comment"),
    ]
    nonsec_found = False
    for pat, desc in nonsec_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", f"Non-security use: {desc}", weight=2.0))
            nonsec_found = True

    taint = 0.1
    mit_score = 0.1

    if algo_found:
        taint += 0.40
    if sec_critical:
        taint += 0.40
    taint = min(1.0, taint)

    if nonsec_found:
        mit_score = 0.70

    if not algo_found:
        v, c = Verdict.FALSE_POSITIVE, 0.72
    elif taint >= 0.7 and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.87, 0.50 + taint * 0.35)
    elif mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.86, 0.45 + mit_score * 0.38)
    elif algo_found and not sec_critical:
        v, c = Verdict.UNCERTAIN, 0.48
    else:
        v, c = Verdict.UNCERTAIN, 0.52

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_deserialization(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Insecure Deserialization class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    unsafe_sinks = [
        (r'pickle\.loads?\s*\(', "pickle.load(s) — arbitrary code execution risk"),
        (r'pickle\.Unpickler\s*\(', "pickle.Unpickler"),
        (r'marshal\.loads?\s*\(', "marshal.load(s)"),
        (r'yaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)', "yaml.load() without SafeLoader"),
        (r'yaml\.unsafe_load\s*\(', "yaml.unsafe_load()"),
        (r'shelve\.open\s*\(', "shelve.open()"),
        (r'jsonpickle\.decode\s*\(', "jsonpickle.decode()"),
        (r'eval\s*\(.*base64\.b64decode', "eval(base64.decode) pattern"),
        (r'unserialize\s*\(', "PHP unserialize()"),
        (r'ObjectInputStream\s*\(', "Java ObjectInputStream"),
        (r'readObject\s*\(\s*\)', "Java readObject()"),
        (r'XmlSerializer\s*\.Deserialize\s*\(', "C# XmlSerializer.Deserialize"),
        (r'BinaryFormatter\s*\(\s*\)\.Deserialize', "C# BinaryFormatter.Deserialize"),
        (r'JavaScriptSerializer\s*\(\s*\)\.Deserialize', "C# JavaScriptSerializer.Deserialize"),
        (r'fromstring\s*\(.*["\']xml', "Python xml fromstring (XXE risk)"),
    ]
    sink_found = False
    for pat, desc in unsafe_sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=3.0))
            sink_found = True

    safe_patterns = [
        (r'yaml\.safe_load\s*\(', "yaml.safe_load() — safe"),
        (r'yaml\.SafeLoader', "yaml.SafeLoader — safe"),
        (r'json\.loads?\s*\(', "json.loads() — safe"),
        (r'orjson\.loads\s*\(', "orjson.loads() — safe"),
        (r'msgpack\.unpackb\s*\(.*raw\s*=\s*False', "msgpack with raw=False"),
    ]
    for pat, desc in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=2.5))

    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User-controlled data source: {sources[0]}", weight=2.0))

    taint = 0.1
    mit_score = 0.1
    if sink_found:
        taint += 0.55
    if sources:
        taint += 0.30
    taint = min(1.0, taint)

    if mit:
        mit_score = min(1.0, 0.3 + len(mit) * 0.35)

    if not sink_found:
        v, c = Verdict.FALSE_POSITIVE, 0.75
    elif mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.88, 0.45 + mit_score * 0.40)
    elif taint >= 0.6:
        v, c = Verdict.TRUE_POSITIVE, min(0.91, 0.55 + taint * 0.35)
    else:
        v, c = Verdict.UNCERTAIN, 0.52

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_xxe(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """XML External Entity (XXE) class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    xxe_sinks = [
        (r'etree\.parse\s*\(', "lxml etree.parse()"),
        (r'etree\.fromstring\s*\(', "lxml etree.fromstring()"),
        (r'minidom\.parse\s*\(', "xml.dom.minidom.parse()"),
        (r'sax\.parse\s*\(', "xml.sax.parse()"),
        (r'pulldom\.parse\s*\(', "xml.dom.pulldom.parse()"),
        (r'DocumentBuilderFactory', "Java DocumentBuilderFactory"),
        (r'SAXParserFactory', "Java SAXParserFactory"),
        (r'XMLInputFactory', "Java XMLInputFactory"),
        (r'XmlDocument\.Load', "C# XmlDocument.Load"),
        (r'XDocument\.Load', "C# XDocument.Load"),
        (r'simplexml_load\w*\s*\(', "PHP simplexml_load"),
        (r'DOMDocument\s*->', "PHP DOMDocument"),
        (r'libxml_disable_entity_loader\s*\(\s*false', "PHP libxml_disable_entity_loader(false)"),
    ]
    sink_found = False
    for pat, desc in xxe_sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=2.0))
            sink_found = True

    safe_patterns = [
        (r'defusedxml', "defusedxml library (safe XML parsing)"),
        (r'resolve_entities\s*=\s*False', "resolve_entities=False"),
        (r'FEATURE_EXTERNAL_GENERAL_ENTITIES.*false', "External entities disabled"),
        (r'libxml_disable_entity_loader\s*\(\s*true', "PHP libxml_disable_entity_loader(true)"),
        (r'XMLConstants\.FEATURE_SECURE_PROCESSING', "Java XMLConstants.FEATURE_SECURE_PROCESSING"),
        (r'setFeature.*FEATURE_SECURE_PROCESSING.*true', "Secure processing feature"),
    ]
    for pat, desc in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=2.5))

    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User-controlled XML source: {sources[0]}", weight=2.0))

    taint = 0.1
    mit_score = 0.1
    if sink_found:
        taint += 0.40
    if sources:
        taint += 0.35
    taint = min(1.0, taint)
    if mit:
        mit_score = min(1.0, 0.3 + len(mit) * 0.35)

    if not sink_found:
        v, c = Verdict.FALSE_POSITIVE, 0.72
    elif mit_score >= 0.6:
        v, c = Verdict.FALSE_POSITIVE, min(0.87, 0.45 + mit_score * 0.40)
    elif taint >= 0.6:
        v, c = Verdict.TRUE_POSITIVE, min(0.87, 0.50 + taint * 0.35)
    else:
        v, c = Verdict.UNCERTAIN, 0.50

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_open_redirect(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Open Redirect class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    redirect_sinks = [
        (r'redirect\s*\(', "redirect()"),
        (r'HttpResponseRedirect\s*\(', "Django HttpResponseRedirect"),
        (r'response\.redirect\s*\(', "response.redirect()"),
        (r'res\.redirect\s*\(', "Express res.redirect()"),
        (r'header\s*\(\s*["\']Location:', "PHP header(Location:)"),
        (r'window\.location\s*=', "window.location assignment"),
        (r'location\.href\s*=', "location.href assignment"),
        (r'location\.replace\s*\(', "location.replace()"),
    ]
    sink_found = False
    for pat, desc in redirect_sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=1.5))
            sink_found = True

    safe_patterns = [
        (r'is_safe_url\s*\(', "is_safe_url() validation"),
        (r'url_has_allowed_host\s*\(', "url_has_allowed_host()"),
        (r'urlparse\s*\(.*netloc', "URL netloc validation"),
        (r'startswith\s*\(["\']/', "Checks URL starts with /"),
        (r'allowed_redirect_urls|redirect_whitelist|redirect_allowlist', "Redirect allowlist"),
        (r'validate_next\s*\(', "validate_next()"),
    ]
    for pat, desc in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=2.0))

    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User-controlled redirect target: {sources[0]}", weight=2.0))

    taint = 0.1
    mit_score = 0.1
    if sink_found:
        taint += 0.35
    if sources:
        taint += 0.40
    taint = min(1.0, taint)
    if mit:
        mit_score = min(1.0, 0.3 + len(mit) * 0.30)

    if not sink_found:
        v, c = Verdict.FALSE_POSITIVE, 0.70
    elif taint >= 0.6 and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.85, 0.50 + taint * 0.33)
    elif mit_score >= 0.5:
        v, c = Verdict.FALSE_POSITIVE, min(0.83, 0.45 + mit_score * 0.36)
    else:
        v, c = Verdict.UNCERTAIN, 0.48

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_csrf(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """CSRF class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    csrf_exempt_patterns = [
        (r'@csrf_exempt', "@csrf_exempt decorator — CSRF protection removed"),
        (r'csrf_exempt\s*\(', "csrf_exempt() applied"),
        (r'csrf_protect\s*\(\s*[Ff]alse', "csrf_protect(False)"),
        (r"'django\.middleware\.csrf'.*#\s*disabled", "CSRF middleware commented out"),
        (r'verify_csrf_token\s*=\s*False', "verify_csrf_token=False"),
        (r'CsrfViewMiddleware.*#', "CsrfViewMiddleware commented out"),
    ]
    exempt_found = False
    for pat, desc in csrf_exempt_patterns:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc, weight=2.5))
            exempt_found = True

    safe_patterns = [
        (r'csrf_token', "CSRF token present"),
        (r'csrfmiddlewaretoken', "CSRF middleware token"),
        (r'x-csrf-token', "X-CSRF-Token header"),
        (r'csrf_protect', "csrf_protect decorator"),
        (r'SameSite\s*=\s*(?:Strict|Lax)', "SameSite cookie attribute"),
        (r'double.?submit', "Double-submit cookie pattern"),
    ]
    for pat, desc in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc, weight=2.0))

    if exempt_found and not mit:
        v, c = Verdict.TRUE_POSITIVE, 0.85
    elif mit and not exempt_found:
        v, c = Verdict.FALSE_POSITIVE, 0.80
    elif exempt_found:
        v, c = Verdict.UNCERTAIN, 0.55
    else:
        v, c = Verdict.UNCERTAIN, 0.45

    return ClassEngineResult(verdict=v, confidence=c,
                              evidence=ev, mitigations=mit,
                              taint_score=0.7 if exempt_found else 0.2,
                              mit_score=0.8 if mit else 0.1)


def _engine_sca(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """SCA / Dependency Vulnerability class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    cve_id    = (finding.get('cve_id') or '').upper().strip()
    package   = (finding.get('package') or '').lower().strip()
    version   = (finding.get('version') or '').strip()
    severity  = (finding.get('severity') or 'MEDIUM').upper()
    desc      = _norm(finding.get('description') or '')

    # CVE / GHSA ID = strongest signal
    if re.match(r'CVE-\d{4}-\d{4,}', cve_id) or re.match(r'GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}', cve_id):
        ev.append(Evidence("source", f"Real CVE/GHSA ID: {cve_id}", weight=3.0))
    elif cve_id not in ('', 'UNKNOWN', 'N/A'):
        ev.append(Evidence("source", f"Advisory ID: {cve_id}", weight=1.5))
    else:
        mit.append(Evidence("context", "No CVE/GHSA ID — possible false positive", weight=1.0))

    # Version specificity
    if version and version not in ('unknown', '?', '', 'none'):
        ev.append(Evidence("context", f"Specific installed version: {version}", weight=1.0))
    else:
        mit.append(Evidence("context", "No version info — cannot confirm affected range", weight=0.8))

    # Fix/upgrade available
    if re.search(r'fixed in|upgrade to|update to|resolved in|patched in', desc):
        ev.append(Evidence("context", "Specific fix version available — real advisory", weight=1.5))

    # Severity
    sev_boost = {'CRITICAL': 0.40, 'HIGH': 0.30, 'MEDIUM': 0.15, 'LOW': 0.05, 'INFO': 0.0}
    taint = 0.10 + sev_boost.get(severity, 0.10)

    # Dev-only packages
    dev_pkgs = {
        'pytest', 'pytest-cov', 'pytest-mock', 'pytest-asyncio',
        'eslint', 'eslint-plugin-react', 'prettier', 'jest', 'mocha', 'chai',
        'flake8', 'black', 'mypy', 'pylint', 'tox', 'coverage',
        'webpack', 'webpack-cli', 'babel', 'typescript', 'ts-node', 'storybook',
        'nodemon', 'concurrently', 'husky', 'lint-staged',
    }
    if package in dev_pkgs:
        mit.append(Evidence("mitigation",
                             f"'{package}' is a dev/test dependency — not in production", weight=2.5))
        taint = max(0.0, taint - 0.25)

    mit_score = 0.1
    if mit:
        mit_score = min(1.0, 0.1 + len(mit) * 0.25)
    if cve_id:
        taint = min(1.0, taint + 0.20)

    if taint >= 0.55 and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.87, 0.50 + taint * 0.35)
    elif mit_score >= 0.55:
        v, c = Verdict.FALSE_POSITIVE, min(0.82, 0.45 + mit_score * 0.35)
    else:
        v, c = Verdict.UNCERTAIN, 0.50

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_iac(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """IaC / Infrastructure-as-Code security class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []
    desc = _norm(finding.get('description') or '')

    danger_patterns = [
        (r'0\.0\.0\.0/0|::/0', "Wildcard CIDR (allow-all network rule)"),
        (r'"privilege[d]?"\s*:\s*true|privileged\s*=\s*true', "Privileged container"),
        (r'run_as_root\s*=\s*true|runAsRoot\s*=\s*true|runAsUser\s*=\s*0\b', "Running as root"),
        (r'"PUBLIC"\s*|public_read|public-read|acl.*public', "Public ACL/access"),
        (r'encryption\s*=\s*(?:false|disabled|none)|no_encryption', "Encryption disabled"),
        (r'versioning\s*=\s*false|versioning_enabled\s*=\s*false', "Versioning disabled"),
        (r'logging\s*=\s*(?:false|disabled)', "Logging disabled"),
        (r'allow.*\*.*resource|Resource.*\*.*Action', "Wildcard IAM resource/action"),
        (r'Effect.*Allow.*Action.*\*', "Allow * IAM action (wildcard)"),
        (r'tls_policy.*HTTPS_ONLY\s*=\s*false|http_endpoint.*enabled', "HTTP endpoint enabled"),
        (r'deletion_protection\s*=\s*false', "Deletion protection disabled"),
        (r'skip_final_snapshot\s*=\s*true', "No final RDS snapshot"),
    ]
    for pat, desc_p in danger_patterns:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc_p, weight=2.0))

    safe_patterns = [
        (r'encryption.*=.*true|encrypted\s*=\s*true|enable_encryption', "Encryption enabled"),
        (r'tls_security_policy.*TLS_1_2|ssl_policy.*ELBSecurityPolicy', "Strong TLS policy"),
        (r'logging.*enabled.*=.*true|enable_logging', "Logging enabled"),
        (r'deletion_protection.*=.*true', "Deletion protection enabled"),
        (r'# tfsec:ignore|# checkov:skip|# nosec', "Security check suppressed (acknowledged)"),
    ]
    for pat, desc_p in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc_p, weight=1.5))

    taint = 0.1 + len(ev) * 0.18
    taint = min(1.0, taint)
    mit_score = 0.1 + len(mit) * 0.20
    mit_score = min(1.0, mit_score)

    if ev and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.84, 0.50 + taint * 0.32)
    elif mit_score >= 0.5:
        v, c = Verdict.FALSE_POSITIVE, min(0.80, 0.45 + mit_score * 0.33)
    elif not ev:
        v, c = Verdict.UNCERTAIN, 0.45
    else:
        v, c = Verdict.UNCERTAIN, 0.55

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_cicd(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """CI/CD Pipeline Security class engine (GitHub Actions, GitLab CI, Jenkins)."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    danger_patterns = [
        (r'pull_request_target', "pull_request_target trigger (can access secrets from forks)"),
        (r'\$\{\{\s*github\.event\.pull_request\.(title|body|head\.ref)', "Untrusted PR data in expression"),
        (r'\$\{\{\s*github\.event\.issue\.(title|body)', "Untrusted issue data in expression"),
        (r'\$\{\{\s*github\.event\.comment\.body', "Untrusted comment body in expression"),
        (r'run:.*\$\{\{.*github\.event', "Untrusted event data in run step (script injection)"),
        (r'on:\s*workflow_run', "workflow_run trigger (can access secrets)"),
        (r'uses:\s*[^@]+@(?:main|master|head|latest)', "Unpinned action (@main/@master)"),
        (r'uses:\s*[^@]+@v\d+(?!\.\d)', "Action pinned to major version only (not hash)"),
        (r'curl.*\|\s*(bash|sh|python)', "curl-pipe-to-shell pattern"),
        (r'ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*true', "Unsecure commands enabled"),
        (r'permissions:\s*write-all|permissions:\s*contents:\s*write.*secrets', "Over-broad permissions"),
        (r'secrets\.\w+.*\$\{\{.*github\.event', "Secret passed to untrusted context"),
    ]
    for pat, desc_p in danger_patterns:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc_p, weight=2.0))

    safe_patterns = [
        (r'uses:\s*[^@]+@[0-9a-f]{40}', "Action pinned to full commit SHA (secure)"),
        (r'permissions:\s*contents:\s*read', "Minimal read-only permissions"),
        (r'permissions:\s*\{\}', "Empty/no permissions declared"),
        (r'environment:\s*\w+.*protection_rules', "Environment with protection rules"),
        (r'github\.event_name\s*==\s*["\']push["\']', "Event type check before execution"),
        (r'env\.PR_TITLE\s*=', "PR data stored in env var (safer than inline)"),
    ]
    for pat, desc_p in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc_p, weight=2.0))

    taint = 0.1 + len(ev) * 0.18
    taint = min(1.0, taint)
    mit_score = 0.1 + len(mit) * 0.22
    mit_score = min(1.0, mit_score)

    if ev and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.87, 0.50 + taint * 0.35)
    elif mit_score >= 0.55:
        v, c = Verdict.FALSE_POSITIVE, min(0.82, 0.45 + mit_score * 0.35)
    elif not ev:
        v, c = Verdict.UNCERTAIN, 0.44
    else:
        v, c = Verdict.UNCERTAIN, 0.55

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_access_control(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Broken Access Control / IDOR / Privilege Escalation class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    danger_patterns = [
        (r'user\.id\s*=\s*(?:request|req)\b', "Direct user ID assignment from request"),
        (r'admin\s*=\s*True\b.*request|request.*admin\s*=\s*True', "Admin flag from request"),
        (r'role\s*=\s*(?:request|req|params)\b', "Role assigned directly from request"),
        (r'User\.objects\.get\s*\(\s*id\s*=\s*request', "Django ORM lookup without ownership check"),
        (r'findById\s*\(\s*req\.params', "MongoDB/Mongoose lookup with req.params directly"),
        (r'SELECT.*WHERE\s+id\s*=\s*.*request', "SQL direct ID lookup from request"),
        (r'chmod\s*\(\s*0o?777\b', "chmod 777 — world-writable"),
        (r'AllowAny\b', "DRF AllowAny — no authentication required"),
        (r'permission_classes\s*=\s*\[\s*\]', "Empty permission_classes — no auth"),
        (r'@app\.route.*methods.*DELETE.*without_auth|@app\.route.*without_auth', "Route without auth decorator"),
    ]
    for pat, desc_p in danger_patterns:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc_p, weight=2.0))

    safe_patterns = [
        (r'@login_required', "@login_required decorator"),
        (r'@permission_required', "@permission_required decorator"),
        (r'IsAuthenticated\b', "DRF IsAuthenticated"),
        (r'has_permission\s*\(', "has_permission() check"),
        (r'has_object_permission\s*\(', "DRF has_object_permission()"),
        (r'authorize\s*\(', "authorize() call"),
        (r'rbac\.|acl\.|policy\.', "RBAC/ACL/policy check"),
        (r'user\.is_staff\b|user\.is_superuser\b', "Staff/superuser check"),
        (r'request\.user\s*==\s*obj\.owner|obj\.user\s*==\s*request\.user', "Ownership check"),
        (r'get_object_or_404.*user\s*=\s*request\.user', "Filtered by current user"),
    ]
    for pat, desc_p in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc_p, weight=2.0))

    taint = 0.1 + len(ev) * 0.22
    taint = min(1.0, taint)
    mit_score = 0.1 + len(mit) * 0.22
    mit_score = min(1.0, mit_score)

    if ev and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.88, 0.50 + taint * 0.35)
    elif mit_score >= 0.55:
        v, c = Verdict.FALSE_POSITIVE, min(0.83, 0.45 + mit_score * 0.35)
    else:
        v, c = Verdict.UNCERTAIN, 0.50

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_template_injection(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Server-Side Template Injection (SSTI) class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    sinks = [
        (r'render_template_string\s*\(', "Flask render_template_string (SSTI risk)"),
        (r'Template\s*\(\s*(?:request|req|user_input|data)', "Template(user_input) directly"),
        (r'jinja2\.Template\s*\(', "jinja2.Template() directly"),
        (r'Mako\.template\.Template\s*\(', "Mako Template()"),
        (r'pystache\.render\s*\(.*request', "pystache.render with request data"),
        (r'Smarty\.display\s*\(', "PHP Smarty.display()"),
        (r'twig\.render\s*\(.*\$_', "Twig render with superglobal"),
        (r'engine\.render\s*\(.*req\b', "Template engine render with request"),
        (r'nunjucks\.renderString\s*\(', "nunjucks.renderString"),
        (r'handlebars\.compile\s*\(.*req', "Handlebars compile with request"),
        (r'ejs\.render\s*\(.*req', "EJS render with request data"),
    ]
    for pat, desc_p in sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc_p, weight=2.5))

    safe_patterns = [
        (r'render_template\s*\(', "render_template() — safe, loads from file"),
        (r'Environment.*autoescape\s*=\s*True', "Jinja2 autoescape=True"),
        (r'SandboxedEnvironment\s*\(', "Jinja2 SandboxedEnvironment"),
        (r'escape\s*\(.*user', "escape() applied to user input"),
    ]
    for pat, desc_p in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc_p, weight=2.0))

    sources = _detect_user_sources(code)
    if sources:
        ev.append(Evidence("source", f"User source: {sources[0]}", weight=2.0))

    taint = 0.1
    if ev:
        taint += 0.45
    if sources:
        taint += 0.30
    taint = min(1.0, taint)
    mit_score = 0.1 + len(mit) * 0.30
    mit_score = min(1.0, mit_score)

    if not ev:
        v, c = Verdict.FALSE_POSITIVE, 0.72
    elif taint >= 0.6 and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.90, 0.55 + taint * 0.33)
    elif mit_score >= 0.55:
        v, c = Verdict.FALSE_POSITIVE, min(0.84, 0.45 + mit_score * 0.37)
    else:
        v, c = Verdict.UNCERTAIN, 0.52

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_ldap_injection(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """LDAP Injection class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    sinks = [
        (r'ldap\.search\s*\(', "ldap.search()"),
        (r'search_s\s*\(', "ldap.search_s()"),
        (r'ldap3\.\w+\.search\s*\(', "ldap3 search"),
        (r'ldap_search\s*\(', "ldap_search()"),
        (r'DirContext\.(search|list)\s*\(', "Java DirContext.search/list"),
        (r'LdapConnection\.(Search|Bind)\s*\(', "LdapConnection.Search/Bind"),
    ]
    for pat, desc_p in sinks:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc_p, weight=2.0))

    safe_patterns = [
        (r'ldap\.escape_filter_chars\s*\(', "ldap.escape_filter_chars()"),
        (r'escape_dn_chars\s*\(', "ldap.escape_dn_chars()"),
        (r'ldap3.*escape\s*\(', "ldap3 escape function"),
        (r'LDAP\.EscapeFilter\s*\(', "LDAP.EscapeFilter"),
    ]
    for pat, desc_p in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc_p, weight=2.5))

    sources = _detect_user_sources(code)
    taint = 0.1
    if ev:
        taint += 0.40
    if sources:
        taint += 0.35
    taint = min(1.0, taint)
    mit_score = 0.1 + len(mit) * 0.40
    mit_score = min(1.0, mit_score)

    if not ev:
        v, c = Verdict.FALSE_POSITIVE, 0.70
    elif mit_score >= 0.5:
        v, c = Verdict.FALSE_POSITIVE, min(0.85, 0.45 + mit_score * 0.38)
    elif taint >= 0.6:
        v, c = Verdict.TRUE_POSITIVE, min(0.87, 0.50 + taint * 0.35)
    else:
        v, c = Verdict.UNCERTAIN, 0.50

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


def _engine_insecure_config(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Insecure Configuration class engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    danger_patterns = [
        (r'DEBUG\s*=\s*True\b', "DEBUG=True in settings"),
        (r'SECRET_KEY\s*=\s*["\'][^"\']{8,}["\']', "Hardcoded Django SECRET_KEY"),
        (r'ALLOWED_HOSTS\s*=\s*\[.*\*', "ALLOWED_HOSTS contains wildcard *"),
        (r'CORS_ORIGIN_ALLOW_ALL\s*=\s*True', "CORS allow all origins"),
        (r'cors\s*\(\s*\{.*origin.*\*', "CORS origin: * (all origins)"),
        (r'cors\.origin.*\*|Access-Control-Allow-Origin.*\*', "CORS wildcard"),
        (r'SQLALCHEMY_TRACK_MODIFICATIONS\s*=\s*True', "SQLAlchemy track modifications (perf/safety risk)"),
        (r'TESTING\s*=\s*True\b(?!.*#.*prod)', "TESTING=True (may be production)"),
        (r'app\.run\s*\(.*debug\s*=\s*True', "Flask app.run(debug=True)"),
        (r'X-Frame-Options.*ALLOWALL|X_FRAME_OPTIONS.*ALLOWALL', "X-Frame-Options ALLOWALL"),
        (r'SESSION_COOKIE_SECURE\s*=\s*False', "Session cookie not secure"),
        (r'SESSION_COOKIE_HTTPONLY\s*=\s*False', "Session cookie not HttpOnly"),
        (r'CSRF_COOKIE_SECURE\s*=\s*False', "CSRF cookie not secure"),
    ]
    for pat, desc_p in danger_patterns:
        if re.search(pat, code, re.IGNORECASE):
            ev.append(Evidence("sink", desc_p, weight=1.8))

    safe_patterns = [
        (r'DEBUG\s*=\s*os\.environ', "DEBUG read from environment"),
        (r'SECRET_KEY\s*=\s*os\.(environ|getenv)', "SECRET_KEY from environment"),
        (r'ALLOWED_HOSTS\s*=\s*os\.(environ|getenv)', "ALLOWED_HOSTS from environment"),
        (r'if\s+not\s+DEBUG\b', "DEBUG conditional guard"),
    ]
    for pat, desc_p in safe_patterns:
        if re.search(pat, code, re.IGNORECASE):
            mit.append(Evidence("mitigation", desc_p, weight=1.5))

    # Dev file context
    fname = os.path.basename(file_path).lower()
    dev_words = ('dev', 'local', 'development', 'test', 'staging', 'sandbox', 'ci')
    if any(w in fname for w in dev_words):
        mit.append(Evidence("context", f"Dev/staging config file ('{fname}')", weight=2.0))

    taint = 0.1 + len(ev) * 0.18
    taint = min(1.0, taint)
    mit_score = 0.1 + len(mit) * 0.25
    mit_score = min(1.0, mit_score)

    if ev and mit_score < 0.4:
        v, c = Verdict.TRUE_POSITIVE, min(0.84, 0.50 + taint * 0.32)
    elif mit_score >= 0.55:
        v, c = Verdict.FALSE_POSITIVE, min(0.82, 0.45 + mit_score * 0.33)
    elif not ev:
        v, c = Verdict.UNCERTAIN, 0.44
    else:
        v, c = Verdict.UNCERTAIN, 0.52

    return ClassEngineResult(verdict=v, confidence=round(c, 3),
                              evidence=ev, mitigations=mit,
                              taint_score=taint, mit_score=mit_score)


# ─────────────────────────────────────────────────────────────────────────────
# Class Engine Dispatcher
# ─────────────────────────────────────────────────────────────────────────────

# Maps normalised vuln_type fragments to engine functions
_CLASS_ENGINE_MAP: list[tuple[tuple[str, ...], object]] = [
    (('sql_injection', 'sqli', 'sql_injection', 'sql injection'),         _engine_sqli),
    (('xss', 'cross_site_scripting', 'cross-site scripting', 'cross_site'), _engine_xss),
    (('command_injection', 'cmd_injection', 'os_command', 'rce',
      'code_injection', 'shell_injection'),                                 _engine_cmdi),
    (('ssrf', 'server_side_request', 'server-side request'),               _engine_ssrf),
    (('path_traversal', 'directory_traversal', 'lfi', 'local_file',
      'file_inclusion', 'path traversal'),                                  _engine_path_traversal),
    (('hardcoded', 'secret', 'api_key', 'credential', 'token',
      'password', 'entropy', 'high_entropy', 'high-entropy',
      'exposed_secret', 'sensitive_data'),                                   _engine_hardcoded_secret),
    (('weak_crypto', 'weak_hash', 'md5', 'sha1', 'des', 'rc4',
      'weak_encryption', 'weak encryption', 'insecure_algorithm',
      'broken_crypto'),                                                       _engine_weak_crypto),
    (('deserialization', 'pickle', 'yaml_unsafe', 'insecure_deserialization',
      'unsafe_deserialization'),                                              _engine_deserialization),
    (('xxe', 'xml_external_entity', 'xml external entity'),                 _engine_xxe),
    (('open_redirect', 'redirect', 'unvalidated_redirect'),                 _engine_open_redirect),
    (('csrf', 'cross_site_request_forgery', 'cross-site request forgery'),  _engine_csrf),
    (('sca', 'dependency', 'vulnerable_dependency', 'outdated_dependency',
      'known_vulnerability'),                                                 _engine_sca),
    (('iac', 'terraform', 'docker', 'kubernetes', 'k8s', 'cloudformation',
      'ansible', 'helm', 'bicep', 'pulumi'),                                 _engine_iac),
    (('cicd', 'ci_cd', 'pipeline', 'github_actions', 'workflow',
      'gitlab_ci', 'jenkins', 'circleci'),                                   _engine_cicd),
    (('access_control', 'authorization', 'idor', 'privilege_escalation',
      'broken_access', 'missing_authorization'),                             _engine_access_control),
    (('ssti', 'template_injection', 'server_side_template'),               _engine_template_injection),
    (('ldap_injection', 'ldap injection', 'ldap'),                          _engine_ldap_injection),
    (('insecure_config', 'security_misconfiguration', 'misconfiguration',
      'debug_enabled', 'cors', 'http_', 'insecure_transport',
      'cleartext', 'http used', 'insecure_cookie'),                         _engine_insecure_config),
]


def run_class_engine(finding: dict, code: str) -> ClassEngineResult:
    """Dispatch to the appropriate class engine based on vuln_type."""
    vuln_type = _norm(finding.get('type') or finding.get('vuln_type') or '')
    line      = finding.get('line_content') or finding.get('code_snippet') or ''
    file_path = finding.get('file_path') or ''

    for keys, engine_fn in _CLASS_ENGINE_MAP:
        if any(k in vuln_type for k in keys):
            try:
                return engine_fn(finding, code, line, file_path)
            except Exception as exc:
                log.warning("[ClassEngine] %s raised: %s", engine_fn.__name__, exc)
                break

    # Generic fallback engine
    return _engine_generic_fallback(finding, code, line, file_path)


def _engine_generic_fallback(finding: dict, code: str, line: str, file_path: str) -> ClassEngineResult:
    """Fallback engine for vuln types with no dedicated engine."""
    ev:  list[Evidence] = []
    mit: list[Evidence] = []

    sources = _detect_user_sources(code)
    sanitizers = _detect_sanitizers(code)

    if sources:
        ev.append(Evidence("source", f"User-controlled source detected: {sources[0]}", weight=1.5))
    if sanitizers:
        mit.append(Evidence("mitigation", f"Sanitizer detected: {sanitizers[0]}", weight=1.5))

    taint = 0.30 + (0.30 if sources else 0.0)
    mit_score = 0.10 + (0.40 if sanitizers else 0.0)

    ml_conf = finding.get('ml_confidence')
    if ml_conf is not None:
        ml_val = float(ml_conf)
        taint = (taint * 0.5) + (ml_val * 0.5)

    sev = (finding.get('severity') or 'MEDIUM').upper()
    if sev == 'CRITICAL':
        taint = min(1.0, taint + 0.15)
    elif sev in ('LOW', 'INFO'):
        taint = max(0.0, taint - 0.15)

    return ClassEngineResult(
        verdict=Verdict.UNCERTAIN, confidence=0.40,
        evidence=ev, mitigations=mit,
        taint_score=min(1.0, taint), mit_score=min(1.0, mit_score)
    )


# ─────────────────────────────────────────────────────────────────────────────
# Layer 2 — Syntactic Taint Tracer
# ─────────────────────────────────────────────────────────────────────────────

# Sanitizer function names (language-agnostic)
_SANITIZER_FUNCTIONS = {
    'escape', 'sanitize', 'clean', 'purify', 'quote', 'encode', 'htmlspecialchars',
    'htmlentities', 'html_entity_decode', 'strip_tags', 'addslashes',
    'mysql_real_escape_string', 'pg_escape_string', 'sqlite_escape_string',
    'shlex_quote', 'pipes_quote', 'basename', 'realpath', 'abspath',
    'secure_filename', 'validate', 'whitelist', 'allowlist', 'bleach_clean',
    'dompurify_sanitize', 'xss_clean', 'filter_var', 'preg_replace',
    'parameterize', 'bindparam', 'prepare', 'hash_password', 'bcrypt',
    'argon2', 'pbkdf2',
}


def trace_taint(code: str, finding: dict) -> TaintResult:
    """
    Intra-function syntactic taint analysis.

    Algorithm:
      1. Identify "tainted" variable assignments (RHS is a user source).
      2. Propagate taint: if RHS of assignment contains a tainted variable → LHS is tainted.
      3. Detect sanitization: if a tainted variable passes through a sanitizer → cleared.
      4. Check if the sink line uses a tainted variable.

    This is intentionally conservative: if unsure, returns has_user_source=True (lean TP).
    Returns TaintResult with detailed trace.
    """
    result = TaintResult()
    code_lines = _lines(code)
    if not code_lines:
        return result

    # Identify sink line
    sink_line_text = finding.get('line_content') or ''
    line_num = finding.get('line_number')

    # ── Step 1: Find user source patterns in ALL lines ────────────────────────
    user_source_re = re.compile(
        r'(?:request\.|req\.|params\[|\$_GET|\$_POST|\$_REQUEST|'
        r'getParameter\(|request\.args|request\.form|request\.json|'
        r'request\.data|request\.cookies|request\.headers|'
        r'req\.body|req\.query|req\.params|'
        r'sys\.argv\[|input\(|stdin\.read|'
        r'params\[:)',
        re.IGNORECASE
    )

    # ── Step 1b: Function parameter heuristic ────────────────────────────────
    # Web route handlers receive user data through function parameters
    # (e.g. def get_user(user_id): or def login(username, password):).
    # If we see a function definition in the snippet, treat its parameters
    # whose names suggest external input as implicit taint sources.
    _TAINT_PARAM_RE = re.compile(
        r'\b(user_?id|user_?name|username|password|query|search|'
        r'keyword|term|name|value|data|payload|body|text|content|'
        r'email|phone|address|token|key|param|input|args|kwargs|'
        r'filename|filepath|path|url|host|port|cmd|command|expr|'
        r'template|msg|message|sql|statement)\b',
        re.IGNORECASE
    )
    _FUNC_DEF_RE = re.compile(
        r'^\s*(?:def|function|async\s+def|async\s+function)\s+\w+\s*\(([^)]+)\)',
        re.IGNORECASE
    )
    _ROUTE_DECORATOR_RE = re.compile(
        r'@(?:app|router|blueprint|api)\.(?:route|get|post|put|delete|patch|head)',
        re.IGNORECASE
    )
    has_route_decorator = any(_ROUTE_DECORATOR_RE.search(l) for l in code_lines)

    for codeline in code_lines:
        m_def = _FUNC_DEF_RE.match(codeline)
        if m_def:
            params_str = m_def.group(1)
            for param in re.split(r'[,\s]+', params_str):
                param = param.strip().lstrip('*').split(':')[0].split('=')[0].strip()
                if param in ('self', 'cls', '') or len(param) <= 1:
                    continue
                # If parameter name suggests user data OR we're inside a route handler
                if _TAINT_PARAM_RE.search(param) or has_route_decorator:
                    tainted.add(param)
                    result.has_user_source = True

    # ── Step 2: Variable assignment tracking ──────────────────────────────────
    # Match: varname = <expr>  or  varname, varname2 = <expr>
    assign_re = re.compile(r'^[^\S\n]*([a-zA-Z_]\w*(?:\s*,\s*[a-zA-Z_]\w*)*)\s*=\s*(.+)$')

    tainted: set[str] = set()
    sanitized: set[str] = set()

    source_lines:    list[str] = []
    sanitizer_lines: list[str] = []

    # Re-seed tainted from function param heuristic above
    if result.has_user_source:
        for codeline in code_lines:
            m_def = _FUNC_DEF_RE.match(codeline)
            if m_def:
                params_str = m_def.group(1)
                for param in re.split(r'[,\s]+', params_str):
                    param = param.strip().lstrip('*').split(':')[0].split('=')[0].strip()
                    if param in ('self', 'cls', '') or len(param) <= 1:
                        continue
                    if _TAINT_PARAM_RE.search(param) or has_route_decorator:
                        tainted.add(param)

    for codeline in code_lines:
        stripped = codeline.strip()

        # Source detection
        if user_source_re.search(codeline):
            result.has_user_source = True
            source_lines.append(stripped[:100])

            # Track which variable receives user input
            m = assign_re.match(codeline)
            if m:
                for var in m.group(1).split(','):
                    tainted.add(var.strip())

        # Assignment propagation
        m = assign_re.match(codeline)
        if m:
            lhs_vars = [v.strip() for v in m.group(1).split(',')]
            rhs = m.group(2)

            # Check if RHS contains any tainted variable
            rhs_tainted = any(
                re.search(r'\b' + re.escape(tv) + r'\b', rhs)
                for tv in tainted
            )
            if rhs_tainted:
                for lv in lhs_vars:
                    tainted.add(lv)

            # Check for sanitization: var = sanitizer(tainted_var)
            for tv in list(tainted):
                if re.search(r'\b' + re.escape(tv) + r'\b', rhs):
                    sanitizer_match = re.search(
                        r'\b(' + '|'.join(re.escape(s) for s in _SANITIZER_FUNCTIONS) + r')\s*\(',
                        rhs, re.IGNORECASE
                    )
                    if sanitizer_match:
                        for lv in lhs_vars:
                            sanitized.add(lv)
                        sanitizer_lines.append(f"{sanitizer_match.group(1)}() applied on '{tv}'")

    # Remove sanitized vars from tainted set (they've been cleaned)
    tainted -= sanitized

    # ── Step 3: Check if sink line uses a tainted variable ────────────────────
    sink_text = sink_line_text or (code_lines[-1] if code_lines else '')

    if tainted:
        for tv in tainted:
            if re.search(r'\b' + re.escape(tv) + r'\b', sink_text):
                result.reaches_sink = True
                break
        # If no specific variable matched but we have taint and a complex line,
        # check for user source directly in the sink
        if not result.reaches_sink and user_source_re.search(sink_text):
            result.reaches_sink = True

    if sanitized:
        result.is_sanitized = True

    result.source_patterns    = source_lines[:5]
    result.sanitizer_patterns = sanitizer_lines[:5]
    result.tainted_vars       = tainted
    result.sink_patterns      = [sink_text[:100]] if sink_text else []

    # ── Confidence calculation ─────────────────────────────────────────────────
    if result.has_user_source and result.reaches_sink and not result.is_sanitized:
        result.confidence = 0.90   # confirmed taint flow
    elif result.has_user_source and result.reaches_sink and result.is_sanitized:
        result.confidence = 0.60   # tainted but sanitized — FP likely
    elif result.has_user_source and not result.reaches_sink:
        result.confidence = 0.45   # source exists but doesn't reach sink
    elif not result.has_user_source:
        # No user input in this snippet — source may be in calling function.
        # Use 0.38 (below suppress threshold) so the finding is kept UNCERTAIN.
        result.confidence = 0.38
    else:
        result.confidence = 0.50

    return result


# ─────────────────────────────────────────────────────────────────────────────
# Layer 3 — Structured LLM Chain-of-Thought Prompt
# ─────────────────────────────────────────────────────────────────────────────

# 8 binary questions the LLM must answer before issuing a verdict.
# This forces structured reasoning instead of free-form guessing.
_COT_QUESTIONS = """
Answer each question with ONLY "YES", "NO", or "UNKNOWN".
Q1. Is there a concrete user-controlled input source (HTTP param, cookie, URL path, request body, file upload, CLI arg)?
Q2. Does the user-controlled value reach the vulnerable operation WITHOUT an intermediate reassignment to a safe constant?
Q3. Is there a parameterised query, ORM, or escaping function between the source and the sink?
Q4. Is there a sanitizer, validator, or allowlist applied to the user input BEFORE it reaches the sink?
Q5. Is the code in a test file, mock, fixture, example, lock file, or generated/minified file?
Q6. Does the code context (framework, language, library version) provide automatic protection (e.g. React JSX auto-escape, Django ORM, ActiveRecord)?
Q7. Is the vulnerable operation reachable in production (not behind a debug flag, feature toggle, or commented out)?
Q8. Based strictly on THIS code, is there clear exploitable evidence of the stated vulnerability class?
"""

_COT_VERDICT_RULES = """
VERDICT DECISION TREE (apply in order — first match wins):
IF Q5=YES  → FALSE_POSITIVE (test/generated/non-executable file)
IF Q3=YES OR Q4=YES → FALSE_POSITIVE (mitigated)
IF Q6=YES  → FALSE_POSITIVE (framework protects)
IF Q7=NO   → FALSE_POSITIVE (not reachable in production)
IF Q1=UNKNOWN → UNCERTAIN (source may be in calling function outside this snippet)
IF Q2=UNKNOWN → UNCERTAIN (cannot confirm full taint flow from this snippet alone)
IF Q1=NO AND Q2=NO AND Q8=NO → FALSE_POSITIVE (conclusively no injection vector)
IF Q1=NO AND Q8=UNKNOWN → UNCERTAIN (insufficient context to rule out)
IF Q2=NO   → UNCERTAIN (source doesn't clearly reach sink in this snippet)
IF Q8=YES AND Q1=YES AND Q2=YES → TRUE_POSITIVE
IF Q8=YES AND Q1=UNKNOWN → TRUE_POSITIVE (sink clearly vulnerable even if source is implicit)
IF Q8=UNKNOWN → UNCERTAIN
DEFAULT    → UNCERTAIN
"""


def _build_cot_prompt(finding: dict, class_result: ClassEngineResult, taint_result: TaintResult) -> str:
    """Build a highly structured Chain-of-Thought prompt embedding class engine evidence."""
    snippet    = (finding.get('context_window') or
                  finding.get('line_content') or
                  finding.get('code_snippet') or '')[:3000]
    vuln_type  = finding.get('type', finding.get('vuln_type', 'unknown'))
    file_path  = finding.get('file_path', 'unknown')
    line_num   = finding.get('line_number', '?')
    severity   = finding.get('severity', 'MEDIUM')
    owasp      = finding.get('owasp_category', 'N/A')
    desc       = finding.get('description', '')

    # Pre-computed evidence from class engine
    class_evidence_str = '\n'.join(
        f"  [{e.kind.upper()}] {e.description}" for e in class_result.evidence[:8]
    ) or "  (none detected)"
    class_mit_str = '\n'.join(
        f"  [{m.kind.upper()}] {m.description}" for m in class_result.mitigations[:6]
    ) or "  (none detected)"

    # Taint trace summary
    taint_summary = f"""
  has_user_source : {taint_result.has_user_source}
  reaches_sink    : {taint_result.reaches_sink}
  is_sanitized    : {taint_result.is_sanitized}
  tainted_vars    : {', '.join(list(taint_result.tainted_vars)[:8]) or 'none'}
  source_lines    : {' | '.join(taint_result.source_patterns[:3]) or 'none'}
  sanitizer_lines : {' | '.join(taint_result.sanitizer_patterns[:3]) or 'none'}"""

    # Call chain
    call_chain = finding.get('call_chain', [])
    chain_str  = ' → '.join(
        f"{c.get('function','?')}()[{c.get('file','?').split('/')[-1]}:{c.get('line','?')}]"
        for c in call_chain
    ) if call_chain else "N/A"

    return f"""You are a Principal Application Security Engineer. Your task is to determine if a security finding is a TRUE_POSITIVE, FALSE_POSITIVE, or UNCERTAIN.

══════════════════════════════════════════════════════════
FINDING METADATA
══════════════════════════════════════════════════════════
File      : {file_path}:{line_num}
Type      : {vuln_type}
Severity  : {severity}
OWASP     : {owasp}
Desc      : {desc[:200]}
Call-chain: {chain_str}

══════════════════════════════════════════════════════════
PRE-COMPUTED CLASS ENGINE EVIDENCE (trust this analysis)
══════════════════════════════════════════════════════════
Class engine verdict   : {class_result.verdict.value} ({class_result.confidence:.0%})
Taint score            : {class_result.taint_score:.2f} / 1.0
Mitigation score       : {class_result.mit_score:.2f} / 1.0

Evidence found:
{class_evidence_str}

Mitigations found:
{class_mit_str}

══════════════════════════════════════════════════════════
SYNTACTIC TAINT TRACE RESULTS
══════════════════════════════════════════════════════════
{taint_summary}

══════════════════════════════════════════════════════════
CODE CONTEXT (max 3000 chars)
══════════════════════════════════════════════════════════
```
{snippet}
```

══════════════════════════════════════════════════════════
STRUCTURED ANALYSIS — ANSWER ALL 8 QUESTIONS
══════════════════════════════════════════════════════════
{_COT_QUESTIONS}

══════════════════════════════════════════════════════════
VERDICT DECISION TREE
══════════════════════════════════════════════════════════
{_COT_VERDICT_RULES}

══════════════════════════════════════════════════════════
IMPORTANT CONTEXT RULES
══════════════════════════════════════════════════════════
- SAST tools have 30-60% false positive rate. Be accurate, not biased toward TP.
- Lock files, integrity hashes, minified files → ALWAYS FALSE_POSITIVE.
- React JSX {{}} interpolation is auto-escaped → FALSE_POSITIVE for XSS unless dangerouslySetInnerHTML.
- Django ORM .filter()/.get() → FALSE_POSITIVE for SQLi.
- parameterized queries → FALSE_POSITIVE for SQLi.
- os.environ/os.getenv lookups → FALSE_POSITIVE for hardcoded secrets.
- Test files are generally FALSE_POSITIVE for exploitability.
- If you cannot determine exploitability from the code shown → UNCERTAIN.

Respond ONLY with this exact JSON (no markdown, no preamble):
{{"q1":"YES/NO/UNKNOWN","q2":"YES/NO/UNKNOWN","q3":"YES/NO/UNKNOWN","q4":"YES/NO/UNKNOWN","q5":"YES/NO/UNKNOWN","q6":"YES/NO/UNKNOWN","q7":"YES/NO/UNKNOWN","q8":"YES/NO/UNKNOWN","verdict":"TRUE_POSITIVE","confidence":0.87,"reasoning":"One precise sentence citing the specific code evidence."}}"""


def _apply_cot_decision_tree(sub_answers: dict) -> tuple[Verdict, float]:
    """
    Apply the explicit decision tree to the 8 CoT sub-answers.
    Returns (verdict, confidence).
    """
    def yn(q: str) -> str:
        return (sub_answers.get(q) or 'UNKNOWN').upper().strip()

    # Apply tree in order
    if yn('q5') == 'YES':
        return Verdict.FALSE_POSITIVE, 0.88
    if yn('q3') == 'YES' or yn('q4') == 'YES':
        return Verdict.FALSE_POSITIVE, 0.85
    if yn('q6') == 'YES':
        return Verdict.FALSE_POSITIVE, 0.83
    if yn('q1') == 'NO':
        return Verdict.FALSE_POSITIVE, 0.82
    if yn('q2') == 'NO':
        return Verdict.FALSE_POSITIVE, 0.80
    if yn('q7') == 'NO':
        return Verdict.FALSE_POSITIVE, 0.78
    if yn('q8') == 'YES' and yn('q1') == 'YES' and yn('q2') == 'YES':
        return Verdict.TRUE_POSITIVE, 0.85
    if yn('q8') == 'UNKNOWN':
        return Verdict.UNCERTAIN, 0.45
    # Default
    return Verdict.UNCERTAIN, 0.40


def parse_llm_response(raw: str) -> LLMResult:
    """Parse the LLM's structured JSON response with robust fallback strategies."""
    if not raw:
        return LLMResult(verdict=Verdict.UNCERTAIN, confidence=0.5, reasoning="Empty LLM response.")

    # Strategy 1: Direct JSON parse
    parsed = {}
    try:
        parsed = json.loads(raw.strip())
    except json.JSONDecodeError:
        pass

    # Strategy 2: Extract from markdown
    if not parsed:
        m = re.search(r'```(?:json)?\s*(\{.*?\})\s*```', raw, re.DOTALL)
        if m:
            try:
                parsed = json.loads(m.group(1))
            except json.JSONDecodeError:
                pass

    # Strategy 3: Largest JSON object
    if not parsed:
        blocks = re.findall(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', raw, re.DOTALL)
        for block in sorted(blocks, key=len, reverse=True):
            try:
                parsed = json.loads(block)
                break
            except json.JSONDecodeError:
                continue

    # Strategy 4: Extract sub-answers and verdict with regex
    if not parsed:
        sub = {}
        for q in ['q1','q2','q3','q4','q5','q6','q7','q8']:
            m = re.search(rf'["\']?{q}["\']?\s*:\s*["\']?(YES|NO|UNKNOWN)["\']?', raw, re.IGNORECASE)
            if m:
                sub[q] = m.group(1).upper()
        verdict_m = re.search(r'(TRUE_POSITIVE|FALSE_POSITIVE|UNCERTAIN)', raw, re.IGNORECASE)
        reasoning_m = re.search(r'["\']?reasoning["\']?\s*:\s*["\']([^"\']+)["\']', raw)
        conf_m = re.search(r'["\']?confidence["\']?\s*:\s*([\d.]+)', raw)

        parsed = {
            **sub,
            'verdict': verdict_m.group(1).upper() if verdict_m else 'UNCERTAIN',
            'reasoning': reasoning_m.group(1) if reasoning_m else raw[:300],
            'confidence': float(conf_m.group(1)) if conf_m else 0.50,
        }

    # Extract sub-answers
    sub_answers = {q: str(parsed.get(q, 'UNKNOWN')).upper() for q in ['q1','q2','q3','q4','q5','q6','q7','q8']}

    # Determine verdict: prefer decision tree over raw LLM verdict (more reliable)
    has_sub_answers = any(v in ('YES', 'NO') for v in sub_answers.values())
    if has_sub_answers:
        tree_verdict, tree_conf = _apply_cot_decision_tree(sub_answers)
    else:
        tree_verdict = None
        tree_conf = 0.0

    # Raw LLM verdict
    raw_verdict_str = str(parsed.get('verdict') or 'UNCERTAIN').upper().strip()
    if raw_verdict_str not in ('TRUE_POSITIVE', 'FALSE_POSITIVE', 'UNCERTAIN'):
        raw_verdict_str = 'UNCERTAIN'
    raw_verdict = Verdict(raw_verdict_str)

    # Raw confidence
    try:
        raw_conf = float(parsed.get('confidence', 0.50))
    except (ValueError, TypeError):
        raw_conf = 0.50
    raw_conf = max(0.0, min(1.0, raw_conf))

    # Use tree verdict if available and well-informed
    if tree_verdict is not None and has_sub_answers:
        # Blend: if tree and raw agree → high confidence; if disagree → lower confidence
        if tree_verdict == raw_verdict:
            final_verdict = tree_verdict
            final_conf    = min(0.95, (tree_conf + raw_conf) / 2 + 0.05)
        else:
            # Tree takes precedence (it's deterministic), but reduce confidence
            final_verdict = tree_verdict
            final_conf    = max(0.45, tree_conf * 0.85)
            log.debug("[LLM] Tree/raw verdict mismatch: tree=%s raw=%s", tree_verdict, raw_verdict)
    else:
        final_verdict = raw_verdict
        final_conf    = raw_conf

    reasoning = str(parsed.get('reasoning') or '').strip()
    if not reasoning or reasoning.startswith('{'):
        reasoning = _extract_reasoning_from_text(raw)

    return LLMResult(
        verdict=final_verdict,
        confidence=round(final_conf, 3),
        reasoning=reasoning,
        sub_answers=sub_answers
    )


def _extract_reasoning_from_text(text: str) -> str:
    """Extract reasoning from unstructured LLM output using signal counting."""
    text_l = text.lower()
    fp_signals = [
        "not exploitable", "false positive", "no user-controlled", "effective sanitization",
        "safely", "not vulnerable", "no evidence", "no direct", "parameterized",
        "no user input", "no dangerous", "does not directly", "framework protects",
        "orm protects", "auto-escape",
    ]
    tp_signals = [
        "is exploitable", "true positive", "unsanitized", "directly flows",
        "no sanitization", "user-controlled input", "injectable", "vulnerable",
        "attacker can", "exploitable", "attack vector",
    ]
    fp_score = sum(1 for s in fp_signals if s in text_l)
    tp_score = sum(1 for s in tp_signals if s in text_l)

    if fp_score > tp_score:
        return f"No exploitable path detected ({fp_score} FP signals vs {tp_score} TP signals in reasoning)."
    elif tp_score > fp_score:
        return f"Exploitable path detected ({tp_score} TP signals)."
    else:
        return "Insufficient evidence to determine exploitability from code context."


# ─────────────────────────────────────────────────────────────────────────────
# Ensemble Combiner
# ─────────────────────────────────────────────────────────────────────────────

def combine_ensemble(
    finding: dict,
    class_result: ClassEngineResult,
    taint_result:  TaintResult,
    llm_result:    Optional[LLMResult],
    gnn_score:     Optional[float] = None,  # 0.0–1.0 TP probability from GNNInferenceEngine
) -> EnsembleResult:
    """
    Combine class engine, taint tracer, and LLM verdicts into a final decision.

    Override rules (applied before weighted vote):
    1. Class engine VETO: if class engine confidence ≥ _CLASS_ENGINE_VETO_THRESHOLD,
       it overrides the LLM entirely.
    2. Taint CLEAR: if taint tracer finds no user source AND class engine is not
       highly confident of TP → force FP.
    3. Contradiction: if LLM reasoning says FP but verdict says TP (or vice versa),
       flip to the reasoning direction.
    """
    evidence_summary: list[str] = []

    # Build evidence summary
    for e in class_result.evidence[:6]:
        evidence_summary.append(f"[{e.kind.upper()}] {e.description}")
    for m in class_result.mitigations[:4]:
        evidence_summary.append(f"[MITIGATION] {m.description}")
    if taint_result.source_patterns:
        evidence_summary.append(f"[TAINT-SRC] {taint_result.source_patterns[0][:80]}")
    if taint_result.sanitizer_patterns:
        evidence_summary.append(f"[TAINT-SAN] {taint_result.sanitizer_patterns[0][:80]}")
    if gnn_score is not None:
        gnn_verdict = "TP" if gnn_score >= 0.55 else "FP" if gnn_score <= 0.30 else "UNCERTAIN"
        evidence_summary.append(f"[GNN] TP-probability={gnn_score:.3f} verdict={gnn_verdict}")

    # ── Override Rule 1: Class Engine VETO ────────────────────────────────────
    if class_result.confidence >= _CLASS_ENGINE_VETO_THRESHOLD:
        reasoning = f"Class engine VETO ({class_result.confidence:.0%} confidence). " \
                    f"Evidence: {'; '.join(e.description for e in class_result.evidence[:3])}"
        if class_result.mitigations:
            reasoning += f". Mitigations: {'; '.join(m.description for m in class_result.mitigations[:2])}"
        return EnsembleResult(
            verdict=class_result.verdict,
            confidence=class_result.confidence,
            reasoning=reasoning,
            class_result=class_result,
            taint_result=taint_result,
            llm_result=llm_result,
            verification_status="CLASS_VETO",
            evidence_summary=evidence_summary
        )

    # ── Override Rule 2: Taint CLEAR ──────────────────────────────────────────
    # Only apply when BOTH the class engine AND taint tracer are very confident
    # there's no user input. Use confidence=0.65 (below _FP_SUPPRESS_THRESHOLD=0.80)
    # so the finding stays visible as UNCERTAIN rather than being auto-suppressed.
    if (not taint_result.has_user_source and
            class_result.taint_score < _TAINT_CLEAR_FP_THRESHOLD and
            class_result.verdict == Verdict.FALSE_POSITIVE and
            class_result.confidence >= 0.80):
        return EnsembleResult(
            verdict=Verdict.UNCERTAIN,
            confidence=0.65,
            reasoning="Taint tracer found no explicit user-controlled source in this snippet "
                      "— source may be in a calling function. Keeping as UNCERTAIN for human review.",
            class_result=class_result,
            taint_result=taint_result,
            llm_result=llm_result,
            verification_status="TAINT_UNCLEAR",
            evidence_summary=evidence_summary
        )

    # ── Override Rule 3: LLM Reasoning Contradiction ──────────────────────────
    if llm_result:
        reasoning_l = llm_result.reasoning.lower()
        fp_sigs = sum(1 for s in [
            "not exploitable", "false positive", "parameterized",
            "framework protects", "auto-escape", "orm", "sanitized",
            "no user input", "not vulnerable",
        ] if s in reasoning_l)
        tp_sigs = sum(1 for s in [
            "exploitable", "unsanitized", "injection", "user-controlled",
            "directly flows", "attack", "inject",
        ] if s in reasoning_l)

        if llm_result.verdict == Verdict.TRUE_POSITIVE and fp_sigs > tp_sigs + 2:
            log.info("[Ensemble] LLM reasoning contradicts TP verdict — auto-correcting to FP")
            llm_result = LLMResult(
                verdict=Verdict.FALSE_POSITIVE,
                confidence=0.72,
                reasoning=f"[AUTO-CORRECTED from reasoning] {llm_result.reasoning}",
                sub_answers=llm_result.sub_answers
            )
        elif llm_result.verdict == Verdict.FALSE_POSITIVE and tp_sigs > fp_sigs + 2:
            log.info("[Ensemble] LLM reasoning contradicts FP verdict — auto-correcting to UNCERTAIN")
            llm_result = LLMResult(
                verdict=Verdict.UNCERTAIN,
                confidence=0.50,
                reasoning=f"[AUTO-CORRECTED from reasoning] {llm_result.reasoning}",
                sub_answers=llm_result.sub_answers
            )

    # ── Weighted Voting ───────────────────────────────────────────────────────
    # Convert verdicts to numeric: TP=+1, FP=-1, UNCERTAIN=0
    def verdict_score(v: Verdict) -> float:
        return {Verdict.TRUE_POSITIVE: 1.0, Verdict.FALSE_POSITIVE: -1.0, Verdict.UNCERTAIN: 0.0}[v]

    class_score = verdict_score(class_result.verdict) * class_result.confidence
    taint_score_v = (
        (1.0 * taint_result.confidence) if (taint_result.has_user_source and taint_result.reaches_sink and not taint_result.is_sanitized)
        else (-0.8 * taint_result.confidence) if (not taint_result.has_user_source or taint_result.is_sanitized)
        else (0.0)
    )

    llm_score = 0.0
    if llm_result:
        llm_score = verdict_score(llm_result.verdict) * llm_result.confidence

    # GNN score: convert 0–1 TP probability to -1/+1 vote scale
    # (0.0 = strong FP = -1.0, 0.5 = neutral = 0.0, 1.0 = strong TP = +1.0)
    gnn_vote = 0.0
    has_gnn  = gnn_score is not None
    if has_gnn:
        gnn_vote = (gnn_score - 0.5) * 2.0

    # Adaptive weighted total — rebalance when layers are missing
    if has_gnn and llm_result:
        # Full 4-layer: Class 40% + Taint 20% + GNN 15% + LLM 25%
        weighted = (
            class_score   * _W_CLASS_ENGINE +
            taint_score_v * _W_TAINT_TRACER +
            gnn_vote      * _W_GNN          +
            llm_score     * _W_LLM
        )
    elif has_gnn and not llm_result:
        # GNN replaces LLM: Class 40% + Taint 20% + GNN 40%
        w_gnn = _W_GNN + _W_LLM
        weighted = (
            class_score   * _W_CLASS_ENGINE +
            taint_score_v * _W_TAINT_TRACER +
            gnn_vote      * w_gnn
        )
    elif llm_result:
        # No GNN — original 3-layer: redistribute GNN weight to Class+LLM
        w_class = _W_CLASS_ENGINE + _W_GNN * 0.5
        w_llm   = _W_LLM         + _W_GNN * 0.5
        weighted = (
            class_score   * w_class +
            taint_score_v * _W_TAINT_TRACER +
            llm_score     * w_llm
        )
    else:
        # No GNN, No LLM — Class + Taint only
        w_class = _W_CLASS_ENGINE + (_W_GNN + _W_LLM) * 0.6
        w_taint = _W_TAINT_TRACER + (_W_GNN + _W_LLM) * 0.4
        weighted = class_score * w_class + taint_score_v * w_taint

    # Derive final verdict from weighted score
    if weighted > 0.25:
        final_verdict = Verdict.TRUE_POSITIVE
        final_conf    = min(0.92, 0.50 + abs(weighted) * 0.40)
    elif weighted < -0.25:
        final_verdict = Verdict.FALSE_POSITIVE
        final_conf    = min(0.92, 0.50 + abs(weighted) * 0.40)
    else:
        final_verdict = Verdict.UNCERTAIN
        final_conf    = 0.40 + (1.0 - abs(weighted) / 0.25) * 0.10

    final_conf = round(max(0.30, min(0.95, final_conf)), 3)

    # Build reasoning
    parts = []
    parts.append(f"Class engine: {class_result.verdict.value} ({class_result.confidence:.0%})")
    parts.append(f"Taint tracer: src={taint_result.has_user_source} sink={taint_result.reaches_sink} san={taint_result.is_sanitized}")
    if has_gnn:
        gnn_label = "TP" if gnn_score >= 0.55 else "FP" if gnn_score <= 0.30 else "UNCERTAIN"
        parts.append(f"GNN: {gnn_label} (tp_prob={gnn_score:.3f})")
    if llm_result:
        parts.append(f"LLM: {llm_result.verdict.value} ({llm_result.confidence:.0%}) — {llm_result.reasoning[:120]}")
    parts.append(f"Weighted score: {weighted:+.3f}")

    if class_result.evidence:
        parts.append("Key evidence: " + "; ".join(e.description for e in class_result.evidence[:3]))
    if class_result.mitigations:
        parts.append("Key mitigations: " + "; ".join(m.description for m in class_result.mitigations[:2]))

    reasoning = " | ".join(parts)

    return EnsembleResult(
        verdict=final_verdict,
        confidence=final_conf,
        reasoning=reasoning,
        class_result=class_result,
        taint_result=taint_result,
        llm_result=llm_result,
        verification_status="AI_VERIFIED" if llm_result else "HEURISTIC",
        evidence_summary=evidence_summary
    )


# ─────────────────────────────────────────────────────────────────────────────
# Ollama Connectivity
# ─────────────────────────────────────────────────────────────────────────────

def _ensure_ollama_running() -> bool:
    try:
        import ollama as _ol
        _ol.list()
        return True
    except Exception:
        pass
    try:
        subprocess.Popen(
            ["ollama", "serve"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for attempt in range(5):
            time.sleep(1 + attempt)
            try:
                import ollama as _ol
                _ol.list()
                log.info("[Ollama] Daemon started (attempt %d)", attempt + 1)
                return True
            except Exception:
                continue
    except FileNotFoundError:
        log.warning("[Ollama] 'ollama' not found. Install from https://ollama.com")
    except Exception as exc:
        log.warning("[Ollama] Cannot start: %s", exc)
    return False


def _model_available(model: str) -> bool:
    try:
        import ollama as _ol
        models = _ol.list()
        return any(model in (m.model or '') for m in models.models)
    except Exception:
        return False


def _call_ollama(model: str, prompt: str) -> str:
    """Call Ollama with the CoT prompt. Returns raw text."""
    try:
        import ollama as _ol
        resp = _ol.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            format="json",
            options={
                "temperature": 0.0,      # deterministic
                "num_predict": 400,      # enough for 8 answers + reasoning JSON
                "num_ctx": 4096,
                "repeat_penalty": 1.1,
            },
        )
        return resp["message"]["content"]
    except Exception as exc:
        log.debug("[Ollama] Call failed: %s", exc)
        return ""


# ─────────────────────────────────────────────────────────────────────────────
# Composite Confidence Score (for report / triage sorting)
# ─────────────────────────────────────────────────────────────────────────────

def compute_confidence_score(finding: dict) -> float:
    """
    Compute a composite [0.0 – 1.0] confidence score for a finding
    using ML score, AI verdict, and heuristic signals.
    """
    ml_conf = finding.get('ml_confidence')
    ml_comp = float(ml_conf) if ml_conf is not None else 0.50

    ai_conf    = finding.get('ai_confidence')
    ai_verdict = (finding.get('ai_verdict') or '').upper()
    if ai_conf is None:
        ai_comp = 0.50
    else:
        ai_conf_f = float(ai_conf)
        ai_comp   = (1.0 - ai_conf_f) if ai_verdict == 'FALSE_POSITIVE' else ai_conf_f

    # Heuristic signals
    heuristic = 1.0
    file_path = (finding.get('file_path') or '').lower()
    line_text  = (finding.get('line_content') or '').lower().strip()

    if _is_lock_or_generated_file(file_path):
        heuristic -= 0.90
    if _is_test_file(file_path):
        heuristic -= 0.40
    if _is_comment_line(line_text):
        heuristic -= 0.70
    if _is_integrity_hash_line(line_text):
        heuristic -= 0.85

    heuristic = max(0.0, min(1.0, heuristic))
    score = (ml_comp * 0.40) + (ai_comp * 0.40) + (heuristic * 0.20)
    return round(min(1.0, max(0.0, score)), 4)


AI_REVIEW_THRESHOLD = 0.55


# ─────────────────────────────────────────────────────────────────────────────
# Heuristic-Only Fallback (no Ollama)
# ─────────────────────────────────────────────────────────────────────────────

def classify_findings_heuristic(findings: list[dict]) -> list[dict]:
    """
    Classify findings using class engines + taint tracer WITHOUT any LLM call.
    Used when Ollama is unavailable. Still dramatically more accurate than
    simple regex/score heuristics.
    """
    tp = fp = unc = 0
    for f in findings:
        if f.get("ai_verdict") and f["ai_verdict"] != Verdict.UNCERTAIN.value:
            if not f.get("verification_status"):
                f["verification_status"] = "AI_VERIFIED"
            continue

        # Prescreen first
        pre = prescreen(f)
        if pre:
            f["ai_verdict"]            = pre.verdict.value
            f["ai_confidence"]         = pre.confidence
            f["ai_reasoning"]          = pre.reasoning
            f["ai_evidence"]           = pre.evidence_summary
            f["verification_status"]   = "PRESCREEN"
            if pre.verdict == Verdict.FALSE_POSITIVE and pre.confidence >= _FP_SUPPRESS_THRESHOLD:
                f["include_in_report"] = False
            fp += 1
            continue

        code = (f.get('context_window') or f.get('line_content') or f.get('code_snippet') or '')
        class_r = run_class_engine(f, code)
        taint_r = trace_taint(code, f)
        ensemble = combine_ensemble(f, class_r, taint_r, None)

        f["ai_verdict"]            = ensemble.verdict.value
        f["ai_confidence"]         = ensemble.confidence
        f["ai_reasoning"]          = ensemble.reasoning
        f["ai_evidence"]           = ensemble.evidence_summary
        f["verification_status"]   = "HEURISTIC"

        if ensemble.verdict == Verdict.TRUE_POSITIVE:
            tp += 1
        elif ensemble.verdict == Verdict.FALSE_POSITIVE:
            fp += 1
            if ensemble.confidence >= _FP_SUPPRESS_THRESHOLD:
                f["include_in_report"] = False
        else:
            unc += 1

    total = tp + fp + unc
    log.info("[Heuristic] %d findings — TP:%d FP:%d UNC:%d", total, tp, fp, unc)
    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Main Entry Point
# ─────────────────────────────────────────────────────────────────────────────

def verify_findings_with_ollama(
    findings:    list[dict],
    model:       str = _DEFAULT_MODEL,
    max_workers: int = None,
) -> list[dict]:
    """
    Verify each finding with the four-layer pipeline:
      Layer 0 → Pre-screen
      Layer 1 → Class Engine
      Layer 2 → Taint Tracer
      Layer 3 → LLM CoT (only for UNCERTAIN or conflicting class/taint)
      Ensemble → Weighted verdict

    Falls back to heuristic (Layer 0+1+2) if Ollama is unavailable.
    """
    if not findings:
        return findings

    for f in findings:
        if not f.get("verification_status"):
            f["verification_status"] = "UNVERIFIED"

    # ── Check Ollama availability ─────────────────────────────────────────────
    ollama_available = _ensure_ollama_running()
    if ollama_available and not _model_available(model):
        # Try fallback model
        if _model_available(_FALLBACK_MODEL):
            log.info("[Ollama] %s not available, using fallback %s", model, _FALLBACK_MODEL)
            model = _FALLBACK_MODEL
        else:
            log.warning("[Ollama] Neither %s nor %s available — heuristic only", model, _FALLBACK_MODEL)
            ollama_available = False

    if not ollama_available:
        log.info("[Ollama] Not available — running heuristic pipeline")
        return classify_findings_heuristic(findings)

    log.info("[Ollama] Starting 4-layer pipeline with model=%s", model)

    # ── Pre-screen pass ───────────────────────────────────────────────────────
    prescreen_count = 0
    for f in findings:
        if f.get("ai_verdict") and f["ai_verdict"] != Verdict.UNCERTAIN.value:
            continue
        pre = prescreen(f)
        if pre:
            f["ai_verdict"]            = pre.verdict.value
            f["ai_confidence"]         = pre.confidence
            f["ai_reasoning"]          = pre.reasoning
            f["ai_evidence"]           = pre.evidence_summary
            f["verification_status"]   = "PRESCREEN"
            if pre.verdict == Verdict.FALSE_POSITIVE and pre.confidence >= _FP_SUPPRESS_THRESHOLD:
                f["include_in_report"] = False
            prescreen_count += 1

    if prescreen_count:
        log.info("[Prescreen] Auto-classified %d findings as obvious FP", prescreen_count)
        print(f"[AI] Pre-screen: {prescreen_count} obvious false positives filtered.")

    # ── Class Engine + Taint pass (ALL remaining findings) ───────────────────
    # Run these synchronously — they're fast (no I/O)
    for f in findings:
        if f.get("ai_verdict") and f["ai_verdict"] != Verdict.UNCERTAIN.value:
            continue
        code = (f.get('context_window') or f.get('line_content') or f.get('code_snippet') or '')
        f['_class_result'] = run_class_engine(f, code)
        f['_taint_result'] = trace_taint(code, f)

    # ── Determine LLM candidates ──────────────────────────────────────────────
    # Send to LLM only if:
    # (a) class engine is UNCERTAIN or low-confidence, OR
    # (b) class engine and taint tracer disagree, OR
    # (c) high-severity finding where we want extra confirmation
    candidates = []
    for f in findings:
        if f.get("ai_verdict") and f["ai_verdict"] != Verdict.UNCERTAIN.value:
            continue
        class_r: ClassEngineResult = f.get('_class_result')
        taint_r: TaintResult       = f.get('_taint_result')
        if class_r is None:
            continue

        ml_conf = f.get('ml_confidence')
        if ml_conf is not None and float(ml_conf) < _MIN_ML_CONFIDENCE:
            continue

        # Always send to LLM if class engine is uncertain or low-confidence
        needs_llm = (
            class_r.verdict == Verdict.UNCERTAIN or
            class_r.confidence < 0.60 or
            # Class says FP but taint says source reaches sink — send for adjudication
            (class_r.verdict == Verdict.FALSE_POSITIVE and
             taint_r.has_user_source and taint_r.reaches_sink) or
            # Class says TP but taint finds no source — send for adjudication
            (class_r.verdict == Verdict.TRUE_POSITIVE and not taint_r.has_user_source) or
            # High severity always gets LLM review
            (f.get('severity') or '').upper() in ('CRITICAL', 'HIGH')
        )
        if needs_llm:
            candidates.append(f)

    candidates = candidates[:_MAX_FINDINGS]

    workers = max_workers if max_workers and max_workers > 0 else _PARALLEL_WORKERS
    total   = len(candidates)

    tp_count = fp_count = unc_count = 0

    if candidates:
        log.info("[Ollama] Sending %d/%d findings to LLM (workers=%d)", total, len(findings), workers)
        print(f"[AI] Verifying {total} findings with LLM ({workers} workers)…")

        def _verify_one(finding: dict, index: int) -> dict:
            file_name = (finding.get("file_path") or "?").split("/")[-1]
            line_num  = finding.get("line_number", "?")
            vuln_type = (
                finding.get("type") or finding.get("vuln_type") or
                finding.get("scan_type") or "unknown"
            )
            print(f"  [AI {index}/{total}] {file_name}:{line_num} — {vuln_type}")

            class_r: ClassEngineResult = finding.get('_class_result') or run_class_engine(finding, '')
            taint_r: TaintResult       = finding.get('_taint_result') or TaintResult()

            # ── Layer 2.5: GNN TP/FP Classifier ─────────────────────────────
            gnn_score_v: Optional[float] = None
            try:
                from core.gnn_inference import score_finding as _gnn_sf, get_inference_engine as _gnn_eng
                gnn_score_v = _gnn_sf(finding)
                finding["gnn_tp_score"] = round(gnn_score_v, 4)
                _eng = _gnn_eng()
                log.debug("[GNN-Layer] score=%.3f model_loaded=%s f1=%.3f",
                          gnn_score_v, _eng.model_loaded, _eng.model_f1)
            except Exception as _ge:
                log.debug("[GNN-Layer] Skipped: %s", _ge)

            # Build CoT prompt
            prompt = _build_cot_prompt(finding, class_r, taint_r)
            raw    = _call_ollama(model, prompt)

            llm_r: Optional[LLMResult] = None
            if raw:
                llm_r = parse_llm_response(raw)
                icon  = {"TRUE_POSITIVE": "🔴", "FALSE_POSITIVE": "🟢", "UNCERTAIN": "🟡"}.get(llm_r.verdict.value, "?")
                print(f"  [AI {index}/{total}] {icon} LLM={llm_r.verdict.value} ({llm_r.confidence:.0%}) | {llm_r.reasoning[:100]}")
            else:
                print(f"  [AI {index}/{total}] ⚠ Empty LLM response — falling back to ensemble without LLM")

            # Ensemble (now 4-layer: Class + Taint + GNN + LLM)
            ensemble = combine_ensemble(finding, class_r, taint_r, llm_r, gnn_score=gnn_score_v)

            finding["ai_verdict"]            = ensemble.verdict.value
            finding["ai_confidence"]         = ensemble.confidence
            finding["ai_reasoning"]          = ensemble.reasoning
            finding["ai_evidence"]           = ensemble.evidence_summary
            finding["verification_status"]   = ensemble.verification_status

            # Sub-answers for auditability
            if llm_r and llm_r.sub_answers:
                finding["ai_cot_answers"] = llm_r.sub_answers

            if ensemble.verdict == Verdict.FALSE_POSITIVE and ensemble.confidence >= _FP_SUPPRESS_THRESHOLD:
                finding["include_in_report"] = False

            # Auto-learn FP pattern
            if (ensemble.verdict == Verdict.FALSE_POSITIVE and
                    ensemble.confidence >= _AI_LEARN_THRESHOLD):
                try:
                    from core.fp_feedback_engine import record_fp_feedback as _rfp
                    from api.db import SessionLocal as _SL
                    _db = _SL()
                    try:
                        _rfp(finding, user_id=0,
                             reason=f"[AI-auto] {ensemble.reasoning[:200]}", db=_db)
                        _db.commit()
                    except Exception:
                        _db.rollback()
                    finally:
                        _db.close()
                except Exception as _le:
                    log.debug("[Ollama] FP auto-learn failed: %s", _le)

            # GNN self-learning: record ensemble verdict as ground-truth label
            # (only when finding has a DB id — i.e. it was persisted before verification)
            _fid = finding.get("id") or finding.get("db_id")
            if _fid and ensemble.verdict != Verdict.UNCERTAIN:
                try:
                    from api.db import SessionLocal as _SL2, GNNLabel as _GL
                    from datetime import datetime, timezone
                    _db2 = _SL2()
                    try:
                        _lbl = 1 if ensemble.verdict == Verdict.TRUE_POSITIVE else 0
                        _db2.add(_GL(
                            finding_id=_fid,
                            label=_lbl,
                            source="ai_ensemble",
                            recorded_at=datetime.now(timezone.utc),
                        ))
                        _db2.commit()
                    except Exception:
                        _db2.rollback()
                    finally:
                        _db2.close()
                except Exception as _lbl_e:
                    log.debug("[Ollama] GNNLabel record failed: %s", _lbl_e)

            return finding

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_verify_one, f, i): f
                for i, f in enumerate(candidates, 1)
            }
            for future in as_completed(futures):
                try:
                    result = future.result(timeout=_LLM_TIMEOUT_SEC)
                    v = result.get("ai_verdict", Verdict.UNCERTAIN.value)
                    if v == Verdict.TRUE_POSITIVE.value:
                        tp_count += 1
                    elif v == Verdict.FALSE_POSITIVE.value:
                        fp_count += 1
                    else:
                        unc_count += 1
                except Exception as exc:
                    log.warning("[Ollama] Worker error: %s", exc)
                    unc_count += 1

    # ── Handle findings that skipped LLM (class engine gave high-confidence verdict) ──
    direct_count = 0
    for f in findings:
        if f.get("verification_status") in ("PRESCREEN", "AI_VERIFIED",
                                              "CLASS_VETO", "TAINT_CLEAR"):
            continue
        if f.get("ai_verdict") and f["ai_verdict"] != Verdict.UNCERTAIN.value:
            continue
        class_r: ClassEngineResult = f.get('_class_result')
        taint_r: TaintResult       = f.get('_taint_result')
        if class_r is None:
            continue

        # Layer 2.5: GNN score for direct (non-LLM) path
        _gnn_s: Optional[float] = None
        try:
            from core.gnn_inference import score_finding as _gnn_sf2
            _gnn_s = _gnn_sf2(f)
            f["gnn_tp_score"] = round(_gnn_s, 4)
        except Exception:
            pass

        ensemble = combine_ensemble(f, class_r, taint_r, None, gnn_score=_gnn_s)
        f["ai_verdict"]            = ensemble.verdict.value
        f["ai_confidence"]         = ensemble.confidence
        f["ai_reasoning"]          = ensemble.reasoning
        f["ai_evidence"]           = ensemble.evidence_summary
        f["verification_status"]   = ensemble.verification_status

        if ensemble.verdict == Verdict.FALSE_POSITIVE and ensemble.confidence >= _FP_SUPPRESS_THRESHOLD:
            f["include_in_report"] = False

        if ensemble.verdict == Verdict.TRUE_POSITIVE:
            tp_count += 1
        elif ensemble.verdict == Verdict.FALSE_POSITIVE:
            fp_count += 1
        else:
            unc_count += 1
        direct_count += 1

    # Clean up internal state keys
    for f in findings:
        f.pop('_class_result', None)
        f.pop('_taint_result', None)

    print(f"[AI] Done — 🔴 TP:{tp_count} | 🟢 FP:{fp_count} | 🟡 UNCERTAIN:{unc_count}")
    log.info("[Ollama] Done — TP:%d FP:%d UNC:%d (prescreen:%d direct:%d llm:%d)",
             tp_count, fp_count, unc_count, prescreen_count, direct_count, total)

    return findings