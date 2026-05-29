"""
jinject.py — Deep SAST Injection & Vulnerability Scanner
=========================================================
A concrete, production-grade static analysis engine for detecting injection
vulnerabilities in Python and JavaScript source code.

Covers:
  • SQL Injection (raw execute, SQLAlchemy, Django ORM, PyMongo)
  • Command Injection (os.system, subprocess, paramiko, popen variants)
  • Code Injection (eval, exec, compile, __import__)
  • Path Traversal (open, send_file, os.path ops)
  • Server-Side Template Injection (Jinja2, Mako, Chameleon)
  • Insecure Deserialization (pickle, yaml, marshal, shelve, jsonpickle)
  • XSS (innerHTML, document.write, jQuery .html())
  • SSRF (requests.get/post with user input)
  • LDAP Injection
  • XML/XXE Injection
  • Header Injection
  • Open Redirect
  • NoSQL Injection (MongoDB operators in user input)

Architecture:
  • AST-based analysis for Python (not just regex)
  • Taint tracking: traces user-controlled values through assignments
  • Dataflow analysis: follows variables across function boundaries (intra-proc)
  • Regex fallback for patterns that are hard to express in AST
  • Configurable rule engine loaded from JSON
  • Rich finding objects with line numbers, snippet, taint chain, remediation
  • CLI with per-file, per-rule, and severity filtering
  • Exit code 1 if any HIGH/CRITICAL findings
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import textwrap
import argparse
import hashlib
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Enumerations & Constants
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}[self.value]

    def __lt__(self, other: "Severity") -> bool:
        return self.rank < other.rank

    def color(self) -> str:
        return {
            "INFO":     "\033[36m",
            "LOW":      "\033[32m",
            "MEDIUM":   "\033[33m",
            "HIGH":     "\033[31m",
            "CRITICAL": "\033[1;31m",
        }[self.value]

RESET = "\033[0m"
BOLD  = "\033[1m"

# ---------------------------------------------------------------------------
# Taint Sources — symbols that introduce user-controlled data
# ---------------------------------------------------------------------------

# Python taint sources: attribute chains considered tainted
PYTHON_TAINT_SOURCES: Set[Tuple[str, ...]] = {
    # Flask / Werkzeug
    ("request", "args"),
    ("request", "args", "get"),
    ("request", "form"),
    ("request", "form", "get"),
    ("request", "values"),
    ("request", "values", "get"),
    ("request", "json"),
    ("request", "data"),
    ("request", "files"),
    ("request", "cookies"),
    ("request", "headers"),
    ("request", "get_json"),
    ("request", "environ"),
    # Django
    ("request", "GET"),
    ("request", "POST"),
    ("request", "body"),
    ("request", "META"),
    ("request", "COOKIES"),
    ("request", "FILES"),
    # FastAPI / Starlette (parameters come via function args named after query params)
    # We track those through function parameter annotation hints
    # Stdlib / generic
    ("sys", "argv"),
    ("os", "environ"),
    ("os", "getenv"),
    # input() built-in
    ("input",),
    # Tornado
    ("self", "get_argument"),
    ("self", "get_arguments"),
    ("self", "request", "arguments"),
    ("self", "request", "body"),
    # aiohttp
    ("request", "rel_url", "query"),
    ("request", "match_info"),
}

# Names of built-in / top-level taint-source functions
TAINT_SOURCE_CALLS: Set[str] = {"input", "getenv", "get_argument", "get_arguments"}

# ---------------------------------------------------------------------------
# Sink Definitions — what we are looking for
# ---------------------------------------------------------------------------

@dataclass
class SinkRule:
    rule_id: str
    owasp: str
    severity: Severity
    confidence: float
    description: str
    recommendation: str
    # Python AST sinks: list of (module_path, method) or bare function names
    # e.g. ("cursor", "execute"), ("os", "system"), ("subprocess", "run")
    python_sinks: List[Tuple[str, ...]] = field(default_factory=list)
    # attribute chains that themselves are sinks (assignments)
    python_sink_attrs: List[Tuple[str, ...]] = field(default_factory=list)
    # Regex patterns as fallback (applied to raw source lines)
    patterns: List[str] = field(default_factory=list)
    # Language scope
    language: str = "python"  # "python", "javascript", "both"


# Full built-in ruleset
BUILTIN_RULES: List[SinkRule] = [

    # ── SQL Injection ──────────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-SQLI-001",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.90,
        description="SQL Injection via cursor.execute() with string concatenation or formatting",
        recommendation="Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', [val])",
        python_sinks=[
            ("cursor", "execute"), ("cursor", "executemany"),
            ("conn", "execute"), ("connection", "execute"),
            ("db", "execute"), ("engine", "execute"),
            ("session", "execute"),
        ],
        patterns=[
            r'execute\s*\(\s*["\'].*["\']\s*[+%]',
            r'execute\s*\(\s*f["\']',
            r'execute\s*\(.*\.format\s*\(',
            r'execute\s*\(.*%\s*\(',
        ],
    ),
    SinkRule(
        rule_id="A03-SQLI-002",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.85,
        description="SQL Injection via SQLAlchemy text()/raw()/filter() with dynamic string",
        recommendation="Use bound parameters: db.execute(text('SELECT … WHERE id=:id'), {'id': val})",
        python_sinks=[
            ("db", "session", "execute"),
            ("session", "execute"),
        ],
        patterns=[
            r'\btext\s*\(\s*["\'].*["\']\s*[+%]',
            r'\btext\s*\(\s*f["\']',
            r'\.raw\s*\(\s*f["\']',
            r'\.raw\s*\(.*[+%]',
            r'\.filter\s*\(.*[+%]',
        ],
    ),
    SinkRule(
        rule_id="A03-SQLI-003",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.82,
        description="SQL Injection via Django ORM .raw() or Manager.query() with dynamic string",
        recommendation="Use Django ORM filter() with keyword arguments; avoid .raw() with user input",
        python_sinks=[],
        patterns=[
            r'\.raw\s*\(\s*["\'].*[+%]',
            r'\.raw\s*\(\s*f["\']',
            r'objects\s*\.\s*raw\s*\(',
            r'\.extra\s*\(.*where.*[+%]',
            r'\.extra\s*\(.*where.*f["\']',
        ],
    ),
    SinkRule(
        rule_id="A03-SQLI-004",
        owasp="A03",
        severity=Severity.MEDIUM,
        confidence=0.75,
        description="Potential SQL Injection: string formatting used near SQL keywords",
        recommendation="Always use parameterized queries; never build SQL strings with user data",
        python_sinks=[],
        patterns=[
            r'(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\s+.*[+%]\s*\w',
            r'(?:SELECT|INSERT|UPDATE|DELETE)\s+.*f["\']',
            r'(?:SELECT|INSERT|UPDATE|DELETE)\s+.*\.format\s*\(',
        ],
    ),

    # ── Command Injection ──────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-CMD-001",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.92,
        description="Command Injection via os.system() with user-controlled input",
        recommendation="Use subprocess.run([cmd, arg], shell=False) with a list — never pass user input to os.system()",
        python_sinks=[("os", "system"), ("os", "popen"), ("os", "popen2"),
                      ("os", "popen3"), ("os", "popen4"), ("os", "startfile")],
        patterns=[
            r'os\.system\s*\(\s*f["\']',
            r'os\.system\s*\(.*[+%]',
            r'os\.popen\s*\(\s*f["\']',
            r'os\.popen\s*\(.*[+%]',
        ],
    ),
    SinkRule(
        rule_id="A03-CMD-002",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.90,
        description="Command Injection via subprocess with shell=True and user-controlled input",
        recommendation="Use subprocess.run([cmd, arg1, arg2], shell=False). Never combine shell=True with user data.",
        python_sinks=[("subprocess", "run"), ("subprocess", "call"),
                      ("subprocess", "check_call"), ("subprocess", "check_output"),
                      ("subprocess", "Popen")],
        patterns=[
            r'subprocess\.\w+\s*\(.*shell\s*=\s*True',
            r'subprocess\.\w+\s*\(\s*f["\']',
            r'subprocess\.\w+\s*\(.*[+%].*shell',
            r'Popen\s*\(.*shell\s*=\s*True',
        ],
    ),
    SinkRule(
        rule_id="A03-CMD-003",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.88,
        description="Command Injection via paramiko exec_command() with user-controlled input",
        recommendation="Sanitize and validate all command strings before passing to remote exec; prefer structured APIs",
        python_sinks=[("channel", "exec_command"), ("client", "exec_command"),
                      ("ssh", "exec_command")],
        patterns=[
            r'exec_command\s*\(\s*f["\']',
            r'exec_command\s*\(.*[+%]',
        ],
    ),
    SinkRule(
        rule_id="A03-CMD-004",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.80,
        description="Potential Command Injection via shlex/commands module with user input",
        recommendation="Validate and whitelist allowed commands; never interpolate user data into shell strings",
        python_sinks=[("commands", "getoutput"), ("commands", "getstatusoutput")],
        patterns=[
            r'commands\.getoutput\s*\(.*[+%f]',
            r'shlex\.split\s*\(.*request\.',
            r'shlex\.split\s*\(.*input\s*\(',
        ],
    ),

    # ── Code Injection ─────────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-CODE-001",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.95,
        description="Code Injection via eval() with user-controlled input",
        recommendation="Never pass user input to eval(). Use ast.literal_eval() for safe literal parsing.",
        python_sinks=[("eval",), ("builtins", "eval")],
        patterns=[
            r'\beval\s*\(.*request\.',
            r'\beval\s*\(.*input\s*\(',
            r'\beval\s*\(.*sys\.argv',
            r'\beval\s*\(.*os\.environ',
        ],
    ),
    SinkRule(
        rule_id="A03-CODE-002",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.95,
        description="Code Injection via exec() with user-controlled input",
        recommendation="Never pass user input to exec(). Restructure code to avoid dynamic execution.",
        python_sinks=[("exec",), ("builtins", "exec")],
        patterns=[
            r'\bexec\s*\(.*request\.',
            r'\bexec\s*\(.*input\s*\(',
            r'\bexec\s*\(.*sys\.argv',
        ],
    ),
    SinkRule(
        rule_id="A03-CODE-003",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.88,
        description="Code Injection via compile() with user-controlled input",
        recommendation="Never compile user-controlled strings. Use safe data parsing libraries.",
        python_sinks=[("compile",)],
        patterns=[
            r'\bcompile\s*\(.*request\.',
            r'\bcompile\s*\(.*input\s*\(',
        ],
    ),
    SinkRule(
        rule_id="A03-CODE-004",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Dynamic import injection via __import__() or importlib with user input",
        recommendation="Whitelist allowed module names; never import from user-supplied strings",
        python_sinks=[("__import__",), ("importlib", "import_module")],
        patterns=[
            r'__import__\s*\(.*request\.',
            r'__import__\s*\(.*input\s*\(',
            r'importlib\.import_module\s*\(.*request\.',
            r'importlib\.import_module\s*\(.*input\s*\(',
        ],
    ),

    # ── Path Traversal ─────────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-PATH-001",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Path Traversal: user-controlled value used in open() or file path construction",
        recommendation=(
            "Use werkzeug.utils.secure_filename() + a fixed base dir. "
            "Always call os.path.realpath() and verify it starts with the allowed prefix."
        ),
        python_sinks=[("open",), ("io", "open"), ("pathlib", "Path"),
                      ("builtins", "open")],
        patterns=[
            r'\bopen\s*\(.*request\.',
            r'\bopen\s*\(.*\+',
            r'\bopen\s*\(\s*f["\']',
            r'os\.path\.join\s*\(.*request\.',
            r'send_file\s*\(.*request\.',
            r'send_from_directory\s*\(.*request\.',
        ],
    ),
    SinkRule(
        rule_id="A03-PATH-002",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.88,
        description="Path Traversal: f-string with request parameter used as file path",
        recommendation="Sanitize filenames with secure_filename(); restrict to a safe base directory",
        python_sinks=[],
        patterns=[
            r'\bopen\s*\(\s*f["\'].*\{.*request\.',
            r'\bopen\s*\(\s*f["\'].*\{.*args',
            r'\bopen\s*\(\s*f["\'].*\{.*params',
            r'Path\s*\(\s*f["\'].*\{.*request\.',
        ],
    ),

    # ── SSTI ───────────────────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-SSTI-001",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.93,
        description="Server-Side Template Injection: user input in render_template_string()",
        recommendation="Use render_template() with static template files, never render_template_string() with user data",
        python_sinks=[("flask", "render_template_string"), ("render_template_string",),
                      ("jinja2", "Template")],
        patterns=[
            r'render_template_string\s*\(.*request\.',
            r'render_template_string\s*\(.*[+%]',
            r'render_template_string\s*\(\s*f["\']',
            r'jinja2\.Template\s*\(.*request\.',
            r'Environment\s*\(.*\)\s*\.from_string\s*\(.*request\.',
        ],
    ),
    SinkRule(
        rule_id="A03-SSTI-002",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.88,
        description="SSTI via Mako/Chameleon template rendering with user-controlled string",
        recommendation="Never pass user-controlled strings to Template(); use static template files",
        python_sinks=[("mako", "template", "Template"), ("chameleon", "PageTemplate")],
        patterns=[
            r'mako\.template\.Template\s*\(.*request\.',
            r'Template\s*\(.*request\.\w+\)',
            r'PageTemplate\s*\(.*request\.',
        ],
    ),

    # ── Insecure Deserialization ───────────────────────────────────────────
    SinkRule(
        rule_id="A03-DESER-001",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.90,
        description="Insecure Deserialization via pickle.loads() with user-controlled data",
        recommendation="Never deserialize pickle data from untrusted sources. Use JSON instead.",
        python_sinks=[("pickle", "loads"), ("pickle", "load"),
                      ("_pickle", "loads"), ("cPickle", "loads"),
                      ("dill", "loads")],
        patterns=[
            r'pickle\.loads\s*\(.*request\.',
            r'pickle\.load\s*\(.*request\.',
            r'cPickle\.loads\s*\(.*request\.',
            r'dill\.loads\s*\(.*request\.',
        ],
    ),
    SinkRule(
        rule_id="A03-DESER-002",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.88,
        description="Insecure Deserialization via yaml.load() without SafeLoader",
        recommendation="Use yaml.safe_load() instead of yaml.load(). Never pass user data to yaml.load().",
        python_sinks=[("yaml", "load")],
        patterns=[
            r'yaml\.load\s*\([^)]*\)(?!.*safe_load)',
            r'yaml\.load\s*\(.*Loader\s*=\s*None',
            r'yaml\.load\s*\(.*request\.',
            r'yaml\.load\s*\(.*input\s*\(',
        ],
    ),
    SinkRule(
        rule_id="A03-DESER-003",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Insecure Deserialization via marshal.loads() with user data",
        recommendation="Never use marshal with untrusted input; prefer json or safe data formats",
        python_sinks=[("marshal", "loads"), ("marshal", "load")],
        patterns=[
            r'marshal\.loads\s*\(.*request\.',
            r'marshal\.load\s*\(.*request\.',
        ],
    ),
    SinkRule(
        rule_id="A03-DESER-004",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.82,
        description="Insecure Deserialization via shelve or jsonpickle with user input",
        recommendation="Avoid jsonpickle/shelve with untrusted data; use json.loads() for safe parsing",
        python_sinks=[("jsonpickle", "decode"), ("shelve", "open")],
        patterns=[
            r'jsonpickle\.decode\s*\(.*request\.',
            r'jsonpickle\.decode\s*\(.*input\s*\(',
        ],
    ),

    # ── SSRF ───────────────────────────────────────────────────────────────
    SinkRule(
        rule_id="A10-SSRF-001",
        owasp="A10",
        severity=Severity.HIGH,
        confidence=0.85,
        description="SSRF: requests.get/post/put/delete with user-controlled URL",
        recommendation=(
            "Validate and whitelist allowed URL schemes and hosts. "
            "Use an allowlist; block internal IP ranges (10.x, 172.16.x, 192.168.x, 127.x, ::1)."
        ),
        python_sinks=[("requests", "get"), ("requests", "post"), ("requests", "put"),
                      ("requests", "delete"), ("requests", "request"), ("requests", "head"),
                      ("httpx", "get"), ("httpx", "post"), ("aiohttp", "ClientSession"),
                      ("urllib", "request", "urlopen"), ("urllib2", "urlopen")],
        patterns=[
            r'requests\.\w+\s*\(.*request\.',
            r'requests\.\w+\s*\(\s*f["\']',
            r'requests\.\w+\s*\(.*[+%].*(?:url|URL|href)',
            r'urllib\.request\.urlopen\s*\(.*request\.',
            r'httpx\.\w+\s*\(.*request\.',
        ],
    ),

    # ── Header Injection ───────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-HEADER-001",
        owasp="A03",
        severity=Severity.MEDIUM,
        confidence=0.75,
        description="HTTP Header Injection: user-controlled value set as response header",
        recommendation="Strip or encode CRLF (\\r\\n) characters from any value placed in response headers",
        python_sinks=[],
        patterns=[
            r'response\.headers\s*\[.*\]\s*=.*request\.',
            r'make_response\s*\(.*\)\s*.*headers\s*\[.*\]\s*=.*request\.',
            r'headers\s*\[\s*["\'].*["\']\s*\]\s*=.*request\.',
            r'set_cookie\s*\(.*request\.',
        ],
    ),

    # ── Open Redirect ──────────────────────────────────────────────────────
    SinkRule(
        rule_id="A01-REDIRECT-001",
        owasp="A01",
        severity=Severity.MEDIUM,
        confidence=0.80,
        description="Open Redirect: user-controlled value passed to redirect()",
        recommendation="Validate redirect targets against an allowlist; never redirect to arbitrary user-supplied URLs",
        python_sinks=[("flask", "redirect"), ("redirect",), ("HttpResponseRedirect",),
                      ("HttpResponsePermanentRedirect",)],
        patterns=[
            r'redirect\s*\(.*request\.',
            r'redirect\s*\(.*request\.args',
            r'redirect\s*\(.*request\.form',
            r'HttpResponseRedirect\s*\(.*request\.',
        ],
    ),

    # ── LDAP Injection ─────────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-LDAP-001",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.80,
        description="LDAP Injection: user input used in LDAP search filter string",
        recommendation=(
            "Use ldap3's escape_filter_chars() or equivalent to sanitize input. "
            "Construct filters with safe escaping, not string concatenation."
        ),
        python_sinks=[("ldap", "search"), ("ldap3", "Connection")],
        patterns=[
            r'ldap.*search.*\(.*request\.',
            r'ldap.*search.*\(.*\+',
            r'search_filter\s*=.*request\.',
            r'search_filter\s*=.*f["\']',
        ],
    ),

    # ── XML / XXE Injection ────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-XXE-001",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.82,
        description="XXE Injection: XML parsed from user input without disabling external entities",
        recommendation=(
            "Use defusedxml library instead of xml.etree or lxml. "
            "If using lxml, set resolve_entities=False and no_network=True."
        ),
        python_sinks=[("xml", "etree", "ElementTree", "fromstring"),
                      ("xml", "etree", "ElementTree", "parse"),
                      ("lxml", "etree", "fromstring"),
                      ("lxml", "etree", "parse")],
        patterns=[
            r'xml\.etree\.ElementTree\.fromstring\s*\(.*request\.',
            r'xml\.etree\.ElementTree\.parse\s*\(.*request\.',
            r'lxml\.etree\.fromstring\s*\(.*request\.',
            r'etree\.fromstring\s*\(.*request\.',
            r'etree\.parse\s*\(.*request\.',
            r'minidom\.parseString\s*\(.*request\.',
        ],
    ),

    # ── NoSQL Injection ────────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-NOSQL-001",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.80,
        description="NoSQL Injection: MongoDB query operators ($$) passed from user-controlled input",
        recommendation=(
            "Validate and sanitize MongoDB query inputs. "
            "Use schema validation libraries (marshmallow, pydantic). "
            "Reject any input containing MongoDB operators like $where, $gt, $regex."
        ),
        python_sinks=[],
        patterns=[
            r'find\s*\(.*request\.',
            r'find_one\s*\(.*request\.',
            r'aggregate\s*\(.*request\.',
            r'update\s*\(.*request\.',
            r'delete\s*\(.*request\.',
            r'pymongo.*find.*\{.*request\.',
        ],
    ),

    # ── JavaScript — XSS ──────────────────────────────────────────────────
    SinkRule(
        rule_id="A03-XSS-001",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.90,
        description="XSS: user input assigned to innerHTML / outerHTML",
        recommendation="Use textContent instead of innerHTML, or sanitize with DOMPurify before assignment",
        language="javascript",
        python_sinks=[],
        patterns=[
            r'innerHTML\s*=\s*.*req\.',
            r'innerHTML\s*=\s*.*req\[',
            r'innerHTML\s*\+=.*req\.',
            r'outerHTML\s*=\s*.*req\.',
            r'innerHTML\s*=\s*.*params\.',
            r'innerHTML\s*=\s*.*query\.',
        ],
    ),
    SinkRule(
        rule_id="A03-XSS-002",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.88,
        description="XSS: user input in document.write() or jQuery .html()",
        recommendation="Avoid document.write() with user data; use DOMPurify.sanitize() before .html()",
        language="javascript",
        python_sinks=[],
        patterns=[
            r'document\.write\s*\(.*req\.',
            r'document\.writeln\s*\(.*req\.',
            r'\.html\s*\(.*req\.',
            r'\.html\s*\(.*params\.',
            r'\$\s*\(.*\)\.html\s*\(',
        ],
    ),
    SinkRule(
        rule_id="A03-EVAL-001",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.95,
        description="Code Injection: eval() or new Function() with user input in JavaScript",
        recommendation="Never use eval() with user input. Use JSON.parse() for data parsing.",
        language="javascript",
        python_sinks=[],
        patterns=[
            r'eval\s*\(.*req\.',
            r'eval\s*\(.*req\[',
            r'eval\s*\(.*params\.',
            r'new\s+Function\s*\(.*req\.',
            r'new\s+Function\s*\(.*params\.',
        ],
    ),
    SinkRule(
        rule_id="A03-XSS-003",
        owasp="A03",
        severity=Severity.MEDIUM,
        confidence=0.75,
        description="XSS: user input in href/src/action attribute via DOM manipulation",
        recommendation="Validate URLs and escape user data before inserting into href/src/action attributes",
        language="javascript",
        python_sinks=[],
        patterns=[
            r'\.setAttribute\s*\(\s*["\'](?:href|src|action)["\'].*req\.',
            r'location\.href\s*=\s*.*req\.',
            r'location\.replace\s*\(.*req\.',
            r'window\.location\s*=\s*.*req\.',
        ],
    ),
]


# ---------------------------------------------------------------------------
# Finding — represents a single detected vulnerability
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    rule_id: str
    owasp: str
    severity: Severity
    confidence: float
    description: str
    recommendation: str
    file_path: str
    line_no: int
    col_no: int
    snippet: str
    taint_chain: List[str] = field(default_factory=list)
    match_context: str = ""

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}:{self.file_path}:{self.line_no}:{self.snippet}"
        return hashlib.sha1(raw.encode()).hexdigest()[:12]

    def format(self, use_color: bool = True) -> str:
        sev = self.severity
        c = sev.color() if use_color else ""
        r = RESET if use_color else ""
        b = BOLD if use_color else ""

        chain_str = ""
        if self.taint_chain:
            chain_str = "\n    Taint : " + " → ".join(self.taint_chain)

        snippet_fmt = self.snippet.strip()
        if len(snippet_fmt) > 120:
            snippet_fmt = snippet_fmt[:117] + "..."

        return (
            f"\n{b}{c}[{sev.value}]{r} {b}{self.rule_id}{r} ({self.owasp})\n"
            f"  File   : {self.file_path}:{self.line_no}\n"
            f"  Issue  : {self.description}\n"
            f"  Code   : {snippet_fmt}{chain_str}\n"
            f"  Fix    : {self.recommendation}\n"
            f"  ID     : {self.fingerprint}  (confidence {self.confidence:.0%})\n"
        )


# ---------------------------------------------------------------------------
# Taint Tracker — intra-procedural dataflow for Python AST
# ---------------------------------------------------------------------------

def _attr_chain(node: ast.expr) -> Optional[Tuple[str, ...]]:
    """Recursively extract attribute chain from AST node.
    E.g. request.args.get → ('request', 'args', 'get')
    """
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        parent = _attr_chain(node.value)
        if parent is not None:
            return parent + (node.attr,)
    return None


def _is_taint_source(node: ast.expr) -> bool:
    """Return True if the AST expression is a known taint source."""
    chain = _attr_chain(node)
    if chain is None:
        return False
    # Exact match or prefix match for longer chains
    for source in PYTHON_TAINT_SOURCES:
        if chain == source or chain[:len(source)] == source:
            return True
    # Also check bare Call nodes like input(...)
    return False


def _call_chain(node: ast.expr) -> Optional[Tuple[str, ...]]:
    """Extract attribute chain from a Call node's func."""
    if isinstance(node, ast.Call):
        return _attr_chain(node.func)
    return None


def _is_taint_source_call(node: ast.expr) -> bool:
    """Return True if the node is a call to a taint-source function."""
    if not isinstance(node, ast.Call):
        return False
    chain = _attr_chain(node.func)
    if chain is None:
        return False
    for source in PYTHON_TAINT_SOURCES:
        if chain == source or chain[:len(source)] == source:
            return True
    # bare name call
    if isinstance(node.func, ast.Name) and node.func.id in TAINT_SOURCE_CALLS:
        return True
    return False


class TaintTracker:
    """
    Tracks which variable names are tainted (user-controlled) within a
    Python AST function/module scope. Walk the AST once and record:
      - assignments where RHS is tainted → LHS name becomes tainted
      - augmented assignments
      - f-string composition
      - string concatenation / formatting
    """

    def __init__(self) -> None:
        # name → list of source descriptions
        self.tainted_names: Dict[str, List[str]] = {}

    def mark(self, name: str, origin: str) -> None:
        if name not in self.tainted_names:
            self.tainted_names[name] = []
        self.tainted_names[name].append(origin)

    def is_tainted(self, node: ast.expr) -> bool:
        """Return True if expression node is tainted."""
        if _is_taint_source(node) or _is_taint_source_call(node):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.tainted_names
        if isinstance(node, ast.BinOp):  # string concat / %
            return self.is_tainted(node.left) or self.is_tainted(node.right)
        if isinstance(node, ast.JoinedStr):  # f-string
            for val in node.values:
                if isinstance(val, ast.FormattedValue) and self.is_tainted(val.value):
                    return True
        if isinstance(node, ast.Call):
            # .format(), str(), or other passthrough
            chain = _attr_chain(node.func)
            if chain and chain[-1] == "format" and self.is_tainted(node.func.value if hasattr(node.func, "value") else node.func):
                return True
            # any tainted arg
            for arg in node.args:
                if self.is_tainted(arg):
                    return True
            for kw in node.keywords:
                if self.is_tainted(kw.value):
                    return True
            if _is_taint_source_call(node):
                return True
        if isinstance(node, ast.Attribute):
            return self.is_tainted(node.value)
        if isinstance(node, ast.Subscript):
            return self.is_tainted(node.value)
        if isinstance(node, ast.IfExp):
            return self.is_tainted(node.body) or self.is_tainted(node.orelse)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self.is_tainted(elt) for elt in node.elts)
        if isinstance(node, ast.Dict):
            return any(self.is_tainted(v) for v in node.values if v)
        return False

    def origin(self, node: ast.expr) -> str:
        """Human-readable taint origin label."""
        if _is_taint_source(node) or _is_taint_source_call(node):
            chain = _attr_chain(node) or _call_chain(node) or ()
            return ".".join(chain)
        if isinstance(node, ast.Name) and node.id in self.tainted_names:
            origins = self.tainted_names[node.id]
            return f"{node.id} (←{origins[0]})"
        return "user input"

    def process_assignment(self, target: ast.expr, value: ast.expr) -> None:
        """Record taint propagation through assignment."""
        if not self.is_tainted(value):
            return
        origin = self.origin(value)
        if isinstance(target, ast.Name):
            self.mark(target.id, origin)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                if isinstance(elt, ast.Name):
                    self.mark(elt.id, origin)

    def walk_body(self, stmts: List[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    self.process_assignment(t, stmt.value)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value:
                if stmt.target:
                    self.process_assignment(stmt.target, stmt.value)
            elif isinstance(stmt, ast.AugAssign):
                # x += tainted  → x becomes tainted
                if self.is_tainted(stmt.value) and isinstance(stmt.target, ast.Name):
                    self.mark(stmt.target.id, self.origin(stmt.value))
            elif isinstance(stmt, ast.For):
                # for x in tainted_iterable → x is tainted
                if self.is_tainted(stmt.iter):
                    if isinstance(stmt.target, ast.Name):
                        self.mark(stmt.target.id, self.origin(stmt.iter))
                self.walk_body(stmt.body)
                self.walk_body(stmt.orelse)
            elif isinstance(stmt, (ast.If, ast.While)):
                self.walk_body(stmt.body)
                self.walk_body(stmt.orelse)
            elif isinstance(stmt, ast.With):
                self.walk_body(stmt.body)
            elif isinstance(stmt, ast.Try):
                self.walk_body(stmt.body)
                for handler in stmt.handlers:
                    self.walk_body(handler.body)
                self.walk_body(stmt.orelse)
                self.walk_body(stmt.finalbody if hasattr(stmt, "finalbody") else [])
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Recurse into nested functions with a fresh tracker that
                # inherits current tainted names
                inner = TaintTracker()
                inner.tainted_names = dict(self.tainted_names)
                # function args from outer scope may be tainted too
                inner.walk_body(stmt.body)
                # propagate back any names that were in outer scope
                for name, origins in inner.tainted_names.items():
                    if name in self.tainted_names:
                        self.tainted_names[name] = origins


# ---------------------------------------------------------------------------
# Python AST Analyzer
# ---------------------------------------------------------------------------

class PythonASTAnalyzer:
    """
    Walks Python AST and checks each Call/Attribute/Assign against sink rules
    using the TaintTracker for dataflow-aware detection.
    """

    def __init__(self, rules: List[SinkRule], source_lines: List[str]) -> None:
        self.rules = [r for r in rules if r.language in ("python", "both")]
        self.source_lines = source_lines
        self.findings: List[Finding] = []

    def _snippet(self, lineno: int) -> str:
        idx = lineno - 1
        if 0 <= idx < len(self.source_lines):
            return self.source_lines[idx].rstrip()
        return ""

    def _make_finding(self, rule: SinkRule, node: ast.AST, tracker: TaintTracker,
                      tainted_arg: Optional[ast.expr] = None, file_path: str = "<unknown>") -> Finding:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        chain = []
        if tainted_arg is not None:
            chain = [tracker.origin(tainted_arg)]
        return Finding(
            rule_id=rule.rule_id,
            owasp=rule.owasp,
            severity=rule.severity,
            confidence=rule.confidence,
            description=rule.description,
            recommendation=rule.recommendation,
            file_path=file_path,
            line_no=lineno,
            col_no=col,
            snippet=self._snippet(lineno),
            taint_chain=chain,
        )

    def _call_matches_sink(self, node: ast.Call, sink: Tuple[str, ...]) -> bool:
        """Check whether a Call node matches a sink definition."""
        chain = _attr_chain(node.func)
        if chain is None:
            return False
        # Suffix match: sink may be ("execute",) or ("cursor","execute")
        if len(sink) == 1:
            return chain[-1] == sink[0]
        return chain[-len(sink):] == sink

    def _check_call_node(self, node: ast.Call, tracker: TaintTracker,
                         file_path: str) -> Generator[Finding, None, None]:
        for rule in self.rules:
            for sink in rule.python_sinks:
                if self._call_matches_sink(node, sink):
                    # Check all positional args for taint
                    for arg in node.args:
                        if tracker.is_tainted(arg):
                            yield self._make_finding(rule, node, tracker, arg, file_path)
                            break
                    else:
                        # Check keyword args
                        for kw in node.keywords:
                            if tracker.is_tainted(kw.value):
                                yield self._make_finding(rule, node, tracker, kw.value, file_path)
                                break

    def _walk_scope(self, stmts: List[ast.stmt], tracker: TaintTracker,
                    file_path: str) -> Generator[Finding, None, None]:
        """Walk statements in a scope, updating tracker and checking sinks."""
        tracker.walk_body(stmts)
        for stmt in stmts:
            for node in ast.walk(stmt):
                if isinstance(node, ast.Call):
                    yield from self._check_call_node(node, tracker, file_path)

    def analyze(self, tree: ast.AST, file_path: str) -> List[Finding]:
        findings: List[Finding] = []

        # Module-level scope
        if isinstance(tree, ast.Module):
            tracker = TaintTracker()
            # First pass: function parameters from Flask/FastAPI views
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    inner_tracker = TaintTracker()
                    # Inherit module-level taint
                    inner_tracker.tainted_names = dict(tracker.tainted_names)
                    # Mark 'request' as always tainted in view functions
                    inner_tracker.mark("request", "flask.request (global)")
                    # Walk inner body
                    inner_tracker.walk_body(node.body)
                    for stmt in node.body:
                        for call_node in ast.walk(stmt):
                            if isinstance(call_node, ast.Call):
                                for f in self._check_call_node(call_node, inner_tracker, file_path):
                                    findings.append(f)

            # Module-level statements
            module_tracker = TaintTracker()
            module_tracker.mark("request", "flask.request (global)")
            for stmt in tree.body:
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    module_tracker.walk_body([stmt])
                    for call_node in ast.walk(stmt):
                        if isinstance(call_node, ast.Call):
                            for f in self._check_call_node(call_node, module_tracker, file_path):
                                findings.append(f)

        return findings


# ---------------------------------------------------------------------------
# Regex-based Analyzer (fallback + JavaScript)
# ---------------------------------------------------------------------------

class RegexAnalyzer:
    """
    Line-by-line regex analysis. Used for:
      - Patterns that are hard to express in AST (multi-line, JS, loose ORM patterns)
      - JavaScript files
      - Extra coverage on top of AST analysis
    """

    def __init__(self, rules: List[SinkRule]) -> None:
        # Pre-compile patterns
        self._compiled: List[Tuple[SinkRule, List[re.Pattern]]] = []
        for rule in rules:
            pats = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in rule.patterns]
            if pats:
                self._compiled.append((rule, pats))

    def analyze_lines(self, lines: List[str], file_path: str,
                      language: str) -> List[Finding]:
        findings: List[Finding] = []
        seen: Set[str] = set()

        for lineno, line in enumerate(lines, start=1):
            stripped = line.rstrip()
            for rule, patterns in self._compiled:
                # Language filter
                if rule.language == "python" and language == "javascript":
                    continue
                if rule.language == "javascript" and language == "python":
                    continue
                for pat in patterns:
                    if pat.search(stripped):
                        f = Finding(
                            rule_id=rule.rule_id,
                            owasp=rule.owasp,
                            severity=rule.severity,
                            confidence=rule.confidence * 0.85,  # slightly lower for regex
                            description=rule.description,
                            recommendation=rule.recommendation,
                            file_path=file_path,
                            line_no=lineno,
                            col_no=0,
                            snippet=stripped,
                            taint_chain=[],
                            match_context="regex",
                        )
                        key = f.fingerprint
                        if key not in seen:
                            seen.add(key)
                            findings.append(f)
                        break  # one pattern match per rule per line is enough

        return findings


# ---------------------------------------------------------------------------
# Aggregator & Deduplicator
# ---------------------------------------------------------------------------

def deduplicate(findings: List[Finding]) -> List[Finding]:
    seen: Set[str] = set()
    unique: List[Finding] = []
    for f in findings:
        key = f.fingerprint
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.file_path, f.line_no))


# ---------------------------------------------------------------------------
# YAML-unsafe pattern detector (heuristic)
# ---------------------------------------------------------------------------

YAML_UNSAFE_PATTERN = re.compile(
    r'\byaml\.load\s*\((?![^)]*safe_load)(?![^)]*SafeLoader)', re.IGNORECASE
)

def check_yaml_unsafe(lines: List[str], file_path: str) -> List[Finding]:
    """Dedicated heuristic for yaml.load without SafeLoader."""
    findings = []
    for lineno, line in enumerate(lines, start=1):
        if YAML_UNSAFE_PATTERN.search(line):
            findings.append(Finding(
                rule_id="A03-DESER-002-YAML",
                owasp="A03",
                severity=Severity.CRITICAL,
                confidence=0.90,
                description="Insecure YAML deserialization: yaml.load() without SafeLoader allows arbitrary code execution",
                recommendation="Replace yaml.load(data) with yaml.safe_load(data)",
                file_path=file_path,
                line_no=lineno,
                col_no=0,
                snippet=line.rstrip(),
                taint_chain=[],
                match_context="yaml-heuristic",
            ))
    return findings


# ---------------------------------------------------------------------------
# Subprocess shell=True detector (dedicated, thorough)
# ---------------------------------------------------------------------------

SUBPROCESS_SHELL_TRUE = re.compile(
    r'subprocess\s*\.\s*(?:run|call|check_call|check_output|Popen)\s*\([^)]*shell\s*=\s*True',
    re.DOTALL,
)

def check_subprocess_shell(source: str, lines: List[str], file_path: str) -> List[Finding]:
    """Find all subprocess calls with shell=True."""
    findings = []
    # Multi-line match
    for m in SUBPROCESS_SHELL_TRUE.finditer(source):
        lineno = source[:m.start()].count("\n") + 1
        findings.append(Finding(
            rule_id="A03-CMD-002-SHELL",
            owasp="A03",
            severity=Severity.CRITICAL,
            confidence=0.92,
            description="Command Injection: subprocess called with shell=True — any string interpolation here is exploitable",
            recommendation="Use subprocess.run([cmd, arg1, arg2], shell=False). Pass arguments as a list.",
            file_path=file_path,
            line_no=lineno,
            col_no=0,
            snippet=lines[lineno - 1].rstrip() if lineno <= len(lines) else "",
            taint_chain=[],
            match_context="subprocess-shell",
        ))
    return findings


# ---------------------------------------------------------------------------
# eval/exec AST detector (thorough, standalone)
# ---------------------------------------------------------------------------

def check_eval_exec_ast(tree: ast.AST, lines: List[str], file_path: str) -> List[Finding]:
    """
    Find all eval()/exec() calls, flag any whose argument could be tainted.
    This runs independently of the main taint tracker for maximum coverage.
    """
    findings = []
    tracker = TaintTracker()
    tracker.mark("request", "flask.request")
    # Walk the whole tree
    if isinstance(tree, ast.Module):
        tracker.walk_body(tree.body)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        func_name = None
        if isinstance(func, ast.Name):
            func_name = func.id
        elif isinstance(func, ast.Attribute):
            func_name = func.attr

        if func_name not in ("eval", "exec", "compile"):
            continue

        lineno = getattr(node, "lineno", 1)
        snippet = lines[lineno - 1].rstrip() if lineno <= len(lines) else ""

        # Check if any argument is tainted
        any_tainted = any(tracker.is_tainted(arg) for arg in node.args)

        rule_id = "A03-CODE-001" if func_name == "eval" else "A03-CODE-002" if func_name == "exec" else "A03-CODE-003"
        rec = {
            "eval": "Use ast.literal_eval() for safe literal evaluation; never eval() user input.",
            "exec": "Redesign to avoid exec(). Never execute user-controlled strings.",
            "compile": "Never compile user-controlled strings. Redesign the logic.",
        }.get(func_name, "Avoid dynamic code execution with user input")

        severity = Severity.CRITICAL if any_tainted else Severity.HIGH
        confidence = 0.93 if any_tainted else 0.60

        findings.append(Finding(
            rule_id=rule_id + ("-TAINTED" if any_tainted else "-STATIC"),
            owasp="A03",
            severity=severity,
            confidence=confidence,
            description=f"Code Injection: {func_name}() {'with tainted argument' if any_tainted else 'found (verify argument source)'}",
            recommendation=rec,
            file_path=file_path,
            line_no=lineno,
            col_no=getattr(node, "col_offset", 0),
            snippet=snippet,
            taint_chain=[tracker.origin(node.args[0])] if any_tainted and node.args else [],
        ))
    return findings


# ---------------------------------------------------------------------------
# Pickle detector
# ---------------------------------------------------------------------------

def check_pickle_ast(tree: ast.AST, lines: List[str], file_path: str,
                     tracker: TaintTracker) -> List[Finding]:
    """Find pickle.loads / pickle.load calls with tainted args."""
    findings = []
    PICKLE_MODULES = {"pickle", "_pickle", "cPickle", "dill"}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain is None:
            continue
        if len(chain) >= 2 and chain[0] in PICKLE_MODULES and chain[1] in ("loads", "load"):
            lineno = getattr(node, "lineno", 1)
            tainted = any(tracker.is_tainted(a) for a in node.args)
            severity = Severity.CRITICAL if tainted else Severity.HIGH
            confidence = 0.92 if tainted else 0.65
            findings.append(Finding(
                rule_id="A03-DESER-001-AST",
                owasp="A03",
                severity=severity,
                confidence=confidence,
                description=f"Insecure Deserialization: {'.'.join(chain)}() {'with tainted data' if tainted else '(verify data source)'}",
                recommendation="Never deserialize pickle data from untrusted sources. Use json.loads() instead.",
                file_path=file_path,
                line_no=lineno,
                col_no=getattr(node, "col_offset", 0),
                snippet=lines[lineno - 1].rstrip() if lineno <= len(lines) else "",
                taint_chain=[tracker.origin(node.args[0])] if tainted and node.args else [],
            ))
    return findings


# ---------------------------------------------------------------------------
# SSRF detector (AST-level)
# ---------------------------------------------------------------------------

SSRF_MODULES = {
    ("requests", "get"), ("requests", "post"), ("requests", "put"),
    ("requests", "delete"), ("requests", "request"), ("requests", "head"),
    ("requests", "patch"),
    ("httpx", "get"), ("httpx", "post"), ("httpx", "request"),
    ("urllib", "request", "urlopen"),
    ("urllib2", "urlopen"),
}

def check_ssrf_ast(tree: ast.AST, lines: List[str], file_path: str,
                   tracker: TaintTracker) -> List[Finding]:
    """Detect SSRF via HTTP client calls with tainted URL argument."""
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain is None:
            continue
        for sink in SSRF_MODULES:
            if chain[-len(sink):] == sink:
                # First positional arg is usually the URL
                if node.args and tracker.is_tainted(node.args[0]):
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A10-SSRF-001-AST",
                        owasp="A10",
                        severity=Severity.HIGH,
                        confidence=0.88,
                        description=f"SSRF: {'.'.join(chain)}() called with user-controlled URL",
                        recommendation=(
                            "Validate URL against an allowlist of permitted hosts/schemes. "
                            "Block private IP ranges and internal hostnames."
                        ),
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=lines[lineno - 1].rstrip() if lineno <= len(lines) else "",
                        taint_chain=[tracker.origin(node.args[0])],
                    ))
                break
    return findings


# ---------------------------------------------------------------------------
# Open-Redirect detector (AST-level)
# ---------------------------------------------------------------------------

REDIRECT_FUNCS = {"redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect"}

def check_open_redirect_ast(tree: ast.AST, lines: List[str], file_path: str,
                             tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = None
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        if func_name not in REDIRECT_FUNCS:
            continue
        if node.args and tracker.is_tainted(node.args[0]):
            lineno = getattr(node, "lineno", 1)
            findings.append(Finding(
                rule_id="A01-REDIRECT-001-AST",
                owasp="A01",
                severity=Severity.MEDIUM,
                confidence=0.82,
                description=f"Open Redirect: {func_name}() with user-controlled destination URL",
                recommendation="Validate redirect target against a whitelist of allowed URLs/paths",
                file_path=file_path,
                line_no=lineno,
                col_no=getattr(node, "col_offset", 0),
                snippet=lines[lineno - 1].rstrip() if lineno <= len(lines) else "",
                taint_chain=[tracker.origin(node.args[0])],
            ))
    return findings


# ---------------------------------------------------------------------------
# SQL Query String Construction Detector (AST)
# ---------------------------------------------------------------------------

SQL_KEYWORDS_RE = re.compile(
    r'\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|UNION|EXEC)\b',
    re.IGNORECASE
)

def _is_sql_string(node: ast.expr) -> bool:
    """Check if an AST string node appears to contain SQL."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(SQL_KEYWORDS_RE.search(node.value))
    return False


def check_sql_string_build(tree: ast.AST, lines: List[str], file_path: str,
                            tracker: TaintTracker) -> List[Finding]:
    """
    Detect SQL string construction patterns:
      - "SELECT..." + variable
      - f"SELECT...{variable}"
      - "SELECT...".format(variable)
      - "SELECT..." % variable
    """
    findings = []

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 1)
        snippet_line = lines[lineno - 1].rstrip() if lineno <= len(lines) else ""

        # BinOp: string + tainted or tainted + string, where string is SQL
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            left_sql = _is_sql_string(node.left)
            right_sql = _is_sql_string(node.right)
            left_tainted = tracker.is_tainted(node.left)
            right_tainted = tracker.is_tainted(node.right)

            if (left_sql and right_tainted) or (right_sql and left_tainted):
                findings.append(Finding(
                    rule_id="A03-SQLI-BUILD-001",
                    owasp="A03",
                    severity=Severity.HIGH,
                    confidence=0.87,
                    description="SQL Injection: SQL string built by concatenating user-controlled value",
                    recommendation="Use parameterized queries; never concatenate user input into SQL strings",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=snippet_line,
                    taint_chain=[tracker.origin(node.right if left_sql else node.left)],
                ))

        # f-string containing SQL keywords and tainted values
        if isinstance(node, ast.JoinedStr):
            has_sql = any(
                isinstance(v, ast.Constant) and isinstance(v.value, str) and SQL_KEYWORDS_RE.search(v.value)
                for v in node.values
            )
            has_taint = any(
                isinstance(v, ast.FormattedValue) and tracker.is_tainted(v.value)
                for v in node.values
            )
            if has_sql and has_taint:
                tainted_values = [
                    v for v in node.values
                    if isinstance(v, ast.FormattedValue) and tracker.is_tainted(v.value)
                ]
                findings.append(Finding(
                    rule_id="A03-SQLI-BUILD-002",
                    owasp="A03",
                    severity=Severity.HIGH,
                    confidence=0.90,
                    description="SQL Injection: f-string SQL query with user-controlled interpolated value",
                    recommendation="Use parameterized queries instead of f-strings for SQL",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=snippet_line,
                    taint_chain=[tracker.origin(tainted_values[0].value)] if tainted_values else [],
                ))

        # .format() call on SQL string
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "format":
                if _is_sql_string(func.value):
                    tainted_args = [a for a in node.args if tracker.is_tainted(a)]
                    tainted_kws = [kw for kw in node.keywords if tracker.is_tainted(kw.value)]
                    if tainted_args or tainted_kws:
                        origin = tracker.origin(tainted_args[0]) if tainted_args else tracker.origin(tainted_kws[0].value)
                        findings.append(Finding(
                            rule_id="A03-SQLI-BUILD-003",
                            owasp="A03",
                            severity=Severity.HIGH,
                            confidence=0.88,
                            description="SQL Injection: .format() used to interpolate user input into SQL string",
                            recommendation="Use cursor.execute(sql, params) with a tuple/list of parameters",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=snippet_line,
                            taint_chain=[origin],
                        ))

    return findings


# ---------------------------------------------------------------------------
# Template Injection Detector (AST)
# ---------------------------------------------------------------------------

SSTI_SINKS = {
    "render_template_string", "from_string",
}

def check_ssti_ast(tree: ast.AST, lines: List[str], file_path: str,
                   tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = None
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        if func_name not in SSTI_SINKS:
            continue
        for arg in node.args:
            if tracker.is_tainted(arg):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A03-SSTI-001-AST",
                    owasp="A03",
                    severity=Severity.CRITICAL,
                    confidence=0.93,
                    description=f"SSTI: {func_name}() called with user-controlled template string",
                    recommendation="Use render_template() with static .html files; never render user-supplied strings",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=lines[lineno - 1].rstrip() if lineno <= len(lines) else "",
                    taint_chain=[tracker.origin(arg)],
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Path Traversal Detector (AST)
# ---------------------------------------------------------------------------

PATH_SINKS = {"open", "send_file", "send_from_directory"}
PATH_BUILDER_SINKS = {("os", "path", "join"), ("pathlib", "Path"), ("Path",)}

def check_path_traversal_ast(tree: ast.AST, lines: List[str], file_path: str,
                              tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)
        snippet_line = lines[lineno - 1].rstrip() if lineno <= len(lines) else ""

        func_name = None
        chain = _attr_chain(node.func)

        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        # open(), send_file(), etc.
        if func_name in PATH_SINKS:
            tainted = [a for a in node.args if tracker.is_tainted(a)]
            if tainted:
                findings.append(Finding(
                    rule_id="A03-PATH-001-AST",
                    owasp="A03",
                    severity=Severity.HIGH,
                    confidence=0.87,
                    description=f"Path Traversal: {func_name}() with user-controlled path argument",
                    recommendation=(
                        "Sanitize with werkzeug.utils.secure_filename(). "
                        "Use os.path.realpath() and verify path starts with your base directory."
                    ),
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=snippet_line,
                    taint_chain=[tracker.origin(tainted[0])],
                ))

        # os.path.join(), Path() used with tainted args
        if chain:
            for sink in PATH_BUILDER_SINKS:
                if isinstance(sink, tuple) and chain[-len(sink):] == sink:
                    tainted = [a for a in node.args if tracker.is_tainted(a)]
                    if tainted:
                        findings.append(Finding(
                            rule_id="A03-PATH-002-AST",
                            owasp="A03",
                            severity=Severity.MEDIUM,
                            confidence=0.78,
                            description=f"Path Traversal: {'.'.join(chain)}() with user-controlled component",
                            recommendation=(
                                "After building the path, call os.path.realpath() "
                                "and assert it starts with your allowed base directory."
                            ),
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=snippet_line,
                            taint_chain=[tracker.origin(tainted[0])],
                        ))
                    break

    return findings


# ---------------------------------------------------------------------------
# File Scanner — orchestrates all analyzers for a single file
# ---------------------------------------------------------------------------

def detect_language(file_path: str) -> str:
    ext = Path(file_path).suffix.lower()
    return {
        ".py": "python",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "javascript",
        ".jsx": "javascript",
        ".tsx": "javascript",
    }.get(ext, "unknown")


def scan_file(file_path: str, rules: List[SinkRule],
              min_confidence: float = 0.0) -> List[Finding]:
    """Full scan of a single file. Returns sorted, deduplicated findings."""
    try:
        source = Path(file_path).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"  [WARN] Cannot read {file_path}: {e}", file=sys.stderr)
        return []

    lines = source.splitlines()
    language = detect_language(file_path)
    all_findings: List[Finding] = []

    if language == "python":
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError as e:
            print(f"  [WARN] Syntax error in {file_path}: {e}", file=sys.stderr)
            tree = None

        if tree:
            # AST-based rule engine (handles per-function taint internally)
            ast_analyzer = PythonASTAnalyzer(rules, lines)
            all_findings.extend(ast_analyzer.analyze(tree, file_path))

            # Specialized deep checks — run at module scope AND per-function scope
            def _make_tracker_for_scope(stmts: list) -> TaintTracker:
                t = TaintTracker()
                t.mark("request", "flask.request (global import)")
                t.mark("sys", "sys module")
                t.walk_body(stmts)
                return t

            # Module-level (non-function) stmts
            if isinstance(tree, ast.Module):
                module_stmts = [s for s in tree.body
                                if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
                module_tracker = _make_tracker_for_scope(module_stmts)
            else:
                module_tracker = _make_tracker_for_scope([])

            # Run specialized checks at module level
            all_findings.extend(check_eval_exec_ast(tree, lines, file_path))
            all_findings.extend(check_pickle_ast(tree, lines, file_path, module_tracker))
            all_findings.extend(check_ssrf_ast(tree, lines, file_path, module_tracker))
            all_findings.extend(check_open_redirect_ast(tree, lines, file_path, module_tracker))
            all_findings.extend(check_sql_string_build(tree, lines, file_path, module_tracker))
            all_findings.extend(check_ssti_ast(tree, lines, file_path, module_tracker))
            all_findings.extend(check_path_traversal_ast(tree, lines, file_path, module_tracker))

            # Run extended AST coordinator at module level
            try:
                from ._jinject_ext import scan_file_extended
            except ImportError:
                from _jinject_ext import scan_file_extended
            all_findings.extend(scan_file_extended(tree, lines, file_path, module_tracker))

            # Run specialized checks inside each function with its own tracker
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                fn_tracker = _make_tracker_for_scope(node.body)
                # Inherit module-level taint into function scope
                for name, origins in module_tracker.tainted_names.items():
                    if name not in fn_tracker.tainted_names:
                        fn_tracker.tainted_names[name] = origins

                all_findings.extend(check_pickle_ast(node, lines, file_path, fn_tracker))
                all_findings.extend(check_ssrf_ast(node, lines, file_path, fn_tracker))
                all_findings.extend(check_open_redirect_ast(node, lines, file_path, fn_tracker))
                all_findings.extend(check_sql_string_build(node, lines, file_path, fn_tracker))
                all_findings.extend(check_ssti_ast(node, lines, file_path, fn_tracker))
                all_findings.extend(check_path_traversal_ast(node, lines, file_path, fn_tracker))

                # Run extended AST coordinator for function scope
                all_findings.extend(scan_file_extended(node, lines, file_path, fn_tracker))

        # Regex fallback + subprocess/yaml heuristics
        regex_analyzer = RegexAnalyzer(rules)
        all_findings.extend(regex_analyzer.analyze_lines(lines, file_path, language))
        all_findings.extend(check_yaml_unsafe(lines, file_path))
        all_findings.extend(check_subprocess_shell(source, lines, file_path))

    elif language == "javascript":
        regex_analyzer = RegexAnalyzer(rules)
        all_findings.extend(regex_analyzer.analyze_lines(lines, file_path, language))

    # Filter by confidence threshold
    all_findings = [f for f in all_findings if f.confidence >= min_confidence]

    return sort_findings(deduplicate(all_findings))


# ---------------------------------------------------------------------------
# Directory Walker
# ---------------------------------------------------------------------------

SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv", "env",
    "dist", "build", ".mypy_cache", ".pytest_cache", "migrations",
}

def walk_paths(paths: List[str]) -> Generator[str, None, None]:
    for path in paths:
        p = Path(path)
        if p.is_file():
            yield str(p)
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    if detect_language(fpath) != "unknown":
                        yield fpath
        else:
            print(f"[WARN] Path not found: {path}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Report Formatter
# ---------------------------------------------------------------------------

def print_summary(findings: List[Finding], use_color: bool = True) -> None:
    total = len(findings)
    by_severity: Dict[str, int] = {}
    for f in findings:
        by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1

    b = BOLD if use_color else ""
    r = RESET if use_color else ""
    print(f"\n{b}{'═'*60}{r}")
    print(f"{b}JINJECT — SAST Scan Summary{r}")
    print(f"{'─'*60}")
    print(f"  Total findings : {b}{total}{r}")
    for sev in reversed(Severity):
        count = by_severity.get(sev.value, 0)
        if count:
            c = sev.color() if use_color else ""
            print(f"  {c}{sev.value:10s}{r}: {count}")
    print(f"{'═'*60}\n")


def print_findings(findings: List[Finding], use_color: bool = True) -> None:
    for f in findings:
        print(f.format(use_color=use_color))


def json_report(findings: List[Finding]) -> str:
    return json.dumps([
        {
            "id": f.fingerprint,
            "rule_id": f.rule_id,
            "owasp": f.owasp,
            "severity": f.severity.value,
            "confidence": round(f.confidence, 3),
            "description": f.description,
            "recommendation": f.recommendation,
            "file": f.file_path,
            "line": f.line_no,
            "col": f.col_no,
            "snippet": f.snippet,
            "taint_chain": f.taint_chain,
        }
        for f in findings
    ], indent=2)


# ---------------------------------------------------------------------------
# Rule Loader — can load extra rules from JSON (compatible with the provided format)
# ---------------------------------------------------------------------------

def load_rules_from_json(path: str) -> List[SinkRule]:
    """Load additional rules from a JSON file in the provided format."""
    try:
        raw = json.loads(Path(path).read_text())
    except Exception as e:
        print(f"[WARN] Failed to load rules from {path}: {e}", file=sys.stderr)
        return []

    loaded = []
    for entry in raw:
        sev_map = {
            "INFO": Severity.INFO, "LOW": Severity.LOW,
            "MEDIUM": Severity.MEDIUM, "HIGH": Severity.HIGH,
            "CRITICAL": Severity.CRITICAL,
        }
        sev = sev_map.get(entry.get("severity", "MEDIUM"), Severity.MEDIUM)
        lang = entry.get("language", "both")
        patterns = []
        if "pattern" in entry:
            patterns = [entry["pattern"]]

        loaded.append(SinkRule(
            rule_id=entry.get("id", "CUSTOM-001"),
            owasp=entry.get("owasp", "A03"),
            severity=sev,
            confidence=float(entry.get("confidence_weight", 0.75)),
            description=entry.get("description", "Custom rule"),
            recommendation=entry.get("recommendation", "Review this finding"),
            language=lang,
            patterns=patterns,
        ))
    return loaded


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jinject",
        description=textwrap.dedent("""\
            jinject — Deep SAST Injection & Vulnerability Scanner

            Analyzes Python and JavaScript source files for injection vulnerabilities
            using AST-based taint tracking + regex fallback.

            Examples:
              jinject app.py views/
              jinject --severity HIGH --format json app/
              jinject --rules custom_rules.json --min-confidence 0.8 src/
        """),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("paths", nargs="+", help="Files or directories to scan")
    p.add_argument(
        "--severity", "-s",
        choices=[s.value for s in Severity],
        default="LOW",
        help="Minimum severity to report (default: LOW)",
    )
    p.add_argument(
        "--format", "-f",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    p.add_argument(
        "--rules", "-r",
        metavar="JSON_FILE",
        help="Path to extra rules JSON file (same format as provided)",
    )
    p.add_argument(
        "--min-confidence", "-c",
        type=float,
        default=0.0,
        metavar="0.0-1.0",
        help="Minimum confidence threshold (0.0–1.0, default: 0.0)",
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output",
    )
    p.add_argument(
        "--rule-id",
        metavar="RULE_ID",
        help="Only report findings matching this rule ID prefix",
    )
    p.add_argument(
        "--exit-zero",
        action="store_true",
        help="Always exit 0, even when findings are present",
    )
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    use_color = not args.no_color and sys.stdout.isatty()

    # Assemble rule set
    rules = list(BUILTIN_RULES)
    if args.rules:
        extra = load_rules_from_json(args.rules)
        print(f"[+] Loaded {len(extra)} extra rules from {args.rules}")
        rules.extend(extra)

    min_sev = Severity(args.severity)
    min_conf = max(0.0, min(1.0, args.min_confidence))

    # Collect files
    files = list(walk_paths(args.paths))
    if not files:
        print("[WARN] No scannable files found.", file=sys.stderr)
        return 0

    b = BOLD if use_color else ""
    r = RESET if use_color else ""
    print(f"{b}[jinject]{r} Scanning {len(files)} file(s) …\n")

    all_findings: List[Finding] = []

    for fpath in files:
        findings = scan_file(fpath, rules, min_confidence=min_conf)
        # Severity filter
        findings = [f for f in findings if f.severity >= min_sev]
        # Rule ID filter
        if args.rule_id:
            findings = [f for f in findings if f.rule_id.startswith(args.rule_id)]
        if findings:
            if args.format == "text":
                print(f"{b}── {fpath} ──{r}")
            all_findings.extend(findings)

    all_findings = sort_findings(deduplicate(all_findings))

    if args.format == "json":
        print(json_report(all_findings))
    else:
        print_findings(all_findings, use_color=use_color)
        print_summary(all_findings, use_color=use_color)

    # Exit code
    if args.exit_zero:
        return 0
    has_high_plus = any(f.severity >= Severity.HIGH for f in all_findings)
    return 1 if has_high_plus else 0


if __name__ == "__main__":
    sys.exit(main())


# ===========================================================================
# OWASPGuard Integration Adapter
# ===========================================================================

# OWASP category full-name lookup
_OWASP_FULL: Dict[str, str] = {
    "A01": "A01:2021 - Broken Access Control",
    "A02": "A02:2021 - Cryptographic Failures",
    "A03": "A03:2021 - Injection",
    "A04": "A04:2021 - Insecure Design",
    "A05": "A05:2021 - Security Misconfiguration",
    "A06": "A06:2021 - Vulnerable and Outdated Components",
    "A07": "A07:2021 - Identification and Authentication Failures",
    "A08": "A08:2021 - Software and Data Integrity Failures",
    "A09": "A09:2021 - Security Logging and Monitoring Failures",
    "A10": "A10:2021 - Server-Side Request Forgery (SSRF)",
}

# CWE mapping per rule-id prefix
_RULE_TO_CWE: Dict[str, str] = {
    "A03-SQLI":   "CWE-89",
    "A03-CMD":    "CWE-78",
    "A03-CODE":   "CWE-94",
    "A03-PATH":   "CWE-22",
    "A03-SSTI":   "CWE-94",
    "A03-DESER":  "CWE-502",
    "A03-XSS":    "CWE-79",
    "A03-EVAL":   "CWE-79",
    "A03-LDAP":   "CWE-90",
    "A03-XXE":    "CWE-611",
    "A03-NOSQL":  "CWE-943",
    "A03-HEADER": "CWE-113",
    "A10-SSRF":   "CWE-918",
    "A01-REDIRECT": "CWE-601",
}

# vuln_type label per rule-id prefix
_RULE_TO_VULN_TYPE: Dict[str, str] = {
    "A03-SQLI":     "sql_injection",
    "A03-CMD":      "command_injection",
    "A03-CODE":     "code_injection",
    "A03-PATH":     "path_traversal",
    "A03-SSTI":     "ssti",
    "A03-DESER":    "insecure_deserialization",
    "A03-XSS":      "xss",
    "A03-EVAL":     "code_injection",
    "A03-LDAP":     "ldap_injection",
    "A03-XXE":      "xxe_injection",
    "A03-NOSQL":    "nosql_injection",
    "A03-HEADER":   "header_injection",
    "A10-SSRF":     "ssrf",
    "A01-REDIRECT": "open_redirect",
}


def _finding_to_owaspguard_dict(f: "Finding") -> Dict[str, Any]:
    """Convert a jinject Finding into OWASPGuard's finding dict format."""
    # Determine prefix for lookups
    prefix = next(
        (p for p in _RULE_TO_CWE if f.rule_id.startswith(p)),
        None
    )
    cwe   = _RULE_TO_CWE.get(prefix, "CWE-0") if prefix else "CWE-0"
    vtype = _RULE_TO_VULN_TYPE.get(prefix, f.owasp.lower()) if prefix else f.owasp.lower()

    taint_str = " → ".join(f.taint_chain) if f.taint_chain else ""
    desc = f.description
    if taint_str:
        desc = f"{desc} | Taint: {taint_str}"

    return {
        # Core identity
        "rule_id":            f.rule_id,
        "scan_type":          "SAST",
        "source":             "jinject",
        # Location
        "file_path":          f.file_path,
        "line_number":        f.line_no,
        "col_number":         f.col_no,
        "line_content":       f.snippet,
        "code_snippet":       f.snippet,
        # Classification
        "severity":           f.severity.value,
        "owasp_category":     f.owasp,
        "owasp_category_full": _OWASP_FULL.get(f.owasp, f.owasp),
        "cwe_id":             cwe,
        "type":               vtype,
        "vuln_type":          vtype,
        # AI/ML fields
        "ml_confidence":      round(f.confidence, 4),
        "confidence":         round(f.confidence, 4),
        "match_context":      f.match_context or "ast",
        "taint_chain":        f.taint_chain,
        # Human-readable
        "description":        desc,
        "recommendation":     f.recommendation,
        "remediation":        f.recommendation,
        # Fingerprint
        "fingerprint":        f.fingerprint,
    }


class OWASPGuardJinjectScanner:
    """
    OWASPGuard-compatible wrapper around jinject's AST taint engine.

    Drop-in replacement / supplement for PythonScanner / ComprehensiveScanner.
    Loads rules from:
      1. Built-in BUILTIN_RULES (always loaded)
      2. All *.json files in the project's rules/ directory (if found)
    """

    # Directories that contain framework/library code — skip them to avoid
    # enormous amounts of noise from scanning installed packages.
    _SKIP_DIRS = {
        ".git", "__pycache__", "node_modules", ".venv", "venv", "env",
        "dist", "build", ".mypy_cache", ".pytest_cache", "migrations",
        "site-packages", "dist-packages",
    }

    # File extensions this scanner handles
    SUPPORTED_EXTENSIONS = {
        ".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
    }

    def __init__(self, rules_dir: Optional[str] = None) -> None:
        """
        Args:
            rules_dir: Path to folder containing *.json rule files.
                       If None, auto-detected relative to this module's location.
        """
        self.rules: List[SinkRule] = list(BUILTIN_RULES)

        # Auto-detect rules directory: walk up from this file looking for rules/
        if rules_dir is None:
            here = Path(__file__).resolve()
            # Try: <repo_root>/rules, <repo_root>/OWASPGuard/../rules, etc.
            for ancestor in [here.parent, here.parent.parent, here.parent.parent.parent]:
                candidate = ancestor / "rules"
                if candidate.is_dir():
                    rules_dir = str(candidate)
                    break

        if rules_dir and Path(rules_dir).is_dir():
            loaded_count = 0
            for json_path in sorted(Path(rules_dir).glob("*.json")):
                extra = load_rules_from_json(str(json_path))
                self.rules.extend(extra)
                loaded_count += len(extra)
            print(f"[jinject] Loaded {loaded_count} custom rules from {rules_dir}")
        else:
            print(f"[jinject] No rules directory found — using built-in rules only")

        print(f"[jinject] Total rules active: {len(self.rules)}")

    def scan_file(self, file_path: Path) -> List[Dict[str, Any]]:
        """
        Scan a single file. Returns list of OWASPGuard-format finding dicts.

        Args:
            file_path: pathlib.Path to the source file.
        Returns:
            List of finding dicts in OWASPGuard format.
        """
        # Skip unsupported file types immediately
        if file_path.suffix.lower() not in self.SUPPORTED_EXTENSIONS:
            return []

        # Skip files inside known vendor/env directories
        parts = set(file_path.parts)
        if parts & self._SKIP_DIRS:
            return []

        findings = scan_file(str(file_path), self.rules, min_confidence=0.0)
        return [_finding_to_owaspguard_dict(f) for f in findings]

    def scan_directory(self, directory: str) -> List[Dict[str, Any]]:
        """
        Recursively scan all supported files under directory.

        Args:
            directory: Root directory path string.
        Returns:
            Sorted, deduplicated list of OWASPGuard-format finding dicts.
        """
        all_findings: List[Dict[str, Any]] = []
        for fpath in walk_paths([directory]):
            # Skip vendor/env dirs
            parts = set(Path(fpath).parts)
            if parts & self._SKIP_DIRS:
                continue
            all_findings.extend(self.scan_file(Path(fpath)))

        # De-duplicate by fingerprint
        seen: Set[str] = set()
        unique: List[Dict[str, Any]] = []
        for f in all_findings:
            fp = f.get("fingerprint", "")
            if fp not in seen:
                seen.add(fp)
                unique.append(f)

        # Sort: CRITICAL first, then HIGH, then by file path
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        unique.sort(key=lambda x: (-sev_rank.get(x.get("severity", "LOW"), 0),
                                   x.get("file_path", ""),
                                   x.get("line_number", 0)))
        return unique# ============================================================================
# JINJECT EXTENDED — Part 1: Additional Sink Rules
# ============================================================================

import math, struct, unicodedata, string
from collections import defaultdict

EXTENDED_RULES: List[SinkRule] = [
    # ── A01 Access Control ──────────────────────────────────────────────────
    SinkRule(rule_id="A01-IDOR-001", owasp="A01", severity=Severity.HIGH, confidence=0.82,
        description="IDOR: direct DB lookup by user-supplied primary key without ownership check",
        recommendation="Always filter queries by the authenticated user's ID (e.g. .filter(user=request.user))",
        python_sinks=[("Model","objects","get"),("session","query"),("db","get")],
        patterns=[r'\.get\s*\(\s*(?:pk|id)\s*=\s*request\.',
                  r'\.get\s*\(\s*(?:pk|id)\s*=\s*int\s*\(\s*request\.',
                  r'find_by_id\s*\(\s*request\.',
                  r'objects\.get\s*\(.*=.*request\.(args|form|json|data)\.'],
    ),
    SinkRule(rule_id="A01-IDOR-002", owasp="A01", severity=Severity.HIGH, confidence=0.80,
        description="IDOR: user-supplied ID used directly in DELETE/UPDATE without ownership verification",
        recommendation="Verify object.owner == request.user before any destructive operation",
        python_sinks=[],
        patterns=[r'delete\s*\(\s*(?:pk|id)\s*=\s*request\.',
                  r'\.filter\s*\(\s*id\s*=\s*request\.',
                  r'update\s*\(\s*\)\s*.*where.*id.*=.*request\.'],
    ),
    # ── A02 Crypto Failures ─────────────────────────────────────────────────
    SinkRule(rule_id="A02-CRYPTO-001", owasp="A02", severity=Severity.HIGH, confidence=0.88,
        description="Weak hash: MD5 used for password hashing — trivially reversible",
        recommendation="Use bcrypt, argon2, or PBKDF2 with a salt for password storage",
        python_sinks=[("hashlib","md5"),("md5",)],
        patterns=[r'hashlib\.md5\s*\(.*password',
                  r'md5\s*\(.*password',
                  r'MD5\s*\(.*password',
                  r'hashlib\.new\s*\(\s*["\']md5["\']\s*\).*password'],
    ),
    SinkRule(rule_id="A02-CRYPTO-002", owasp="A02", severity=Severity.HIGH, confidence=0.85,
        description="Weak hash: SHA-1 used for password hashing — vulnerable to collision attacks",
        recommendation="Use bcrypt, argon2, or PBKDF2 for password hashing",
        python_sinks=[("hashlib","sha1"),("sha1",)],
        patterns=[r'hashlib\.sha1\s*\(.*password',
                  r'sha1\s*\(.*password',
                  r'hashlib\.new\s*\(\s*["\']sha1["\']\s*\).*password'],
    ),
    SinkRule(rule_id="A02-CRYPTO-003", owasp="A02", severity=Severity.CRITICAL, confidence=0.91,
        description="Insecure random: random.random() or random.randint() used for security tokens",
        recommendation="Use secrets.token_hex() or os.urandom() for cryptographically secure randomness",
        python_sinks=[("random","random"),("random","randint"),("random","choice"),
                      ("random","randrange"),("random","shuffle"),("random","sample")],
        patterns=[r'random\.random\s*\(\s*\).*(?:token|secret|key|password|nonce|salt|csrf)',
                  r'random\.randint\s*\(.*(?:token|secret|key|password|nonce)',
                  r'random\.choice\s*\(.*(?:token|secret|key|password)',
                  r'token\s*=\s*random\.',
                  r'secret\s*=\s*random\.',
                  r'key\s*=\s*random\.'],
    ),
    SinkRule(rule_id="A02-CRYPTO-004", owasp="A02", severity=Severity.HIGH, confidence=0.85,
        description="ECB mode encryption: deterministic, leaks patterns in plaintext",
        recommendation="Use AES-GCM or AES-CBC with a random IV. Never use ECB mode.",
        python_sinks=[],
        patterns=[r'AES\.new\s*\(.*MODE_ECB',
                  r'Cipher\.AES.*MODE_ECB',
                  r'DES\.new\s*\(.*MODE_ECB',
                  r'Blowfish\.new\s*\(.*MODE_ECB'],
    ),
    SinkRule(rule_id="A02-CRYPTO-005", owasp="A02", severity=Severity.HIGH, confidence=0.82,
        description="Hardcoded IV/nonce: static initialization vector makes encryption predictable",
        recommendation="Generate a fresh cryptographically random IV for every encryption operation",
        python_sinks=[],
        patterns=[r'iv\s*=\s*["\'][0-9a-fA-F]{16,}["\']',
                  r'nonce\s*=\s*["\'][0-9a-fA-F]+["\']',
                  r'IV\s*=\s*b["\'][^"\']+["\']',
                  r'iv\s*=\s*b["\'][\\x00]+["\']'],
    ),
    SinkRule(rule_id="A02-CRYPTO-006", owasp="A02", severity=Severity.HIGH, confidence=0.87,
        description="SSL/TLS verification disabled: MITM attacks possible",
        recommendation="Never set verify=False in production. Use proper certificate validation.",
        python_sinks=[("requests","get"),("requests","post"),("requests","Session")],
        patterns=[r'verify\s*=\s*False',
                  r'ssl\._create_unverified_context\s*\(',
                  r'CERT_NONE',
                  r'check_hostname\s*=\s*False',
                  r'verify_ssl\s*=\s*False',
                  r'ssl_verify\s*=\s*False'],
    ),
    SinkRule(rule_id="A02-CRYPTO-007", owasp="A02", severity=Severity.HIGH, confidence=0.80,
        description="DES/3DES encryption: deprecated, broken — key space is too small",
        recommendation="Replace DES/3DES with AES-256-GCM",
        python_sinks=[("DES","new"),("DES3","new"),("Blowfish","new")],
        patterns=[r'from\s+Crypto\.Cipher\s+import\s+DES\b',
                  r'DES\.new\s*\(',
                  r'DES3\.new\s*\(',
                  r'import\s+pyDES'],
    ),
    # ── A03 More Injection ──────────────────────────────────────────────────
    SinkRule(rule_id="A03-XPATH-001", owasp="A03", severity=Severity.HIGH, confidence=0.83,
        description="XPath Injection: user input used in XPath query string",
        recommendation="Use parameterized XPath or whitelist expected values before querying",
        python_sinks=[("lxml","etree"),("ElementTree",)],
        patterns=[r'xpath\s*\(.*request\.',
                  r'xpath\s*\(.*\+',
                  r'xpath\s*\(\s*f["\']',
                  r'findall\s*\(.*request\.',
                  r'iterfind\s*\(.*request\.'],
    ),
    SinkRule(rule_id="A03-LOGINJ-001", owasp="A03", severity=Severity.MEDIUM, confidence=0.78,
        description="Log Injection: user-controlled data written to logs enabling log forging",
        recommendation="Sanitize log messages: strip newlines (\\r\\n) and escape special chars before logging",
        python_sinks=[("logging","info"),("logging","warning"),("logging","error"),
                      ("logging","debug"),("logger","info"),("logger","warning"),
                      ("logger","error"),("logger","debug"),("logger","critical")],
        patterns=[r'logging\.\w+\s*\(.*request\.',
                  r'logger\.\w+\s*\(.*request\.',
                  r'log\.\w+\s*\(.*request\.',
                  r'print\s*\(.*request\.'],
    ),
    SinkRule(rule_id="A03-EMAILINJ-001", owasp="A03", severity=Severity.HIGH, confidence=0.82,
        description="Email Header Injection: user input in email To/Subject/CC/BCC fields without sanitization",
        recommendation="Strip \\r and \\n from all email header values; use an email library that handles encoding",
        python_sinks=[("smtplib","SMTP"),("send_mail",),("EmailMessage",)],
        patterns=[r'send_mail\s*\(.*request\.',
                  r'EmailMessage\s*\(.*request\.',
                  r'msg\[.(?:To|From|Subject|Cc|Bcc).\]\s*=.*request\.',
                  r'sendmail\s*\(.*request\.'],
    ),
    SinkRule(rule_id="A03-CSVINJECTION-001", owasp="A03", severity=Severity.MEDIUM, confidence=0.77,
        description="CSV/Formula Injection: user data starting with =,+,-,@ exported to CSV without sanitization",
        recommendation="Prefix cells with a single quote or strip leading formula characters from user data",
        python_sinks=[("csv","writer"),("csv","DictWriter")],
        patterns=[r'csv\.writer.*writerow.*request\.',
                  r'writerow\s*\(.*request\.',
                  r'to_csv\s*\(.*\).*request\.',
                  r'writer\.writerow\s*\(.*\+'],
    ),
    SinkRule(rule_id="A03-REDOS-001", owasp="A03", severity=Severity.MEDIUM, confidence=0.75,
        description="ReDoS: user input passed to re.compile() enabling catastrophic backtracking",
        recommendation="Validate that user-supplied regex patterns are safe; use re2 library for untrusted patterns",
        python_sinks=[("re","compile"),("re","match"),("re","search"),("re","fullmatch")],
        patterns=[r're\.compile\s*\(.*request\.',
                  r're\.match\s*\(.*request\.',
                  r're\.search\s*\(.*request\.',
                  r'regex\s*=\s*request\.'],
    ),
    SinkRule(rule_id="A03-GRAPHQL-001", owasp="A03", severity=Severity.HIGH, confidence=0.80,
        description="GraphQL Injection: user input interpolated into raw GraphQL query string",
        recommendation="Use GraphQL variables (parameterized queries); never interpolate user data into query strings",
        python_sinks=[("gql",),("graphql",)],
        patterns=[r'gql\s*\(\s*f["\']',
                  r'graphql\s*\(.*\+.*request\.',
                  r'query\s*=\s*f["\'].*\{.*request\.',
                  r'mutation\s*=\s*f["\'].*\{.*request\.'],
    ),
    SinkRule(rule_id="A03-CRLF-001", owasp="A03", severity=Severity.MEDIUM, confidence=0.80,
        description="CRLF Injection: user input containing \\r\\n inserted into HTTP response headers",
        recommendation="Strip \\r and \\n from any user data placed in HTTP headers or redirects",
        python_sinks=[],
        patterns=[r'response\[.*\]\s*=.*request\.',
                  r'set_cookie\s*\(.*request\.',
                  r'add_header\s*\(.*request\.',
                  r'headers\[.*\]\s*=\s*.*request\.'],
    ),
    SinkRule(rule_id="A03-HOSTHEADER-001", owasp="A03", severity=Severity.MEDIUM, confidence=0.78,
        description="Host Header Injection: HTTP Host header used in generated links or redirects",
        recommendation="Use a configured BASE_URL rather than request.host for generating absolute URLs",
        python_sinks=[],
        patterns=[r'request\.host\b',
                  r'request\.headers\s*\[\s*["\']Host["\']',
                  r'request\.META\s*\[\s*["\']HTTP_HOST["\']',
                  r'Host\s*=\s*request\.'],
    ),
    # ── A04 Insecure Design ─────────────────────────────────────────────────
    SinkRule(rule_id="A04-MASSASSIGN-001", owasp="A04", severity=Severity.HIGH, confidence=0.82,
        description="Mass Assignment: request data passed directly to model constructor without field whitelisting",
        recommendation="Use explicit field assignment or a serializer with only() / exclude() protection",
        python_sinks=[],
        patterns=[r'Model\s*\(\s*\*\*\s*request\.(json|form|POST|data)',
                  r'create\s*\(\s*\*\*\s*request\.',
                  r'update\s*\(\s*\*\*\s*request\.',
                  r'\*\*\s*request\.json\s*\)',
                  r'\*\*\s*request\.form\s*\)',
                  r'\*\*\s*request\.POST\s*\)'],
    ),
    SinkRule(rule_id="A04-TIMING-001", owasp="A04", severity=Severity.MEDIUM, confidence=0.78,
        description="Timing Attack: string equality (==) used to compare secrets — enables timing side-channel",
        recommendation="Use hmac.compare_digest() or secrets.compare_digest() for all secret comparisons",
        python_sinks=[],
        patterns=[r'token\s*==\s*(?:request|user_token|provided)',
                  r'password\s*==\s*(?:request|stored|hash)',
                  r'secret\s*==\s*(?:request|provided|key)',
                  r'api_key\s*==\s*request\.',
                  r'if\s+hmac_value\s*==\s*',
                  r'signature\s*==\s*'],
    ),
    SinkRule(rule_id="A04-ZIPSLIP-001", owasp="A04", severity=Severity.HIGH, confidence=0.88,
        description="Zip Slip: archive extraction path not validated — path traversal via malicious archive",
        recommendation="Always use os.path.realpath() on extracted paths and verify they stay within the target dir",
        python_sinks=[("zipfile","ZipFile"),("tarfile","open"),("tarfile","extractall")],
        patterns=[r'\.extractall\s*\(',
                  r'zipfile\.ZipFile.*extract',
                  r'tarfile\.open.*extractall',
                  r'ZipFile\s*\(.*\)\.extract'],
    ),
    # ── A05 Security Misconfiguration ───────────────────────────────────────
    SinkRule(rule_id="A05-DEBUG-001", owasp="A05", severity=Severity.HIGH, confidence=0.88,
        description="Debug mode enabled in production: exposes stack traces, interactive debugger, config",
        recommendation="Set DEBUG=False in production; use environment-specific settings files",
        python_sinks=[],
        patterns=[r'DEBUG\s*=\s*True',
                  r'app\.run\s*\(.*debug\s*=\s*True',
                  r'FLASK_DEBUG\s*=\s*1',
                  r'app\.debug\s*=\s*True'],
    ),
    SinkRule(rule_id="A05-CORS-001", owasp="A05", severity=Severity.HIGH, confidence=0.85,
        description="Permissive CORS: allowing all origins with credentials enables cross-site data theft",
        recommendation="Specify exact allowed origins; never combine allow_all with supports_credentials=True",
        python_sinks=[("CORS",),("flask_cors","CORS")],
        patterns=[r'CORS\s*\(.*origins\s*=\s*["\'\*]',
                  r'Access-Control-Allow-Origin.*\*',
                  r'allow_headers\s*=\s*\[?\s*["\'\*]',
                  r'cors.*allow_all_origins.*True',
                  r"'*'\s*,\s*supports_credentials\s*=\s*True"],
    ),
    SinkRule(rule_id="A05-ERRORDISC-001", owasp="A05", severity=Severity.MEDIUM, confidence=0.80,
        description="Error/exception information disclosed in HTTP response: exposes stack traces to clients",
        recommendation="Catch exceptions server-side; return generic error messages to clients, log details internally",
        python_sinks=[],
        patterns=[r'return\s+str\s*\(\s*(?:e|err|error|exc|exception)\s*\)',
                  r'jsonify\s*\(\s*\{\s*["\']error["\']\s*:\s*str\s*\(e\)',
                  r'return\s+traceback\.format_exc\s*\(',
                  r'abort\s*\(.*str\s*\(e\)',
                  r'Response\s*\(.*traceback'],
    ),
    SinkRule(rule_id="A05-SECRETKEY-001", owasp="A05", severity=Severity.CRITICAL, confidence=0.90,
        description="Hardcoded Flask/Django SECRET_KEY: session forgery and cookie tampering possible",
        recommendation="Load SECRET_KEY from environment variable or secrets manager; rotate regularly",
        python_sinks=[],
        patterns=[r'SECRET_KEY\s*=\s*["\'][^"\']{4,}["\']',
                  r'app\.secret_key\s*=\s*["\'][^"\']{4,}["\']',
                  r'SECRET_KEY\s*=\s*["\'](?!.*os\.environ)',
                  r'app\.config\[.SECRET_KEY.\]\s*=\s*["\'][^"\']+["\']'],
    ),
    # ── A07 Auth Failures ───────────────────────────────────────────────────
    SinkRule(rule_id="A07-JWT-001", owasp="A07", severity=Severity.CRITICAL, confidence=0.92,
        description="JWT algorithm confusion: accepting 'none' algorithm allows forged tokens",
        recommendation="Explicitly specify allowed algorithms: jwt.decode(token, key, algorithms=['HS256'])",
        python_sinks=[("jwt","decode"),("JWT","decode")],
        patterns=[r'jwt\.decode\s*\([^)]*algorithms\s*=\s*None',
                  r'jwt\.decode\s*\([^)]*\)',
                  r'decode\s*\(.*["\']none["\']',
                  r'options\s*=\s*\{.*verify_signature.*False'],
    ),
    SinkRule(rule_id="A07-JWT-002", owasp="A07", severity=Severity.CRITICAL, confidence=0.90,
        description="Hardcoded JWT secret: token forgery possible if secret is exposed",
        recommendation="Load JWT secret from environment variable; use RS256 with asymmetric keys in production",
        python_sinks=[("jwt","encode"),("jwt","decode")],
        patterns=[r'jwt\.encode\s*\(.*["\'][a-zA-Z0-9+/=]{8,}["\']',
                  r'jwt\.decode\s*\(.*["\'][a-zA-Z0-9+/=]{8,}["\']',
                  r'JWT_SECRET\s*=\s*["\'][^"\']+["\']',
                  r'SECRET\s*=\s*["\'](?:secret|mysecret|changeme|jwt_secret)["\']'],
    ),
    SinkRule(rule_id="A07-SESSION-001", owasp="A07", severity=Severity.HIGH, confidence=0.83,
        description="Session fixation: session ID set from user-controlled input",
        recommendation="Always regenerate session ID on login: session.regenerate() or equivalent",
        python_sinks=[],
        patterns=[r'session\[.id.\]\s*=\s*request\.',
                  r'session\.session_key\s*=\s*request\.',
                  r'PHPSESSID\s*=\s*.*request\.',
                  r'session_id\s*=\s*request\.args\.get'],
    ),
    SinkRule(rule_id="A07-CSRF-001", owasp="A07", severity=Severity.HIGH, confidence=0.80,
        description="CSRF protection disabled: state-changing endpoints vulnerable to cross-site request forgery",
        recommendation="Enable CSRF middleware; use CSRF tokens on all state-changing forms/endpoints",
        python_sinks=[],
        patterns=[r'csrf_exempt\s*\(',
                  r'@csrf_exempt',
                  r'WTF_CSRF_ENABLED\s*=\s*False',
                  r'CSRF_COOKIE_SECURE\s*=\s*False',
                  r'csrfmiddleware.*exempt'],
    ),
    SinkRule(rule_id="A07-COOKIE-001", owasp="A07", severity=Severity.HIGH, confidence=0.82,
        description="Insecure cookie: missing Secure/HttpOnly flags on session cookie",
        recommendation="Set session_cookie_secure=True and session_cookie_httponly=True in production config",
        python_sinks=[("response","set_cookie"),("make_response",)],
        patterns=[r'set_cookie\s*\([^)]*\)(?!.*(?:secure|httponly))',
                  r'SESSION_COOKIE_SECURE\s*=\s*False',
                  r'SESSION_COOKIE_HTTPONLY\s*=\s*False',
                  r'response\.set_cookie\s*\([^)]*(?:secure=False|httponly=False)'],
    ),
    SinkRule(rule_id="A07-WEAKPWD-001", owasp="A07", severity=Severity.MEDIUM, confidence=0.77,
        description="Weak password storage: plain text or reversible encryption used for passwords",
        recommendation="Use bcrypt/argon2/PBKDF2 with high work factor; never store plaintext passwords",
        python_sinks=[],
        patterns=[r'password\s*=\s*request\.(args|form|json)\.',
                  r'db.*password.*=.*request\.',
                  r'INSERT.*password.*%s.*VALUES.*request\.',
                  r'user\.password\s*=\s*(?!bcrypt|argon|pbkdf)'],
    ),
    # ── A08 Data Integrity ──────────────────────────────────────────────────
    SinkRule(rule_id="A08-CELERY-001", owasp="A08", severity=Severity.CRITICAL, confidence=0.88,
        description="Celery pickle serializer: task payloads deserialized via pickle — RCE possible",
        recommendation="Set CELERY_TASK_SERIALIZER='json' and accept_content=['json'] in Celery config",
        python_sinks=[],
        patterns=[r'CELERY_TASK_SERIALIZER\s*=\s*["\']pickle["\']',
                  r'task_serializer\s*=\s*["\']pickle["\']',
                  r'accept_content\s*=\s*\[.*pickle',
                  r'CELERY_ACCEPT_CONTENT.*pickle'],
    ),
    SinkRule(rule_id="A08-REDIS-001", owasp="A08", severity=Severity.CRITICAL, confidence=0.85,
        description="Redis EVAL with user input: arbitrary Lua script execution on Redis server",
        recommendation="Never pass user-controlled data to Redis EVAL; use parameterized Redis commands",
        python_sinks=[("redis","Redis"),("StrictRedis",)],
        patterns=[r'redis.*eval\s*\(.*request\.',
                  r'r\.eval\s*\(.*request\.',
                  r'\.eval\s*\(\s*f["\']',
                  r'redis\.execute_command\s*\(.*EVAL.*request\.'],
    ),
    SinkRule(rule_id="A08-UNSAFE-DESER-002", owasp="A08", severity=Severity.CRITICAL, confidence=0.88,
        description="Insecure deserialization via msgpack with raw=True accepting arbitrary Python objects",
        recommendation="Use msgpack.unpackb(data, raw=False, strict_map_key=True) with schema validation",
        python_sinks=[("msgpack","unpackb"),("msgpack","unpack")],
        patterns=[r'msgpack\.unpackb\s*\(.*request\.',
                  r'msgpack\.unpack\s*\(.*request\.',
                  r'msgpack\.loads\s*\(.*request\.'],
    ),
    # ── A09 Logging ──────────────────────────────────────────────────────────
    SinkRule(rule_id="A09-SENSITIVEDATA-001", owasp="A09", severity=Severity.HIGH, confidence=0.85,
        description="Sensitive data in logs: passwords, tokens, or keys written to log output",
        recommendation="Redact sensitive fields before logging; use structured logging with field masking",
        python_sinks=[("logging","info"),("logging","debug"),("logging","warning"),("logging","error")],
        patterns=[r'logging\.\w+\s*\(.*password',
                  r'logging\.\w+\s*\(.*token',
                  r'logging\.\w+\s*\(.*secret',
                  r'logger\.\w+\s*\(.*password',
                  r'logger\.\w+\s*\(.*api_key',
                  r'print\s*\(.*password\s*='],
    ),
    # ── A10 More SSRF ───────────────────────────────────────────────────────
    SinkRule(rule_id="A10-SSRF-002", owasp="A10", severity=Severity.HIGH, confidence=0.84,
        description="SSRF via file:// or gopher:// scheme in user-supplied URL",
        recommendation="Whitelist URL schemes (http/https only); parse and validate scheme before fetching",
        python_sinks=[],
        patterns=[r'(?:file|gopher|dict|ldap|ftp)://.*request\.',
                  r'urlopen\s*\(.*(?:file|gopher|dict)://',
                  r'requests\.\w+\s*\(.*(?:file|gopher)://'],
    ),
    SinkRule(rule_id="A10-SSRF-003", owasp="A10", severity=Severity.HIGH, confidence=0.82,
        description="SSRF via DNS rebinding: URL validated before fetch but can be rebound to internal IP",
        recommendation="Re-resolve hostname at request time; block private IP ranges (RFC1918) and localhost",
        python_sinks=[],
        patterns=[r'socket\.gethostbyname\s*\(.*request\.',
                  r'dns\.resolver\.resolve\s*\(.*request\.',
                  r'getaddrinfo\s*\(.*request\.'],
    ),
]

# Merge extended rules into the base rules list at import time
BUILTIN_RULES.extend(EXTENDED_RULES)

# Import and merge massive scanner expansion components
try:
    from ._jinject_ext import EXTENDED_RULES_BATCH
    BUILTIN_RULES.extend(EXTENDED_RULES_BATCH)
except ImportError:
    try:
        from _jinject_ext import EXTENDED_RULES_BATCH
        BUILTIN_RULES.extend(EXTENDED_RULES_BATCH)
    except ImportError:
        pass
