"""
GNN Vulnerability Patterns — Source / Sink / Sanitizer Taxonomy
================================================================

This module is the security knowledge base used during graph construction.
Every source, sink and sanitizer token here informs node feature vectors
that are then consumed by the taint propagation engine.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Taint Sources — user-controlled inputs
# ---------------------------------------------------------------------------

TAINT_SOURCES: dict[str, dict[str, list[str]]] = {
    "python": {
        "HTTP_INPUT": [
            "request.args",
            "request.form",
            "request.json",
            "request.data",
            "request.get_json",
            "request.values",
            "request.files",
            "request.cookies",
            "request.headers",
            "flask.request",
            "django.http.request",
            "self.request.data",
            "self.request.query_params",
            # DRF
            "request.query_params",
            "request.POST",
            "request.GET",
        ],
        "ENV_INPUT": [
            "os.environ",
            "os.getenv",
            "sys.argv",
        ],
        "FILE_INPUT": [
            "open(",
            ".read(",
            ".readline(",
            ".readlines(",
        ],
        "SOCKET_INPUT": [
            "socket.recv",
            "conn.recv",
        ],
        "CLI_INPUT": [
            "input(",
            "raw_input(",
            "argparse",
            "click.argument",
            "click.option",
        ],
    },
    "javascript": {
        "HTTP_INPUT": [
            "req.body",
            "req.query",
            "req.params",
            "req.headers",
            "req.cookies",
            "request.body",
            "ctx.request.body",     # Koa
            "ctx.query",            # Koa
            "event.body",           # AWS Lambda
            "event.queryStringParameters",
        ],
        "DOM_INPUT": [
            "location.search",
            "location.hash",
            "document.URL",
            "window.location",
            "URLSearchParams",
            "document.cookie",
            "document.referrer",
        ],
        "SOCKET_INPUT": [
            "socket.on(",
            "ws.on(",
        ],
    },
}

# ---------------------------------------------------------------------------
# Taint Sinks — dangerous operations
# ---------------------------------------------------------------------------

TAINT_SINKS: dict[str, dict] = {
    "SQL_INJECTION": {
        "python": [
            ".execute(",
            ".executemany(",
            ".raw(",
            "RawSQL(",
            "cursor.execute(",
            "db.execute(",
            "engine.execute(",
        ],
        "javascript": [
            ".query(",
            ".execute(",
            ".raw(",
            "db.run(",
            "pool.query(",
            "sequelize.query(",
        ],
        "owasp": "A03",
        "cwe": "CWE-89",
        "severity": "HIGH",
        "vuln_type": "sql_injection",
    },
    "COMMAND_INJECTION": {
        "python": [
            "os.system(",
            "os.popen(",
            "subprocess.call(",
            "subprocess.run(",
            "subprocess.Popen(",
            "subprocess.check_output(",
            "eval(",
            "exec(",
            "compile(",
            "__import__(",
        ],
        "javascript": [
            "child_process.exec(",
            "child_process.execSync(",
            "child_process.spawn(",
            "exec(",
            "execSync(",
            "eval(",
            "Function(",
            "new Function(",
        ],
        "owasp": "A03",
        "cwe": "CWE-78",
        "severity": "CRITICAL",
        "vuln_type": "command_injection",
    },
    "XSS": {
        "python": [
            "render_template_string(",
            "Markup(",
            "jinja2.Template(",
        ],
        "javascript": [
            "innerHTML",
            "outerHTML",
            "document.write(",
            "document.writeln(",
            "insertAdjacentHTML(",
            "dangerouslySetInnerHTML",
            ".html(",
        ],
        "owasp": "A03",
        "cwe": "CWE-79",
        "severity": "HIGH",
        "vuln_type": "xss",
    },
    "PATH_TRAVERSAL": {
        "python": [
            "open(",
            "os.path.join(",
            "send_file(",
            "send_from_directory(",
            "Path(",
            "pathlib.Path(",
        ],
        "javascript": [
            "fs.readFile(",
            "fs.readFileSync(",
            "fs.createReadStream(",
            "fs.writeFile(",
            "path.join(",
            "res.sendFile(",
        ],
        "owasp": "A01",
        "cwe": "CWE-22",
        "severity": "HIGH",
        "vuln_type": "path_traversal",
    },
    "SSRF": {
        "python": [
            "requests.get(",
            "requests.post(",
            "requests.put(",
            "requests.delete(",
            "urllib.request.urlopen(",
            "urllib.urlopen(",
            "httpx.get(",
            "httpx.post(",
            "aiohttp.ClientSession(",
        ],
        "javascript": [
            "fetch(",
            "axios.get(",
            "axios.post(",
            "axios.put(",
            "axios.delete(",
            "http.request(",
            "https.request(",
            "got(",
            "node-fetch",
        ],
        "owasp": "A10",
        "cwe": "CWE-918",
        "severity": "HIGH",
        "vuln_type": "ssrf",
    },
    "DESERIALIZATION": {
        "python": [
            "pickle.loads(",
            "pickle.load(",
            "yaml.load(",
            "marshal.loads(",
            "jsonpickle.decode(",
            "dill.loads(",
        ],
        "javascript": [
            "serialize-javascript",
            "unserialize(",
            "node-serialize",
        ],
        "owasp": "A08",
        "cwe": "CWE-502",
        "severity": "CRITICAL",
        "vuln_type": "unsafe_deserialization",
    },
    "OPEN_REDIRECT": {
        "python": [
            "redirect(",
            "HttpResponseRedirect(",
        ],
        "javascript": [
            "res.redirect(",
            "location.href =",
            "window.location =",
            "window.location.replace(",
            "window.location.assign(",
        ],
        "owasp": "A01",
        "cwe": "CWE-601",
        "severity": "MEDIUM",
        "vuln_type": "open_redirect",
    },
    "SSTI": {
        "python": [
            "render_template_string(",
            "jinja2.Template(",
            ".render(",
        ],
        "javascript": [
            "pug.render(",
            "ejs.render(",
            "handlebars.compile(",
        ],
        "owasp": "A03",
        "cwe": "CWE-94",
        "severity": "CRITICAL",
        "vuln_type": "ssti",
    },
}

# ---------------------------------------------------------------------------
# Sanitizers — operations that neutralise taint
# ---------------------------------------------------------------------------

SANITIZERS: dict[str, dict[str, list[str]]] = {
    "SQL": {
        "python": [
            # Parameterised queries
            "cursor.execute(%s",
            "cursor.execute(?",
            "db.session.query(",
            "filter_by(",
            "filter(",
            "sqlalchemy",
            "ORM",
        ],
        "javascript": [
            "?",             # placeholder in prepared statement
            "$1",            # pg placeholder
            "prepare(",
            "sequelize.literal(",
        ],
    },
    "HTML": {
        "python": [
            "html.escape(",
            "markupsafe.escape(",
            "cgi.escape(",
            "bleach.clean(",
        ],
        "javascript": [
            "DOMPurify.sanitize(",
            "sanitizeHtml(",
            "escape(",
            "encodeURIComponent(",
            "he.encode(",
            "xss(",
        ],
    },
    "CMD": {
        "python": [
            "shlex.quote(",
            "shlex.split(",
            "pipes.quote(",
        ],
        "javascript": [
            "shell-escape",
            "shellescape(",
        ],
    },
    "PATH": {
        "python": [
            "os.path.basename(",
            "secure_filename(",
            "Path(",
            "os.path.realpath(",
            "os.path.abspath(",
        ],
        "javascript": [
            "path.basename(",
            "path.normalize(",
        ],
    },
    "REDIRECT": {
        "python": [
            "url_for(",
            "is_safe_url(",
        ],
        "javascript": [
            "url.parse(",
        ],
    },
}

# ---------------------------------------------------------------------------
# Known FP contexts — pre-seeded suppression rules (before user feedback)
# ---------------------------------------------------------------------------

KNOWN_FP_CONTEXTS: list[dict] = [
    # Static href/src values in JSX — not runtime network calls
    {
        "description": "Static URL in JSX/HTML attribute",
        "condition": "ast_node_type == 'string' and parent_type in ('jsx_attribute', 'attribute')",
        "vuln_types": ["ssrf"],
        "confidence_override": 0.05,
    },
    # Legal/privacy/terms components — display-only text
    {
        "description": "Legal/display-only React component",
        "condition": "file_name_lower in ('legal', 'privacy', 'terms', 'cookie', 'about')",
        "vuln_types": ["xss", "ssrf"],
        "confidence_override": 0.05,
    },
    # Migration files contain intentional raw SQL
    {
        "description": "Database migration file — raw SQL is intentional",
        "condition": "'/migrations/' in file_path or '/migrate/' in file_path",
        "vuln_types": ["sql_injection"],
        "confidence_override": 0.0,
    },
    # Test fixtures — intentional unsafe patterns for unit tests
    {
        "description": "Test / fixture file",
        "condition": "file_name.startswith('test_') or '.test.' in file_name or '.spec.' in file_name",
        "vuln_types": ["*"],
        "confidence_override": 0.05,
    },
]

# ---------------------------------------------------------------------------
# Files / patterns the GNN scanner must skip entirely
# ---------------------------------------------------------------------------

GNN_SKIP_PATTERNS: list[str] = [
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "poetry.lock",
    "Pipfile.lock",
    "*.min.js",
    "*.min.css",
    "*.bundle.js",
    "*.map",
    # Test files — FP hotbed
    "test_*",
    "*_test.py",
    "*.test.*",
    "*.spec.*",
    # Static / legal content
    "legal*",
    "privacy*",
    "terms*",
    "CHANGELOG*",
    "LICENSE*",
    # Build / dependency artefacts
    "node_modules/",
    "dist/",
    "build/",
    "migrations/",
    "migrate/",
    "__pycache__/",
    ".git/",
]
