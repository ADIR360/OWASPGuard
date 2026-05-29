"""
Java SAST Scanner for OWASPGuard.

Covers Spring Boot, Jakarta EE, Android, and plain Java codebases.
Detects OWASP Top-10 patterns using AST-aware regex, context windowing,
and sanitizer recognition.
"""
import re
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple


# ─────────────────────────────────────────────────────────────────────────────
# Pattern registry: (regex, vuln_type, severity, owasp, description, negative_lookahead)
# ─────────────────────────────────────────────────────────────────────────────
_JAVA_PATTERNS: List[Tuple[str, str, str, str, str, Optional[str]]] = [

    # ── A03: Injection ────────────────────────────────────────────────────────

    # SQL Injection — JDBC string concat
    (
        r'(executeQuery|executeUpdate|execute|prepareStatement)\s*\(\s*(?:"[^"]*"\s*\+|[^"(]+\+\s*")',
        "sql_injection", "HIGH", "A03",
        "JDBC query built with string concatenation. Use PreparedStatement with parameter placeholders.",
        r'prepareStatement\s*\('   # already using prepared statement → skip
    ),
    # SQL via String.format / String.join
    (
        r'(executeQuery|execute)\s*\(\s*String\.(format|join)',
        "sql_injection", "HIGH", "A03",
        "String.format() in JDBC query allows SQL injection. Use PreparedStatement.",
        None
    ),

    # Command Injection — Runtime.exec with user input concatenation
    (
        r'Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+',
        "command_injection", "CRITICAL", "A03",
        "Runtime.exec() with dynamic string allows OS command injection. Use ProcessBuilder with argument list.",
        None
    ),
    # ProcessBuilder with shell=true equivalent
    (
        r'ProcessBuilder\s*\([^)]*Arrays\.asList\s*\(\s*"(?:sh|bash|cmd|powershell)"',
        "command_injection", "HIGH", "A03",
        "ProcessBuilder invokes shell interpreter. Avoid passing user input to shell commands.",
        None
    ),
    # ScriptEngine eval
    (
        r'ScriptEngine\b.*\.eval\s*\(',
        "code_injection", "CRITICAL", "A03",
        "ScriptEngine.eval() with dynamic input allows arbitrary code execution.",
        None
    ),

    # XSS — Servlet response write with user input
    (
        r'(?:out|response)\.(?:print|println|write)\s*\([^)]*(?:request\.getParameter|getHeader|getQueryString)',
        "xss", "HIGH", "A03",
        "Servlet writes unescaped user input to response. Encode with ESAPI or StringEscapeUtils before output.",
        None
    ),

    # XXE — unprotected XML parsers
    (
        r'DocumentBuilderFactory\.newInstance\(\)',
        "xxe", "HIGH", "A03",
        "DocumentBuilderFactory is XXE-vulnerable by default. Set FEATURE_SECURE_PROCESSING and disable external entities.",
        r'setFeature\s*\(\s*"http://apache.org/xml/features/disallow-doctype-decl"'
    ),
    (
        r'SAXParserFactory\.newInstance\(\)',
        "xxe", "MEDIUM", "A03",
        "SAXParserFactory may allow XXE. Disable external entity processing explicitly.",
        r'setFeature\s*\(\s*XMLConstants'
    ),
    (
        r'XMLInputFactory\.newInstance\(\)',
        "xxe", "MEDIUM", "A03",
        "XMLInputFactory allows XXE by default. Set IS_SUPPORTING_EXTERNAL_ENTITIES to false.",
        r'setProperty\s*\(\s*XMLInputFactory\.IS_SUPPORTING_EXTERNAL_ENTITIES'
    ),

    # ── A02: Cryptographic Failures ───────────────────────────────────────────

    # Weak hash algorithms
    (
        r'MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)',
        "weak_hash", "HIGH", "A02",
        "MD5/SHA-1 are cryptographically broken. Use SHA-256 or SHA-3.",
        None
    ),
    # Weak cipher
    (
        r'Cipher\.getInstance\s*\(\s*"(?:DES|RC2|RC4|Blowfish|AES/ECB)[^"]*"\s*\)',
        "weak_crypto", "HIGH", "A02",
        "Weak or misconfigured cipher. Use AES/GCM/NoPadding instead of ECB or legacy algorithms.",
        None
    ),
    # Hardcoded IV / weak random for crypto
    (
        r'new\s+(?:Random|SecureRandom)\s*\(\s*\d+\s*\)',  # seeded with constant
        "weak_random", "MEDIUM", "A02",
        "Seeded Random with constant value is predictable. Use SecureRandom() without seed for cryptographic operations.",
        None
    ),
    # SSL verification disabled
    (
        r'setHostnameVerifier\s*\(\s*(?:new\s+)?(?:AllowAllHostnameVerifier|NullHostnameVerifier)',
        "ssl_verification_disabled", "HIGH", "A02",
        "SSL hostname verification disabled. This allows MITM attacks. Remove custom HostnameVerifier.",
        None
    ),
    (
        r'ALLOW_ALL_HOSTNAME_VERIFIER',
        "ssl_verification_disabled", "HIGH", "A02",
        "ALLOW_ALL_HOSTNAME_VERIFIER disables SSL hostname verification, enabling MITM attacks.",
        None
    ),
    # TrustManager that trusts all
    (
        r'X509TrustManager\b[\s\S]{0,300}getAcceptedIssuers\s*\(\s*\)\s*\{\s*return\s*(?:null|new\s+X509Certificate\[0\])',
        "ssl_verification_disabled", "CRITICAL", "A02",
        "Custom X509TrustManager that trusts all certificates enables MITM attacks.",
        None
    ),

    # ── A02: Hardcoded Secrets ────────────────────────────────────────────────

    (
        r'(?:password|passwd|secret|apiKey|api_key|token|clientSecret)\s*=\s*"[^"]{8,}"',
        "hardcoded_secret", "CRITICAL", "A02",
        "Hardcoded credential detected. Store secrets in environment variables or a secrets manager (AWS Secrets Manager, Vault).",
        r'(?:getenv|getProperty|System\.getenv)'  # reading from env → OK
    ),
    (
        r'(?:AWS_SECRET|AKID|AKIA)[A-Z0-9]{10,}',
        "hardcoded_aws_key", "CRITICAL", "A02",
        "Hardcoded AWS credential. Rotate immediately and use IAM roles or Secrets Manager.",
        None
    ),

    # ── A08: Unsafe Deserialization ───────────────────────────────────────────

    (
        r'new\s+ObjectInputStream\s*\(',
        "unsafe_deserialization", "HIGH", "A08",
        "Java native deserialization is a known RCE vector. Use JSON/Protobuf or implement a LookAheadObjectInputStream whitelist.",
        None
    ),
    (
        r'readObject\s*\(\s*\)',
        "unsafe_deserialization", "HIGH", "A08",
        "readObject() on untrusted data enables gadget-chain RCE. Validate class whitelist or migrate to safer format.",
        None
    ),
    # XStream deserialization
    (
        r'new\s+XStream\s*\(',
        "unsafe_deserialization", "HIGH", "A08",
        "XStream.fromXML() on untrusted input allows RCE. Call xstream.setupDefaultSecurity() and allowTypes().",
        r'setupDefaultSecurity|allowTypesByWildcard|allowTypes'
    ),
    # Jackson polymorphic deserialization
    (
        r'enableDefaultTyping\s*\(',
        "unsafe_deserialization", "HIGH", "A08",
        "Jackson's enableDefaultTyping() allows polymorphic type abuse leading to RCE. Use @JsonTypeInfo with explicit allowlist.",
        None
    ),

    # ── A01: Broken Access Control ────────────────────────────────────────────

    # Path traversal via File construction with user input
    (
        r'new\s+File\s*\([^)]*(?:getParameter|getHeader|getPathVariable)',
        "path_traversal", "HIGH", "A01",
        "File constructed from user-controlled input allows path traversal. Canonicalize and validate against an allowlist basedir.",
        None
    ),
    # Direct object reference in DB query without auth check
    (
        r'findById\s*\(\s*(?:getParameter|id|userId)',
        "idor", "MEDIUM", "A01",
        "Direct object reference without ownership check. Verify the authenticated user owns the requested resource.",
        None
    ),

    # ── A10: SSRF ─────────────────────────────────────────────────────────────

    (
        r'new\s+URL\s*\([^)]*(?:getParameter|getHeader|request\.get)',
        "ssrf", "HIGH", "A10",
        "URL constructed from user input enables SSRF. Validate against an allowlist of permitted domains/IPs.",
        None
    ),
    (
        r'HttpClient\b.*\.(?:get|post|execute)\s*\([^)]*(?:getParameter|userInput|url)',
        "ssrf", "HIGH", "A10",
        "HTTP client request with user-controlled URL allows SSRF. Validate and restrict target URLs.",
        None
    ),

    # ── A05: Security Misconfiguration ────────────────────────────────────────

    # CORS wildcard in Spring
    (
        r'allowedOrigins\s*\(\s*"\*"\s*\)',
        "cors_wildcard", "MEDIUM", "A05",
        "CORS allowedOrigins(*) permits any origin. Restrict to known domains.",
        None
    ),
    # Debug endpoint / actuator all exposed
    (
        r'management\.endpoints\.web\.exposure\.include\s*=\s*\*',
        "exposed_actuator", "HIGH", "A05",
        "All Spring Actuator endpoints exposed. Restrict to health/info or secure with auth.",
        None
    ),
    # SQL error details leaked
    (
        r'\.printStackTrace\s*\(',
        "info_disclosure", "LOW", "A05",
        "Stack trace printed to output. Log to server-side logger instead of stdout/response.",
        None
    ),

    # ── A09: Logging Failures ─────────────────────────────────────────────────

    # Logging user input directly (log injection)
    (
        r'(?:log|LOG|logger|LOGGER)\.(?:info|warn|error|debug)\s*\([^)]*(?:getParameter|getHeader|request\.get)',
        "log_injection", "MEDIUM", "A09",
        "User input logged without sanitization. Strip CR/LF characters to prevent log injection.",
        None
    ),
]


# ─────────────────────────────────────────────────────────────────────────────
# Context window extractor
# ─────────────────────────────────────────────────────────────────────────────
def _context_window(lines: List[str], line_num: int, radius: int = 10) -> str:
    start = max(0, line_num - radius - 1)
    end   = min(len(lines), line_num + radius)
    return "".join(lines[start:end])


def _has_sanitizer_in_context(context: str, vuln_type: str) -> bool:
    """Return True if a sanitizer / mitigation is detectable in the context window."""
    sanitizers = {
        "sql_injection":         [r'prepareStatement\s*\(', r'setString\s*\(', r'setInt\s*\(', r'NamedParameterJdbcTemplate'],
        "xss":                   [r'ESAPI\.encoder', r'StringEscapeUtils\.escapeHtml', r'HtmlUtils\.htmlEscape', r'Encode\.forHtml'],
        "command_injection":     [r'ProcessBuilder\s*\(\s*Arrays\.asList', r'shlex', r'allowlist'],
        "path_traversal":        [r'getCanonicalPath', r'normalize\s*\(', r'startsWith\s*\(basedir'],
        "xxe":                   [r'setFeature', r'XMLConstants', r'FEATURE_SECURE_PROCESSING'],
        "unsafe_deserialization": [r'LookAheadObjectInputStream', r'setupDefaultSecurity', r'allowTypes'],
        "ssrf":                  [r'allowedHosts', r'isPrivate\b', r'allowlist', r'denylist'],
    }
    patterns = sanitizers.get(vuln_type, [])
    return any(re.search(p, context) for p in patterns)


# ─────────────────────────────────────────────────────────────────────────────
# Scanner class
# ─────────────────────────────────────────────────────────────────────────────
class JavaScanner:
    """SAST scanner for Java source files (.java)."""

    SUPPORTED_EXTENSIONS = {".java"}

    def __init__(self):
        self._compiled = [
            (re.compile(pattern, re.DOTALL | re.MULTILINE), vtype, sev, owasp, desc, neg)
            for pattern, vtype, sev, owasp, desc, neg in _JAVA_PATTERNS
        ]

    def scan_file(self, file_path: Path) -> List[Dict[str, Any]]:
        if file_path.suffix not in self.SUPPORTED_EXTENSIONS:
            return []

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []

        lines = content.splitlines(keepends=True)
        findings: List[Dict[str, Any]] = []

        for regex, vuln_type, severity, owasp, description, neg_pattern in self._compiled:
            for match in regex.finditer(content):
                line_num = content[:match.start()].count("\n") + 1
                line_content = lines[line_num - 1].rstrip() if line_num <= len(lines) else ""

                # Skip commented-out lines
                stripped = line_content.lstrip()
                if stripped.startswith("//") or stripped.startswith("*"):
                    continue

                # Skip test files (low signal)
                if any(p in str(file_path).lower() for p in ["/test/", "Test.java", "Spec.java"]):
                    severity = "LOW"   # still report but as low

                # Negative lookahead: skip if mitigating pattern present on same line
                if neg_pattern and re.search(neg_pattern, line_content):
                    continue

                # Context window sanitizer check
                context = _context_window(lines, line_num, radius=8)
                if _has_sanitizer_in_context(context, vuln_type):
                    continue

                findings.append({
                    "type":                 vuln_type,
                    "vuln_type":            vuln_type,
                    "severity":             severity,
                    "owasp_category":       owasp,
                    "owasp_category_full":  f"{owasp}:2021 - {description[:60]}",
                    "description":          description,
                    "recommendation":       description,   # full desc is actionable
                    "file_path":            str(file_path),
                    "line_number":          line_num,
                    "line_content":         line_content.strip(),
                    "match":                match.group(0)[:200],
                    "confidence":           "high",
                    "exploitability":       "high" if severity == "CRITICAL" else "medium",
                    "scan_type":            "SAST",
                    "rule_id":              f"JAVA-{vuln_type.upper()}-{line_num}",
                    "context_window":       context,
                })

        return findings

    def scan_directory(self, directory: Path) -> List[Dict[str, Any]]:
        all_findings: List[Dict[str, Any]] = []
        for java_file in directory.rglob("*.java"):
            try:
                all_findings.extend(self.scan_file(java_file))
            except Exception:
                pass
        return all_findings
