"""
Ollama AI Verifier — per-finding AI verification for OWASPGuard.

Processes each finding individually through phi3:mini for:
  - Accurate TRUE/FALSE positive determination  
  - One-sentence reasoning per finding
  - Auto-suppression of high-confidence false positives

Requires: ollama serve (runs automatically after install on Mac)
Model:    phi3:mini (2.2 GB — fast, precise)
"""
import json
import logging
import re
import subprocess
import sys

log = logging.getLogger(__name__)

_DEFAULT_MODEL = "phi3:mini"
_MIN_ML_CONFIDENCE = 0.30    # verify findings above this ML score (or no ML score)
_MAX_FINDINGS     = 60       # safety cap — cap raised earlier but now we parallelize
_FP_SUPPRESS_THRESHOLD = 0.75  # suppress if AI says FP with >= 75% confidence
_PARALLEL_WORKERS = 2        # Ollama is single-threaded; 2 keeps queue warm without thrashing


# ---------------------------------------------------------------------------
# Pre-verification heuristic filter
# ---------------------------------------------------------------------------

def _is_obvious_false_positive(finding: dict) -> bool:
    """Pre-screen findings to auto-classify obvious false positives.
    
    This runs BEFORE sending to Ollama, saving LLM calls and catching
    FPs that even the LLM sometimes misses. Returns True if the finding
    is almost certainly a false positive.
    
    IMPORTANT: This filter must be CONSERVATIVE — only mark things as FP
    when we are >95% certain. False negatives (missing an FP) are acceptable;
    false classifications (marking a TP as FP) are NOT.
    """
    line = (finding.get('line_content') or '').lower().strip()
    file_path = (finding.get('file_path') or '').lower()
    vuln_type = (finding.get('type') or finding.get('vuln_type') or '').lower()
    
    # ── 1. Comments only (NOT imports — imports can indicate vulnerable deps) ──
    if line.startswith('#') and not line.startswith('#!'):
        return True
    if line.startswith('//') or line.startswith('/*'):
        return True
    if line.startswith('"""') or line.startswith("'''"):
        return True
    
    # ── 2. Test / mock files ONLY (be precise — not directories) ──
    import os
    name = os.path.basename(file_path)
    if name.startswith('test_') or name.endswith('_test.py') or name.endswith('.test.js') or name.endswith('.test.ts'):
        return True
    if name.endswith('.example') or name.endswith('.sample') or name == '.env.example':
        return True
    # Mock/fixture directories
    mock_dirs = ['/mocks/', '/__mocks__/', '/fixtures/', '/mock/']
    if any(d in file_path for d in mock_dirs):
        return True
    
    # ── 3. Environment variable lookups — only for secret/credential findings ──
    if any(k in vuln_type for k in ['hardcoded', 'secret', 'api_key', 'credential']):
        env_lookups = ['os.environ', 'os.getenv', 'environ.get', 'environ[',
                       'process.env.', 'dotenv']
        if any(p in line for p in env_lookups):
            return True
        
        # Only exact placeholder matches (very conservative)
        val_match = re.search(r'["\']([^"\']+)["\']', line)
        if val_match:
            val = val_match.group(1).lower().strip()
            placeholders = {
                'changeme', 'change_me', 'placeholder', 'replace_me',
                'your_password', 'your_key', 'your_token', 'xxx', '***',
            }
            if val in placeholders:
                return True
    
    # ── 5. Lock / package manifest files ── 
    # These contain base64 SHA-512 integrity hashes that randomly contain
    # cipher names (RC2, DES, RC4) and are NEVER executable code.
    import os
    _name = os.path.basename(file_path)
    _LOCK_FILES = {
        'package-lock.json', 'yarn.lock', 'npm-shrinkwrap.json',
        'pipfile.lock', 'poetry.lock', 'gemfile.lock', 'composer.lock',
    }
    if _name.lower() in _LOCK_FILES:
        return True
    # Minified / compiled / map files are not source code
    for ext in ('.min.js', '.min.css', '.map', '.pyc', '.lock'):
        if _name.endswith(ext):
            return True

    # ── 6. Lines that are base64 integrity hashes or long data values ──
    # e.g. "integrity": "sha512-1oDcnEp3..."  /  "sha256-abc...=="
    if re.search(r'(?:\"integrity\"\s*:\s*)?\"?(sha\d+|md5)-[A-Za-z0-9+/=]{10,}\"?', line, re.IGNORECASE):
        return True
    # Very long base64 values embedded in JSON/lock files
    if re.search(r'\"[A-Za-z0-9+/=]{40,}\"', line):
        return True

    # ── 7. eval/exec on constant string literals ──
    # eval("1+1") or exec("pass") in test runners / compile-time AST tools.
    # These are bad practice but NOT exploitable injection.
    if vuln_type in ('code_injection', 'command_injection'):
        if re.search(r'\b(?:eval|exec)\s*\(\s*["\'][^"\']*["\']\s*\)', line):
            return True

    # ── 8. DEBUG=True in dev/local/test settings files ──
    if vuln_type == 'debug_enabled':
        _name = os.path.basename(file_path)
        _dev_words = ('dev', 'local', 'test', 'staging', 'sandbox', 'ci', 'debug')
        if any(w in _name.lower() for w in _dev_words):
            return True

    # ── 9. verify=False outside an HTTP client call context ──
    # ssl.SSLContext.verify_mode = ssl.CERT_NONE is valid config;
    # requests.get(url, verify=False) is dangerous.
    if vuln_type == 'ssl_verification_disabled':
        _http_tokens = ['requests.', 'httpx.', '.get(', '.post(', '.put(',
                        'session.', 'urllib.request', 'urlopen(']
        if not any(tok in line for tok in _http_tokens):
            return True

    return False


# ---------------------------------------------------------------------------
# Composite Confidence Scorer
# ---------------------------------------------------------------------------

def compute_confidence_score(finding: dict) -> float:
    """
    Compute a composite [0.0 – 1.0] confidence score for a finding.

    Formula:
        score = (ml_confidence × 0.40)
              + (ai_confidence × 0.40)
              + (heuristic_score × 0.20)

    Where heuristic_score starts at 1.0 and is penalised by FP signals
    already computed in _is_obvious_false_positive().

    Findings with score < AI_REVIEW_THRESHOLD should be queued for
    Ollama re-verification.
    """
    import os as _os

    line      = (finding.get('line_content') or finding.get('code_snippet') or '').strip()
    file_path = (finding.get('file_path') or '').lower()
    vuln_type = (finding.get('type') or finding.get('vuln_type') or '').lower()
    basename  = _os.path.basename(file_path)

    # ── 1. ML confidence component ───────────────────────────────────────────
    ml_conf = finding.get('ml_confidence')
    if ml_conf is None:
        # No ML score — treat as 0.50 (middle, not absence of signal)
        ml_comp = 0.50
    else:
        ml_comp = float(ml_conf)

    # ── 2. AI confidence component (from previous Ollama run, if any) ────────
    ai_conf    = finding.get('ai_confidence')
    ai_verdict = (finding.get('ai_verdict') or '').upper()
    if ai_conf is None:
        # Never been through Ollama — treat as 0.50
        ai_comp = 0.50
    else:
        ai_conf_f = float(ai_conf)
        if ai_verdict == 'FALSE_POSITIVE':
            # FP signal: high ai_confidence means LOW overall confidence
            ai_comp = 1.0 - ai_conf_f
        else:
            ai_comp = ai_conf_f

    # ── 3. Heuristic score — penalise known FP signals ───────────────────────
    heuristic = 1.0

    _LOCK_NAMES = {
        'package-lock.json', 'yarn.lock', 'npm-shrinkwrap.json',
        'pipfile.lock', 'poetry.lock', 'gemfile.lock', 'composer.lock',
        'cargo.lock', 'go.sum', 'pnpm-lock.yaml', 'packages.lock.json',
    }
    _LOCK_EXTS = ('.min.js', '.min.css', '.map', '.pyc', '.lock', '.min.jsx')

    if basename.lower() in _LOCK_NAMES:
        heuristic -= 0.90  # almost certainly FP
    elif any(basename.lower().endswith(e) for e in _LOCK_EXTS):
        heuristic -= 0.80

    line_lower = line.lower().strip()
    if line_lower.startswith(('#', '//', '/*', '"""', "'''")):
        heuristic -= 0.70   # comment line

    if re.search(r'(sha\d+|md5)-[A-Za-z0-9+/=]{40,}', line, re.IGNORECASE):
        heuristic -= 0.85   # integrity hash

    if re.search(r'"(resolved|version|integrity)"\s*:', line):
        heuristic -= 0.70   # lock file JSON field

    name = basename
    if (name.startswith('test_') or name.endswith('_test.py')
            or name.endswith('.test.js') or name.endswith('.spec.js')):
        heuristic -= 0.40   # test file

    if any(d in file_path for d in ['/mocks/', '/__mocks__/', '/fixtures/', '/mock/']):
        heuristic -= 0.50   # mock/fixture directory

    if vuln_type in ('code_injection', 'command_injection'):
        if re.search(r'\b(?:eval|exec)\s*\(\s*["\'][^"\']*["\']\s*\)', line):
            heuristic -= 0.60   # constant-arg eval/exec

    if any(k in vuln_type for k in ['hardcoded', 'secret', 'api_key', 'credential']):
        env_lookups = ['os.environ', 'os.getenv', 'environ.get', 'process.env.']
        if any(p in line_lower for p in env_lookups):
            heuristic -= 0.70   # reading from env, not hardcoded

    heuristic = max(0.0, min(1.0, heuristic))

    # ── Final weighted composite ─────────────────────────────────────────────
    score = (ml_comp * 0.40) + (ai_comp * 0.40) + (heuristic * 0.20)
    return round(min(1.0, max(0.0, score)), 4)


# Default threshold — findings below this are auto-queued for AI review
AI_REVIEW_THRESHOLD = 0.55


# ---------------------------------------------------------------------------
# Ollama connectivity
# ---------------------------------------------------------------------------

def _ensure_ollama_running() -> bool:
    """Start ollama serve if not already running, return True if available."""
    try:
        import ollama as _ol
        _ol.list()
        return True
    except Exception:
        pass

    # Try to start daemon with retry
    try:
        subprocess.Popen(
            ["ollama", "serve"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        import time
        for attempt in range(4):
            time.sleep(1 + attempt)
            try:
                import ollama as _ol
                _ol.list()
                log.info("[Ollama] Daemon started automatically (attempt %d)", attempt + 1)
                return True
            except Exception:
                continue
    except FileNotFoundError:
        log.warning("[Ollama] 'ollama' command not found. Install from https://ollama.com")
    except Exception as exc:
        log.warning("[Ollama] Cannot start daemon: %s", exc)
    return False


def _model_available(model: str) -> bool:
    """Return True if the model is already pulled locally."""
    try:
        import ollama as _ol
        models = _ol.list()
        names = [m.model for m in models.models]
        return any(model in n for n in names)
    except Exception:
        return False


def _call_ollama(model: str, prompt: str) -> str:
    """Call Ollama synchronously and return raw response text.
    
    num_predict=180 is enough for a 3-field JSON verdict with one-sentence reasoning.
    Cutting it from 512 → 180 reduces per-call latency by ~60% on phi3:mini.
    """
    try:
        import ollama as _ol
        resp = _ol.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            format="json",
            options={"temperature": 0.05, "num_predict": 320, "num_ctx": 4096},
        )
        return resp["message"]["content"]
    except Exception as exc:
        log.debug("[Ollama] call failed: %s", exc)
        return ""


# ---------------------------------------------------------------------------
# Per-finding prompt
# ---------------------------------------------------------------------------

def _build_prompt(finding: dict) -> str:
    """Build a world-class structured prompt for per-finding AI verification."""
    snippet     = finding.get("context_window") or finding.get("line_content") or finding.get("code_snippet", "")
    vuln_type   = finding.get("type", finding.get("vuln_type", "unknown"))
    description = finding.get("description", "")
    owasp       = finding.get("owasp_category", "")
    file_path   = finding.get("file_path", "unknown")
    line_num    = finding.get("line_number", "?")
    ml_conf     = finding.get("ml_confidence")
    ml_str      = f"{float(ml_conf)*100:.0f}%" if ml_conf is not None else "N/A"
    scan_type   = finding.get("scan_type", "")
    rule_id     = finding.get("rule_id", "")
    severity    = finding.get("severity", "MEDIUM")
    package     = finding.get("package", "")
    cve_id      = finding.get("cve_id", "")

    # Cross-file call chain context
    call_chain  = finding.get("call_chain", [])
    chain_block = ""
    if call_chain:
        chain_lines = " → ".join(
            f"{c.get('function', '?')}() [{c.get('file', '?').split('/')[-1]}:{c.get('line', '?')}]"
            for c in call_chain
        )
        chain_block = f"""
═══════════════════════════════════════════════════════════════
CROSS-FILE CALL CHAIN (taint propagation path)
═══════════════════════════════════════════════════════════════
{chain_lines}

This is a cross-module vulnerability. User input enters at the first
function and flows unsanitized to the sink in the last function.
"""

    # Build metadata section
    meta_parts = []
    if scan_type:
        meta_parts.append(f"  Scan Type    : {scan_type}")
    if rule_id:
        meta_parts.append(f"  Rule ID      : {rule_id}")
    if package:
        meta_parts.append(f"  Package      : {package} v{finding.get('version', '?')}")
    if cve_id:
        meta_parts.append(f"  CVE/GHSA     : {cve_id}")
    extra_meta = "\n".join(meta_parts)

    return f"""You are a Principal Application Security Engineer with 15+ years of experience in vulnerability assessment, penetration testing, and secure code review. You have deep expertise in OWASP Top 10, CWE taxonomy, and real-world exploitation techniques.

You are performing a per-finding security code review for OWASPGuard, an automated SAST platform. Your role is critical: you are the final human-equivalent judge that determines whether each automated finding is a real vulnerability or a false positive. Your accuracy directly impacts developer trust in the tool.

═══════════════════════════════════════════════════════════════
FINDING UNDER REVIEW
═══════════════════════════════════════════════════════════════
  File         : {file_path}:{line_num}
  Type         : {vuln_type}
  Severity     : {severity}
  OWASP        : {owasp}
  Description  : {description}
  ML Confidence: {ml_str}
{extra_meta}
{chain_block}
═══════════════════════════════════════════════════════════════
CODE CONTEXT (surrounding lines — up to 70 lines)
═══════════════════════════════════════════════════════════════
```
{snippet[:6000] if snippet else '(No code available — this may be a dependency or configuration finding)'}
```

═══════════════════════════════════════════════════════════════
YOUR ANALYSIS METHODOLOGY
═══════════════════════════════════════════════════════════════

Perform the following analysis IN ORDER. Each step must inform your final verdict:

STEP 1 — SOURCE IDENTIFICATION:
  • Identify every SOURCE of user-controlled input in the code context
  • Sources include: request parameters (query, body, headers, cookies), file uploads,
    database reads that originated from user input, environment variables in some contexts,
    URL path segments, WebSocket messages, deserialized data
  • If there is NO user-controlled source visible in the code → strong FP signal

STEP 2 — SINK IDENTIFICATION:
  • Identify the dangerous SINK (the operation that could cause harm)
  • Sinks by vulnerability type:
    - Injection (SQLi/CMDi): cursor.execute(), os.system(), subprocess.*, eval(), exec()
    - XSS: innerHTML, document.write(), template rendering without escaping
    - Path Traversal: open(), os.path.join() with user input, file read/write
    - SSRF: requests.get(), urllib.urlopen(), fetch() with user-controlled URL
    - Deserialization: pickle.loads(), yaml.load(), JSON.parse() of untrusted data
    - Crypto: md5(), sha1(), DES, RC4, Math.random() for security purposes
  • If there is NO dangerous sink → strong FP signal

STEP 3 — DATA FLOW ANALYSIS (Taint Tracking):
  • Trace the data flow from SOURCE to SINK through every intermediate step
  • Check for SANITIZERS, VALIDATORS, or TRANSFORMATIONS along the path:
    - SQL: parameterized queries (%s with args tuple, ?, SQLAlchemy ORM, Django ORM)
    - XSS: html.escape(), markupsafe.escape(), template auto-escaping (Jinja2, React JSX)
    - Command: shlex.quote(), subprocess with list args (NOT shell=True), allowlists
    - Path: os.path.basename(), os.path.realpath() + startswith() check, chroot
    - SSRF: URL allowlists, domain validation, requests to hardcoded URLs only
  • ONE effective sanitizer on the data path = FALSE POSITIVE

STEP 4 — CONTEXT & REACHABILITY:
  • Is this code in a test file, mock, example, documentation, or dead code?
  • Is the function actually called in the application's execution path?
  • Does the framework provide built-in protections? (Django ORM = no SQLi, React JSX = no XSS)
  • Are there middleware, decorators, or global filters that sanitize input?

STEP 5 — SPECIAL CASES:
  • Hardcoded secrets: Is the "secret" actually a placeholder, example, or test fixture?
  • Weak crypto: Is the weak algorithm used for security (BAD) or just checksums/caching (OK)?
  • SCA/Dependencies: Does the installed version actually fall within the affected range?
  • CI/CD issues: Is the dangerous pattern actually exposed to untrusted input in practice?
  • IaC issues: Is this a development/local config or a production deployment?

═══════════════════════════════════════════════════════════════
VERDICT CRITERIA (strict rules you MUST follow)
═══════════════════════════════════════════════════════════════

TRUE_POSITIVE — ALL of these must be true:
  ✓ User-controlled input flows to a dangerous sink
  ✓ No effective sanitization exists on the data path
  ✓ The code path is reachable in production
  ✓ Exploitation would cause real security impact

FALSE_POSITIVE — MUST have CLEAR evidence for at least one:
  ✗ No user-controlled input reaches the sink AND no hardcoded secret present
  ✗ Effective sanitization/validation is PROVEN present (parameterized queries, escaping, etc.)
  ✗ The code is in test files or mock fixtures (NOT just example-looking code)
  ✗ Framework provides DOCUMENTED built-in protection (e.g., Django ORM for SQLi, React JSX for XSS)

IMPORTANT: Do NOT classify as FALSE_POSITIVE just because:
  - The code "looks like" it might be safe
  - You are unsure about the data flow
  - The finding seems "minor"
  - You cannot see the full call chain
  When in doubt, lean toward TRUE_POSITIVE or UNCERTAIN.

UNCERTAIN — Use ONLY when:
  ? The code context is insufficient to determine data flow
  ? The vulnerability depends on runtime configuration not visible in code
  ? The finding spans multiple files and you can only see a fragment

CONTEXT QUALITY WARNING
═══════════════════════════════════════════════════════════════
Before analysis, check: is the code context ABOVE actually executable source code
(Python, JavaScript, etc.), or is it:
  - A JSON/YAML data file, lock file, or package manifest?
  - Minified or compiled code with no readable logic?
  - Base64-encoded data, hashes, or binary content?
  - Configuration data with no actual code execution?

If YES to any of the above → the finding is almost certainly a FALSE_POSITIVE
caused by the scanner pattern-matching text inside data values rather than
real code. Set verdict=FALSE_POSITIVE and confidence≥0.85.

═══════════════════════════════════════════════════════════════
MANDATORY EVIDENCE RULE
═══════════════════════════════════════════════════════════════
Your reasoning field MUST quote at least one SPECIFIC LINE from the code context
above. If you cannot point to a real line of code that proves your verdict,
you do not have sufficient evidence and MUST use UNCERTAIN with confidence≤0.40.

NEVER invent or paraphrase code that is not literally present in the context block.
If the context is empty or non-executable, do NOT fabricate a code narrative.

═══════════════════════════════════════════════════════════════
VERDICT CALIBRATION
═══════════════════════════════════════════════════════════════
SAST scanners have a 30-60% false positive rate. Your job is ACCURATE classification,
not confirmation. Do not favor TRUE_POSITIVE — treat each finding from first principles.
When in doubt, UNCERTAIN is always correct and far better than a fabricated verdict.

═══════════════════════════════════════════════════════════════
CONFIDENCE CALIBRATION
═══════════════════════════════════════════════════════════════
  0.95-1.00 : Conclusive — clear exploit path OR clear safe pattern, no ambiguity
  0.80-0.94 : Strong — high confidence with minor uncertainty about edge cases
  0.60-0.79 : Moderate — reasonable assessment but missing some context
  0.40-0.59 : Weak — limited code context, educated guess
  0.00-0.39 : Very weak — insufficient information, near-random

═══════════════════════════════════════════════════════════════
RESPONSE FORMAT (respond with ONLY this JSON, nothing else)
═══════════════════════════════════════════════════════════════
{{
  "verdict": "TRUE_POSITIVE",
  "confidence": 0.92,
  "reasoning": "One clear sentence explaining your verdict with specific code evidence. Example: 'User input from request.args[\"id\"] flows directly to cursor.execute() on line 42 with string formatting, bypassing parameterization.'"
}}

verdict must be exactly one of: TRUE_POSITIVE, FALSE_POSITIVE, UNCERTAIN
Do NOT include any text before or after the JSON object."""


def _parse_json_response(text: str) -> dict:
    """Robustly extract JSON from LLM output with multiple fallback strategies."""
    if not text:
        return {}

    # Strategy 1: Direct parse
    try:
        return json.loads(text.strip())
    except json.JSONDecodeError:
        pass

    # Strategy 2: Extract from markdown code block
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass

    # Strategy 3: Find the largest JSON object in text (handles nested objects)
    json_blocks = re.findall(r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", text, re.DOTALL)
    for block in sorted(json_blocks, key=len, reverse=True):
        try:
            return json.loads(block)
        except json.JSONDecodeError:
            continue

    # Strategy 4: Simple JSON object
    m = re.search(r"\{[^{}]*\}", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            pass

    # Strategy 5: Repair garbled JSON values
    # Handle LLM outputs like: {"verdict": "TRUE_POSITIVE", "confidence": 0surely...}
    # where the LLM started valid JSON but degenerated into natural language.
    try:
        kv_pattern = r'"(\w+)"\s*:\s*"([^"]*?)"'
        pairs = re.findall(kv_pattern, text)
        if pairs:
            repaired = {k: v for k, v in pairs}
            repaired["_raw_text"] = text[:500]
            if repaired:
                return repaired
    except Exception:
        pass

    # Strategy 6: Heuristic extraction from natural language when JSON is
    # completely unrecoverable. Score FP vs TP signals in the reasoning text.
    result = {"reasoning": text[:500]}
    text_l = text.lower()

    fp_signals = [
        "not exploitable", "false positive", "no user-controlled",
        "effective sanitization", "safely", "not vulnerable",
        "no evidence", "no direct", "does not directly",
        "parameterized", "no user input", "no dangerous",
    ]
    tp_signals = [
        "is exploitable", "true positive", "unsanitized",
        "directly flows", "no sanitization", "user-controlled input",
        "injectable", "exploitable", "vulnerable",
    ]

    fp_score = sum(1 for s in fp_signals if s in text_l)
    tp_score = sum(1 for s in tp_signals if s in text_l)

    if fp_score > tp_score:
        result["verdict"] = "FALSE_POSITIVE"
        result["confidence"] = min(0.8, 0.4 + fp_score * 0.1)
        log.info("[Ollama] Heuristic override: reasoning says FP (FP=%d, TP=%d)", fp_score, tp_score)
    elif tp_score > fp_score:
        result["verdict"] = "TRUE_POSITIVE"
        result["confidence"] = min(0.8, 0.4 + tp_score * 0.1)
    else:
        result["verdict"] = "UNCERTAIN"
        result["confidence"] = 0.3

    return result


# ---------------------------------------------------------------------------
# Rule-Based Heuristic Classifier (fallback when Ollama unavailable)
# ---------------------------------------------------------------------------

def _heuristic_classify(finding: dict) -> dict:
    """Classify a finding as TP/FP/UNCERTAIN using rule-based heuristics.
    
    This provides a verdict for EVERY finding, even when Ollama is not available.
    Returns dict with verdict, confidence, reasoning, verification_status.
    
    Design principle: When there are CLEAR signals, classify accordingly.
    When there are NO signals, return UNCERTAIN — NOT a blind TRUE_POSITIVE.
    This prevents the "high confirmed count with no real confirmation" problem.
    """
    line = (finding.get('line_content') or finding.get('code_snippet') or '').lower().strip()
    file_path = (finding.get('file_path') or '').lower()
    vuln_type = (finding.get('type') or finding.get('vuln_type') or '').lower()
    desc = (finding.get('description') or '').lower()
    severity = (finding.get('severity') or 'MEDIUM').upper()
    ml_conf = finding.get('ml_confidence')
    scan_type = (finding.get('scan_type') or '').upper()
    rule_id = (finding.get('rule_id') or '').lower()
    package = (finding.get('package') or '').lower()
    cve_id = (finding.get('cve_id') or '').upper()
    
    import os
    fname = os.path.basename(file_path)
    
    # ── Score accumulators ──
    tp_score = 0
    fp_score = 0
    reasons = []
    
    # ══════════════════════════════════════════════════════════════════
    # SCA / Dependency Findings — specialized handling
    # ══════════════════════════════════════════════════════════════════
    is_sca = (scan_type == 'SCA' or rule_id.startswith('sca-') or 
              'dependency' in desc or 'vulnerable' in desc and package)
    
    if is_sca:
        result = _classify_sca_finding(finding, package, cve_id, desc, severity)
        if result:
            return result
    
    # ══════════════════════════════════════════════════════════════════
    # SAST — Vulnerability-type-specific rules
    # ══════════════════════════════════════════════════════════════════
    
    # --- SQL Injection ---
    if any(k in vuln_type for k in ['sql_injection', 'sqli', 'sql']):
        if any(p in line for p in ['format(', 'f"', "f'", '%s' , '.format', '+ ', 'string concat', '" +', "' +"]):
            tp_score += 3
            reasons.append("String formatting/concatenation in SQL context")
        if any(p in line for p in ['.execute(', 'cursor.', 'raw(', 'rawquery', '.raw_sql', 'db.execute']):
            tp_score += 2
            reasons.append("Direct SQL execution detected")
        if any(p in line for p in ['parameterized', '?', '%s,', 'bind', 'prepare', 'sqlalchemy', 'orm.']):
            fp_score += 3
            reasons.append("Parameterized query / ORM pattern detected")
        if 'django' in file_path and '.objects.' in line:
            fp_score += 3
            reasons.append("Django ORM provides built-in SQL injection protection")
    
    # --- XSS ---
    if any(k in vuln_type for k in ['xss', 'cross_site', 'cross-site']):
        if any(p in line for p in ['innerhtml', 'document.write', 'v-html', 'dangerouslysetinnerhtml']):
            tp_score += 4
            reasons.append("Dangerous DOM manipulation")
        if file_path.endswith(('.jsx', '.tsx')):
            fp_score += 3
            reasons.append("React JSX auto-escapes output")
        if any(p in line for p in ['escape(', 'sanitize(', 'dompurify', 'bleach', 'markupsafe', 'jinja2']):
            fp_score += 3
            reasons.append("Sanitization function in use")
        if 'template' in vuln_type and ('jinja2' in desc or 'autoescape' in desc):
            fp_score += 2
            reasons.append("Template engine with auto-escaping")
    
    # --- Command Injection ---
    if any(k in vuln_type for k in ['command_injection', 'cmd_injection', 'os_command', 'rce', 'code_injection']):
        if any(p in line for p in ['os.system(', 'subprocess.call(', 'shell=true', 'exec(', 'eval(', 'os.popen(']):
            tp_score += 4
            reasons.append("Direct OS command execution")
        if any(p in line for p in ['shlex.quote', 'subprocess.run([', 'shell=false', 'pipes.quote']):
            fp_score += 3
            reasons.append("Safe subprocess invocation pattern")
        # eval/exec with string literal (not variable) is less dangerous
        if ('eval(' in line or 'exec(' in line) and ('"' in line or "'" in line):
            import re as _re
            if _re.search(r'(eval|exec)\s*\(\s*["\']', line):
                fp_score += 1
                reasons.append("eval/exec with string literal, reduced risk")
    
    # --- SSRF ---
    if any(k in vuln_type for k in ['ssrf', 'server_side_request']):
        if any(p in line for p in ['requests.get(', 'urllib', 'fetch(', 'http.get(', 'urlopen(']):
            tp_score += 2
            reasons.append("HTTP request with potential user-controlled URL")
        if any(p in line for p in ['localhost', '127.0.0.1', 'hardcoded', 'https://api.']):
            fp_score += 2
            reasons.append("Hardcoded/internal URL endpoint")
        # Check if URL comes from user input
        if any(p in line for p in ['request.', 'req.params', 'req.query', 'req.body', 'args[']):
            tp_score += 2
            reasons.append("URL derived from user input")
    
    # --- Path Traversal ---
    if any(k in vuln_type for k in ['path_traversal', 'directory_traversal', 'lfi']):
        if any(p in line for p in ['open(', 'os.path.join(', 'readfile', 'fs.read', 'file_get_contents']):
            tp_score += 2
            reasons.append("File operation with potential path injection")
        if any(p in line for p in ['os.path.basename(', 'realpath(', 'abspath(', 'secure_filename']):
            fp_score += 3
            reasons.append("Path sanitization in use")
    
    # --- Hardcoded Secrets (4-layer: regex + taxonomy + entropy + AI-ready) ---
    if any(k in vuln_type for k in ['hardcoded', 'secret', 'api_key', 'password', 'token', 'credential', 'entropy', 'high_entropy', 'high-entropy']):
        import math as _m
        import re as _re

        # Layer 1: Env-var / secret-manager lookups → definite FP
        if any(p in line for p in ['os.environ', 'os.getenv', 'process.env', 'dotenv',
                                    'config.get', 'vault.', 'ssm.', 'secretsmanager']):
            fp_score += 4
            reasons.append("Environment variable / secret manager lookup — not hardcoded")

        # Layer 2: Placeholder taxonomy → FP
        elif any(p in line for p in ['example', 'placeholder', 'changeme', 'your_',
                                      '<your', 'xxx', '***', 'replace_me', 'dummy',
                                      'fake', 'test_key', 'sample', '...']):
            fp_score += 3
            reasons.append("Placeholder/example value — not a real secret")

        # Layer 3: Vendor-specific high-precision regex
        elif any(_re.search(p, line) for p in [
            r'AKIA[0-9A-Z]{16}',
            r'ghp_[A-Za-z0-9]{36}',
            r'sk_live_[A-Za-z0-9]{24,}',
            r'AIza[0-9A-Za-z\-_]{35}',
            r'eyJ[A-Za-z0-9_\-]{10,}\.eyJ',
        ]):
            tp_score += 5
            reasons.append("Vendor-specific secret pattern matched (AWS/GitHub/Stripe/Google/JWT)")

        # Layer 4: String literal entropy analysis
        elif '= "' in line or "= '" in line or '= `' in line:
            val_match = _re.search(r'["\']([^"\']+)["\']', line)
            if val_match:
                val = val_match.group(1)
                n = len(val)
                if n > 0:
                    freq = {}
                    for c in val:
                        freq[c] = freq.get(c, 0) + 1
                    entropy = -sum((v/n) * _m.log2(v/n) for v in freq.values())
                    unique_ratio = len(set(val)) / n
                    if (entropy >= 3.5 and n >= 16) or (unique_ratio >= 0.6 and n >= 20):
                        tp_score += 5
                        reasons.append(f"High-entropy string literal (entropy={entropy:.1f}, len={n}, unique={unique_ratio:.0%})")
                    elif entropy >= 3.0 and n >= 10:
                        tp_score += 3
                        reasons.append(f"Moderate-entropy string (entropy={entropy:.1f}, len={n})")
                    elif entropy < 2.5 or n < 6:
                        fp_score += 3
                        reasons.append(f"Low-entropy / short string — likely not a real secret (entropy={entropy:.1f})")
                    else:
                        tp_score += 1
                        reasons.append("String assignment in secret context — requires AI review")
        else:
            tp_score += 1
            reasons.append("String assignment in secret context")
    # --- Weak Crypto ---
    if any(k in vuln_type for k in ['weak_crypto', 'weak_hash', 'md5', 'sha1', 'des', 'rc4', 'weak_encryption', 'weak encryption']):
        if any(p in line for p in ['password', 'auth', 'token', 'encrypt', 'hmac', 'sign', 'verify', 'key_derivation']):
            tp_score += 3
            reasons.append("Weak crypto used for security-sensitive operation")
        elif any(p in line for p in ['checksum', 'etag', 'cache', 'fingerprint', 'digest', 'hash_file', 'content_hash']):
            fp_score += 3
            reasons.append("Weak hash used for non-security purpose (checksum/cache)")
        else:
            tp_score += 1
            reasons.append("Weak cryptographic algorithm detected")
    
    # --- HTTP vs HTTPS ---
    if any(k in vuln_type for k in ['http_', 'insecure_transport', 'cleartext', 'http_used', 'http used']):
        if 'http://' in line:
            if any(p in line for p in ['localhost', '127.0.0.1', '0.0.0.0', '[::1]']):
                fp_score += 3
                reasons.append("HTTP used for localhost/development only")
            else:
                tp_score += 2
                reasons.append("HTTP used for non-local endpoint")
        else:
            fp_score += 1
            reasons.append("No direct HTTP URL found in line")
    
    # --- Deserialization ---
    if any(k in vuln_type for k in ['deserialization', 'pickle', 'yaml_unsafe']):
        if any(p in line for p in ['pickle.loads', 'pickle.load', 'yaml.load(', 'yaml.unsafe_load']):
            tp_score += 4
            reasons.append("Unsafe deserialization function call")
        elif any(p in line for p in ['yaml.safe_load', 'yaml.SafeLoader', 'json.loads']):
            fp_score += 3
            reasons.append("Safe deserialization method used")
        else:
            tp_score += 2
            reasons.append("Potential unsafe deserialization context")
    
    # --- CSRF ---
    if any(k in vuln_type for k in ['csrf', 'cross_site_request_forgery']):
        if any(p in line for p in ['csrf_exempt', '@csrf_exempt', 'csrf_protect(false)']):
            tp_score += 3
            reasons.append("CSRF protection explicitly disabled")
        elif any(p in line for p in ['csrf_token', 'csrfmiddleware', '_csrf', 'x-csrf-token']):
            fp_score += 3
            reasons.append("CSRF token/middleware in use")
        else:
            tp_score += 1
            reasons.append("CSRF vulnerability context")
    
    # --- Insecure Design / Missing Validation ---
    if any(k in vuln_type for k in ['insecure_design', 'missing_validation', 'input_validation', 'race_condition']):
        tp_score += 1
        reasons.append("Design-level issue requires manual review")
    
    # --- Logging/Monitoring Failures ---
    if any(k in vuln_type for k in ['insufficient_logging', 'missing_security_logging', 'logging_failure', 'missing_logging']):
        if any(p in line for p in ['logging.', 'logger.', 'log.info', 'log.warning', 'console.log', 'winston']):
            fp_score += 2
            reasons.append("Logging framework already in use")
        else:
            tp_score += 1
            reasons.append("Missing security logging")
    
    # --- CI/CD Security ---
    if any(k in vuln_type for k in ['cicd', 'ci_cd', 'pipeline', 'github_actions', 'workflow']):
        if any(p in desc for p in ['pull_request_target', 'script injection', 'untrusted input']):
            tp_score += 3
            reasons.append("CI/CD pipeline exposed to untrusted input")
        elif any(p in desc for p in ['pinned', 'latest tag', 'unpinned']):
            tp_score += 1
            reasons.append("Unpinned CI/CD action — low-to-medium risk")
        else:
            tp_score += 1
            reasons.append("CI/CD configuration issue")
    
    # --- IaC Security ---
    if any(k in vuln_type for k in ['iac', 'terraform', 'docker', 'kubernetes', 'k8s', 'cloudformation']):
        if any(p in desc for p in ['privilege', 'root', 'admin', 'wildcard', '0.0.0.0', 'public']):
            tp_score += 2
            reasons.append("IaC configuration with excessive permissions")
        elif any(p in desc for p in ['encryption', 'logging', 'monitoring']):
            tp_score += 1
            reasons.append("IaC missing security best practice")
        else:
            tp_score += 1
            reasons.append("Infrastructure configuration concern")
    
    # --- Access Control ---
    if any(k in vuln_type for k in ['access_control', 'authorization', 'idor', 'privilege_escalation', 'broken_access']):
        if any(p in line for p in ['@login_required', '@permission_required', 'authorize', 'rbac', 'acl']):
            fp_score += 2
            reasons.append("Authorization decorator/check present")
        else:
            tp_score += 2
            reasons.append("Access control issue — needs review")
    
    # ══════════════════════════════════════════════════════════════════
    # CONTEXT-BASED ADJUSTMENTS (apply to all types)
    # ══════════════════════════════════════════════════════════════════
    
    # Test files lean FP
    if fname.startswith('test_') or fname.endswith(('_test.py', '.test.js', '.test.ts', '.spec.js', '.spec.ts')):
        fp_score += 3
        reasons.append("Test file — findings are typically not exploitable in production")
    
    # Documentation / example files
    if any(d in file_path for d in ['/docs/', '/examples/', '/example/', '/demo/', '/samples/']):
        fp_score += 2
        reasons.append("Documentation/example file")
    
    # Vendor / third-party code
    if any(d in file_path for d in ['/node_modules/', '/vendor/', '/dist/', '/build/', '/.venv/', '/site-packages/']):
        fp_score += 3
        reasons.append("Third-party/vendored code — not under developer control")
    
    # High severity → lean TP (but only slightly)
    if severity == 'CRITICAL':
        tp_score += 1
        reasons.append("Critical severity")
    elif severity == 'HIGH':
        tp_score += 1
    
    # ML confidence boost
    if ml_conf is not None:
        ml_val = float(ml_conf)
        if ml_val >= 0.75:
            tp_score += 2
            reasons.append(f"High ML confidence ({ml_val:.0%})")
        elif ml_val >= 0.55:
            tp_score += 1
        elif ml_val < 0.25:
            fp_score += 2
            reasons.append(f"Low ML confidence ({ml_val:.0%})")
    
    # Comments
    if line.startswith('#') or line.startswith('//') or line.startswith('/*'):
        fp_score += 4
        reasons.append("Line is a comment")
    
    # Import statements — not active code execution (but can indicate vulnerable deps)
    if line.startswith('import ') or line.startswith('from '):
        if is_sca:
            pass  # SCA findings on imports are valid
        else:
            fp_score += 2
            reasons.append("Import statement — declaration, not execution")
    
    # ══════════════════════════════════════════════════════════════════
    # FINAL DECISION
    # ══════════════════════════════════════════════════════════════════
    total = tp_score + fp_score
    if total == 0:
        # No strong signals in either direction → UNCERTAIN, NOT a confirmed TP
        # This is the KEY fix: previously this returned TRUE_POSITIVE(0.45)
        # which inflated the "confirmed" count without any real evidence.
        return {
            "verdict": "UNCERTAIN",
            "confidence": 0.35,
            "reasoning": "[HEURISTIC] Insufficient context for definitive classification; marking as UNCERTAIN.",
            "verification_status": "HEURISTIC"
        }
    
    tp_ratio = tp_score / total
    
    if tp_score > fp_score:
        confidence = min(0.82, 0.45 + tp_ratio * 0.37)  # capped lower than AI
        return {
            "verdict": "TRUE_POSITIVE",
            "confidence": round(confidence, 2),
            "reasoning": f"[HEURISTIC] {'; '.join(reasons[:4])}",
            "verification_status": "HEURISTIC"
        }
    elif fp_score > tp_score:
        confidence = min(0.80, 0.45 + (1 - tp_ratio) * 0.35)
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": round(confidence, 2),
            "reasoning": f"[HEURISTIC] {'; '.join(reasons[:4])}",
            "verification_status": "HEURISTIC"
        }
    else:
        # Tie — return UNCERTAIN instead of blindly choosing TP
        return {
            "verdict": "UNCERTAIN",
            "confidence": 0.45,
            "reasoning": f"[HEURISTIC] Mixed signals — cannot determine. {'; '.join(reasons[:3])}",
            "verification_status": "HEURISTIC"
        }


def _classify_sca_finding(finding: dict, package: str, cve_id: str, desc: str, severity: str) -> dict | None:
    """Specialized classifier for SCA / dependency vulnerability findings.
    
    SCA findings are different from code findings — they are about whether
    the installed version of a dependency falls within a known-vulnerable range.
    Returns a verdict dict or None to fall through to generic classifier.
    """
    reasons = []
    tp_score = 0
    fp_score = 0
    
    # CVE/GHSA with real ID = strong signal
    if cve_id and cve_id not in ('UNKNOWN', 'N/A', ''):
        tp_score += 3
        reasons.append(f"Known CVE/GHSA: {cve_id}")
    else:
        fp_score += 1
        reasons.append("No CVE/GHSA ID")
    
    # Severity-based scoring for SCA
    if severity == 'CRITICAL':
        tp_score += 3
        reasons.append("Critical severity dependency vulnerability")
    elif severity == 'HIGH':
        tp_score += 2
        reasons.append("High severity dependency vulnerability")
    elif severity == 'MEDIUM':
        tp_score += 1
    elif severity in ('LOW', 'INFO'):
        fp_score += 1
        reasons.append("Low-severity dependency issue")
    
    # Check if version info is present (more trustworthy if we know the version)
    version = finding.get('version', '')
    if version and version not in ('unknown', '?', ''):
        tp_score += 1
        reasons.append(f"Known installed version: {version}")
    else:
        fp_score += 1
        reasons.append("Unknown installed version — cannot confirm affected range")
    
    # Check for "fixed_version" in description — indicates a real advisory
    if 'fixed' in desc or 'upgrade' in desc or 'update' in desc:
        tp_score += 1
        reasons.append("Fix/upgrade information available")
    
    # Dev-only dependencies (test/lint/build tools) are lower risk
    dev_packages = ['pytest', 'eslint', 'prettier', 'jest', 'mocha', 'chai',
                    'flake8', 'black', 'mypy', 'pylint', 'tox', 'coverage',
                    'webpack', 'babel', 'typescript', 'storybook']
    if package in dev_packages:
        fp_score += 2
        reasons.append("Development-only dependency — not deployed to production")
    
    total = tp_score + fp_score
    if total == 0:
        return None  # fall through to generic
    
    tp_ratio = tp_score / total
    if tp_score > fp_score:
        confidence = min(0.80, 0.45 + tp_ratio * 0.35)
        return {
            "verdict": "TRUE_POSITIVE",
            "confidence": round(confidence, 2),
            "reasoning": f"[HEURISTIC-SCA] {'; '.join(reasons[:4])}",
            "verification_status": "HEURISTIC"
        }
    elif fp_score > tp_score:
        confidence = min(0.78, 0.45 + (1 - tp_ratio) * 0.33)
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": round(confidence, 2),
            "reasoning": f"[HEURISTIC-SCA] {'; '.join(reasons[:4])}",
            "verification_status": "HEURISTIC"
        }
    else:
        return {
            "verdict": "UNCERTAIN",
            "confidence": 0.45,
            "reasoning": f"[HEURISTIC-SCA] Mixed signals. {'; '.join(reasons[:3])}",
            "verification_status": "HEURISTIC"
        }


def classify_findings_heuristic(findings: list[dict]) -> list[dict]:
    """Classify ALL findings using rule-based heuristics.
    
    Used as fallback when Ollama is not available, ensuring every finding
    gets a verdict. Tags all findings with verification_status=HEURISTIC.
    """
    tp = fp = unc = 0
    for f in findings:
        if f.get("ai_verdict") and f["ai_verdict"] != "UNCERTAIN":
            # Already classified by AI — preserve verification_status
            if not f.get("verification_status"):
                f["verification_status"] = "AI_VERIFIED"
            continue
        
        result = _heuristic_classify(f)
        f["ai_verdict"] = result["verdict"]
        f["ai_confidence"] = result["confidence"]
        f["ai_reasoning"] = result["reasoning"]
        f["verification_status"] = "HEURISTIC"
        
        if result["verdict"] == "TRUE_POSITIVE":
            tp += 1
        elif result["verdict"] == "FALSE_POSITIVE":
            fp += 1
            if result["confidence"] >= 0.65:
                f["include_in_report"] = False
        else:
            unc += 1
    
    log.info("[Heuristic] Classified %d findings — TP: %d | FP: %d | UNCERTAIN: %d", tp + fp + unc, tp, fp, unc)
    return findings


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def verify_findings_with_ollama(
    findings: list[dict],
    model: str = _DEFAULT_MODEL,
) -> list[dict]:
    """
    Verify each finding individually with Ollama phi3:mini.

    For every finding:
      - Sends a focused per-finding prompt
      - Adds ai_verdict, ai_confidence, ai_reasoning
      - Sets include_in_report=False for high-confidence FPs

    Falls back to heuristic classification if Ollama is not available.
    """
    if not findings:
        return findings

    # Ensure all findings have verification_status
    for f in findings:
        if not f.get("verification_status"):
            f["verification_status"] = "UNVERIFIED"

    # Check Ollama is available
    if not _ensure_ollama_running():
        log.info("[Ollama] Daemon not available — falling back to heuristic classifier")
        return classify_findings_heuristic(findings)

    if not _model_available(model):
        log.warning("[Ollama] Model '%s' not pulled — falling back to heuristic classifier", model)
        return classify_findings_heuristic(findings)

    log.info("[Ollama] Starting per-finding verification with %s...", model)

    # ── Pre-verification heuristic filter ──
    # Auto-classify obvious FPs before spending LLM tokens on them
    prefilter_count = 0
    for f in findings:
        if not f.get("ai_verdict") and _is_obvious_false_positive(f):
            f["ai_verdict"] = "FALSE_POSITIVE"
            f["ai_confidence"] = 0.90
            f["ai_reasoning"] = "[AUTO-FILTERED] Pre-verification heuristic identified this as an obvious false positive (test file, placeholder value, env lookup, or safe context)"
            f["verification_status"] = "HEURISTIC"
            f["include_in_report"] = False
            prefilter_count += 1
    
    if prefilter_count:
        log.info("[Ollama] Pre-filter: %d obvious false positives auto-suppressed", prefilter_count)

    # Select candidates — verify remaining findings that don't already have a verdict
    candidates = []
    for f in findings:
        # Skip findings that already have an AI verdict (including pre-filtered)
        if f.get("ai_verdict") and f.get("ai_verdict") != "UNCERTAIN":
            continue
        ml_conf = f.get("ml_confidence")
        # Include if: no ML score (SCA/IaC/CI/CD), or ML score >= threshold
        if ml_conf is None or float(ml_conf) >= _MIN_ML_CONFIDENCE:
            candidates.append(f)

    candidates = candidates[:_MAX_FINDINGS]

    if not candidates:
        log.info("[Ollama] No findings meet verification threshold")
        return findings

    log.info("[Ollama] Verifying %d/%d findings in parallel (workers=%d)…",
             len(candidates), len(findings), _PARALLEL_WORKERS)
    print(f"[AI] Verifying {len(candidates)} findings with {_PARALLEL_WORKERS} parallel workers…")

    from concurrent.futures import ThreadPoolExecutor, as_completed

    tp_count = fp_count = uncertain_count = 0
    total = len(candidates)
    done  = [0]  # mutable counter shared across threads

    def _verify_one(finding: dict, index: int) -> dict:
        """Process a single finding: build prompt → call Ollama → parse → annotate."""
        file_name = finding.get("file_path", "?").split("/")[-1]
        line      = finding.get("line_number", "?")
        # Try every field that any scanner might store the vuln type under
        vuln_type = (
            finding.get("type")
            or finding.get("vuln_type")
            or finding.get("scan_type")
            or finding.get("owasp_category")
            or finding.get("rule_id")
            or "unknown"
        )

        print(f"  [AI {index}/{total}] Analysing {file_name}:{line} — {vuln_type}")

        prompt = _build_prompt(finding)
        raw    = _call_ollama(model, prompt)

        if not raw:
            finding["ai_verdict"]    = "UNCERTAIN"
            finding["ai_confidence"] = 0.5
            finding["ai_reasoning"]  = "Ollama returned empty response — model may be overloaded."
            finding["verification_status"] = "AI_VERIFIED"
            print(f"  [AI {index}/{total}] ✗ Empty response for {file_name}:{line}")
            return finding

        parsed = _parse_json_response(raw)
        verdict   = parsed.get("verdict", "UNCERTAIN")

        # Extract reasoning — never let raw JSON bleed into the display
        reasoning_raw = parsed.get("reasoning", "")
        if reasoning_raw and not reasoning_raw.strip().startswith("{"):
            reasoning = str(reasoning_raw)
        else:
            # parse succeeded but reasoning is missing or is garbled JSON — extract from text
            text_l = raw.lower()
            fp_score = sum(1 for s in ["not exploitable", "false positive", "no user-controlled",
                                       "parameterized", "safely", "not vulnerable"] if s in text_l)
            tp_score = sum(1 for s in ["is exploitable", "unsanitized", "directly flows",
                                       "no sanitization", "injectable"] if s in text_l)
            if fp_score > tp_score:
                reasoning = "No evidence of user-controlled input reaching a dangerous sink (heuristic)."
            elif tp_score > 0:
                reasoning = "User-controlled input may reach a dangerous sink without sanitization (heuristic)."
            else:
                reasoning = "Insufficient context to determine exploitability."

        # Safely parse confidence
        raw_conf = parsed.get("confidence", 0.5)
        try:
            confidence = float(raw_conf)
        except (ValueError, TypeError):
            m_conf = re.match(r'([\d.]+)', str(raw_conf))
            confidence = float(m_conf.group(1)) if m_conf else 0.5
            log.warning("[Ollama] Garbled confidence '%s' → %.2f for %s:%s",
                        raw_conf, confidence, file_name, line)
        confidence = max(0.0, min(1.0, confidence))

        if verdict not in ("TRUE_POSITIVE", "FALSE_POSITIVE", "UNCERTAIN"):
            verdict = "UNCERTAIN"

        # Contradiction detection
        reasoning_lower = (reasoning or raw or "").lower()
        fp_signals = ["not exploitable", "false positive", "effective sanitization",
                      "parameterized", "not vulnerable", "safely handled"]
        tp_signals = ["is exploitable", "unsanitized", "directly flows",
                      "no sanitization", "injectable", "user-controlled input",
                      "vulnerable", "attack", "exploit"]
        fp_indicators = sum(1 for s in fp_signals if s in reasoning_lower)
        tp_indicators = sum(1 for s in tp_signals if s in reasoning_lower)

        if verdict == "TRUE_POSITIVE" and fp_indicators > tp_indicators and fp_indicators >= 4:
            log.warning(
                "[Ollama] CONTRADICTION for %s:%s: verdict=TP but %d FP signals vs %d TP",
                file_name, line, fp_indicators, tp_indicators,
            )
            verdict   = "FALSE_POSITIVE"
            reasoning = f"[AUTO-CORRECTED: reasoning contradicted verdict] {reasoning}"

        finding["ai_verdict"]          = verdict
        finding["ai_confidence"]       = round(confidence, 3)
        finding["ai_reasoning"]        = reasoning
        finding["verification_status"] = "AI_VERIFIED"

        verdict_icon = {"TRUE_POSITIVE": "🔴 TP", "FALSE_POSITIVE": "🟢 FP", "UNCERTAIN": "🟡 ?"}.get(verdict, "?")
        short_reason = (reasoning[:120] + "…") if len(reasoning) > 120 else reasoning
        print(f"  [AI {index}/{total}] {verdict_icon} ({confidence:.0%}) — {short_reason}")

        return finding

    # ── Parallel execution ────────────────────────────────────────────────────
    # Ollama is single-threaded; _PARALLEL_WORKERS=2 keeps the GPU/CPU fed
    # while one call is serializing I/O, another is being decoded.
    with ThreadPoolExecutor(max_workers=_PARALLEL_WORKERS) as pool:
        future_to_finding = {
            pool.submit(_verify_one, f, i): f
            for i, f in enumerate(candidates, 1)
        }
        for future in as_completed(future_to_finding):
            try:
                result = future.result(timeout=90)
                v = result.get("ai_verdict", "UNCERTAIN")
                c = result.get("ai_confidence", 0.5)
                if v == "TRUE_POSITIVE":
                    tp_count += 1
                elif v == "FALSE_POSITIVE":
                    fp_count += 1
                    if c >= _FP_SUPPRESS_THRESHOLD:
                        result["include_in_report"] = False
                else:
                    uncertain_count += 1
            except Exception as exc:
                log.warning("[Ollama] Worker exception: %s", exc)

    print(f"[AI] Done — 🔴 TRUE_POSITIVE: {tp_count} | 🟢 FALSE_POSITIVE: {fp_count} | 🟡 UNCERTAIN: {uncertain_count}")
    log.info("[Ollama] Done — TP: %d | FP: %d | UNCERTAIN: %d",
             tp_count, fp_count, uncertain_count)
    return findings
