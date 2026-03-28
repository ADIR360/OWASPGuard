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
_MAX_FINDINGS     = 100      # safety cap
_FP_SUPPRESS_THRESHOLD = 0.80  # suppress if AI says FP with >= 80% confidence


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
    """Call Ollama synchronously and return raw response text."""
    try:
        import ollama as _ol
        resp = _ol.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            options={"temperature": 0.05, "num_predict": 256},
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

═══════════════════════════════════════════════════════════════
CODE CONTEXT (surrounding lines)
═══════════════════════════════════════════════════════════════
```
{snippet[:2500] if snippet else '(No code available — this may be a dependency or configuration finding)'}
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

FALSE_POSITIVE — ANY of these makes it a FP:
  ✗ No user-controlled input reaches the sink
  ✗ Effective sanitization/validation is present (parameterized queries, escaping, etc.)
  ✗ The code is in tests, mocks, examples, or documentation
  ✗ Framework provides built-in protection that the scanner didn't recognize
  ✗ The "vulnerability" is a safe pattern misidentified by regex matching
  ✗ The weak crypto/secret is used for non-security purposes

UNCERTAIN — Use ONLY when:
  ? The code context is insufficient to determine data flow
  ? The vulnerability depends on runtime configuration not visible in code
  ? The finding spans multiple files and you can only see a fragment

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
    """Robustly extract JSON from LLM output."""
    # Direct parse
    try:
        return json.loads(text.strip())
    except json.JSONDecodeError:
        pass

    # Extract from markdown code block
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass

    # Grab first { ... } block
    m = re.search(r"\{[^{}]*\}", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            pass

    # Heuristic fallback from keywords
    text_lower = text.lower()
    if "true_positive" in text_lower or "real vulnerability" in text_lower:
        return {"verdict": "TRUE_POSITIVE", "confidence": 0.6, "reasoning": text[:200]}
    if "false_positive" in text_lower or "not a vulnerability" in text_lower:
        return {"verdict": "FALSE_POSITIVE", "confidence": 0.6, "reasoning": text[:200]}
    return {}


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

    Gracefully skips if daemon is not reachable or model not pulled.
    """
    if not findings:
        return findings

    # Check Ollama is available
    if not _ensure_ollama_running():
        log.info("[Ollama] Skipping verification — daemon not available")
        return findings

    if not _model_available(model):
        log.warning("[Ollama] Model '%s' not pulled. Run: ollama pull %s", model, model)
        return findings

    log.info("[Ollama] Starting per-finding verification with %s...", model)

    # Select candidates — verify all findings that don't already have a verdict
    candidates = []
    for f in findings:
        # Skip findings that already have an AI verdict (e.g., from a prior scan)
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

    log.info("[Ollama] Verifying %d/%d findings (one at a time for accuracy)...",
             len(candidates), len(findings))

    tp_count = fp_count = uncertain_count = 0

    for i, finding in enumerate(candidates, 1):
        file_name = finding.get("file_path", "?").split("/")[-1]
        line = finding.get("line_number", "?")
        log.info("[Ollama] %d/%d — %s:%s", i, len(candidates), file_name, line)

        prompt = _build_prompt(finding)
        raw    = _call_ollama(model, prompt)

        if not raw:
            finding["ai_verdict"]    = "UNCERTAIN"
            finding["ai_confidence"] = 0.5
            finding["ai_reasoning"]  = "Ollama returned empty response"
            uncertain_count += 1
            continue

        parsed = _parse_json_response(raw)

        verdict    = parsed.get("verdict", "UNCERTAIN")
        confidence = float(parsed.get("confidence", 0.5))
        reasoning  = str(parsed.get("reasoning", raw[:300]))

        # Validate verdict is one of the three expected values
        if verdict not in ("TRUE_POSITIVE", "FALSE_POSITIVE", "UNCERTAIN"):
            verdict = "UNCERTAIN"

        finding["ai_verdict"]    = verdict
        finding["ai_confidence"] = round(confidence, 3)
        finding["ai_reasoning"]  = reasoning

        if verdict == "TRUE_POSITIVE":
            tp_count += 1
        elif verdict == "FALSE_POSITIVE":
            fp_count += 1
            # Suppress high-confidence false positives from the report
            if confidence >= _FP_SUPPRESS_THRESHOLD:
                finding["include_in_report"] = False
        else:
            uncertain_count += 1

    log.info(
        "[Ollama] Done — TP: %d | FP: %d (suppressed) | UNCERTAIN: %d",
        tp_count, fp_count, uncertain_count,
    )
    return findings
