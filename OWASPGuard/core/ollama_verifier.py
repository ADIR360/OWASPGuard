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
    """Build a structured prompt for a single finding."""
    snippet     = finding.get("context_window") or finding.get("line_content") or finding.get("code_snippet", "")
    vuln_type   = finding.get("type", finding.get("vuln_type", "unknown"))
    description = finding.get("description", "")
    owasp       = finding.get("owasp_category", "")
    file_path   = finding.get("file_path", "unknown")
    line_num    = finding.get("line_number", "?")
    ml_conf     = finding.get("ml_confidence")
    ml_str      = f"{float(ml_conf)*100:.0f}%" if ml_conf is not None else "N/A"

    return f"""You are an expert application security engineer performing SAST code review.

FINDING:
  File        : {file_path}:{line_num}
  Type        : {vuln_type}
  OWASP       : {owasp}
  Description : {description}
  ML Confidence: {ml_str}

CODE (with context):
```
{snippet[:2500]}
```

TASK: Determine if this is a TRUE POSITIVE vulnerability or a FALSE POSITIVE.

Look for:
- Is user-controlled input flowing to a dangerous sink WITHOUT sanitization?
- Is there effective input validation, parameterized queries, or safe APIs present?
- Is this code actually reachable and exploitable?

Respond ONLY with valid JSON, nothing else:
{{
  "verdict": "TRUE_POSITIVE",
  "confidence": 0.92,
  "reasoning": "User input from request.args flows directly to cursor.execute() with no parameterization."
}}

verdict must be exactly one of: TRUE_POSITIVE, FALSE_POSITIVE, UNCERTAIN"""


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

    # Select candidates (skip very-low confidence findings that are clearly safe)
    candidates = []
    for f in findings:
        ml_conf = f.get("ml_confidence")
        # Include if: no ML score, or ML score >= threshold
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
