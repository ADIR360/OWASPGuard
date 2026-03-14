"""
AI Security Council — debate orchestrator.

Runs the 4-phase debate for each ambiguous finding:
  Phase 1: FP Advocate  (Mistral 7B)     + TP Advocate (DeepSeek Coder 7B)
  Phase 2: FP Rebuttal  (Phi-3 Mini)     + TP Rebuttal (Phi-3 Mini)
  Phase 3: Judge        (StarCoder2 7B)

Findings with unambiguous ML scores (set by MLClassifier) bypass entirely.

Requires Ollama running locally:
  ollama serve                 # start daemon
  ollama pull mistral:7b
  ollama pull deepseek-coder:7b
  ollama pull phi3:mini
  ollama pull starcoder2:7b
"""
import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor

log = logging.getLogger(__name__)

# ---- Model assignments -----------------------------------------------
MODELS = {
    "fp_advocate":  "mistral:7b",
    "tp_advocate":  "deepseek-coder:7b",
    "fp_rebuttal":  "phi3:mini",
    "tp_rebuttal":  "phi3:mini",
    "judge":        "starcoder2:7b",
}


class SecurityCouncil:
    """
    Orchestrates the 5-agent debate for ambiguous vulnerability findings.
    Uses Ollama for local LLM inference (no API cost, no data leakage).
    """

    def __init__(self, timeout: int = 120):
        self.timeout = timeout
        self._ollama_ok = self._check_ollama()

    def review_batch(self, findings: list[dict]) -> list[dict]:
        """
        Review findings that have route_to_council=True.
        Others pass through unchanged.
        """
        to_review = [f for f in findings if f.get("route_to_council", False)]
        skip      = [f for f in findings if not f.get("route_to_council", False)]

        if not to_review:
            return findings

        if not self._ollama_ok:
            log.warning("[Council] Ollama not available — skipping council for %d findings", len(to_review))
            # Mark as UNCERTAIN so they still appear in the report
            for f in to_review:
                f.setdefault("verdict", "UNCERTAIN")
                f.setdefault("council_confidence", 0.5)
            return skip + to_review

        log.info("[Council] Reviewing %d findings (parallel Phase 1)...", len(to_review))

        # Phase 1: FP + TP advocates run in parallel (independent of each other)
        with ThreadPoolExecutor(max_workers=2) as pool:
            fp_futures = {pool.submit(self._run_fp_advocate, f): f for f in to_review}
            tp_futures = {pool.submit(self._run_tp_advocate, f): f for f in to_review}

            fp_results = {id(f): future.result() for future, f in fp_futures.items()}
            tp_results = {id(f): future.result() for future, f in tp_futures.items()}

        # Phase 2: Rebuttals (sequential — each needs the other side's argument)
        # Phase 3: Judge
        reviewed = []
        for f in to_review:
            key = id(f)
            fp_arg = fp_results.get(key, {})
            tp_arg = tp_results.get(key, {})
            reviewed.append(self._run_phases_2_3(f, fp_arg, tp_arg))

        return skip + reviewed

    # ------------------------------------------------------------------
    # Phase 1 — Advocates
    # ------------------------------------------------------------------

    def _run_fp_advocate(self, f: dict) -> dict:
        from council.prompts import fp_advocate_prompt
        prompt = fp_advocate_prompt(f)
        raw = self._call_ollama(MODELS["fp_advocate"], prompt)
        parsed = self._parse_json(raw)
        f["fp_argument"] = parsed.get("argument", raw)
        return parsed

    def _run_tp_advocate(self, f: dict) -> dict:
        from council.prompts import tp_advocate_prompt
        prompt = tp_advocate_prompt(f)
        raw = self._call_ollama(MODELS["tp_advocate"], prompt)
        parsed = self._parse_json(raw)
        f["tp_argument"] = parsed.get("argument", raw)
        return parsed

    # ------------------------------------------------------------------
    # Phases 2 & 3 — Rebuttals then Judge
    # ------------------------------------------------------------------

    def _run_phases_2_3(self, f: dict, fp_arg: dict, tp_arg: dict) -> dict:
        from council.prompts import fp_rebuttal_prompt, tp_rebuttal_prompt, judge_prompt

        # Phase 2: rebuttals (each challenges the OTHER side's main argument)
        fp_rebuttal_raw = self._call_ollama(
            MODELS["fp_rebuttal"],
            fp_rebuttal_prompt(f, json.dumps(tp_arg, indent=2)),
        )
        tp_rebuttal_raw = self._call_ollama(
            MODELS["tp_rebuttal"],
            tp_rebuttal_prompt(f, json.dumps(fp_arg, indent=2)),
        )

        fp_reb_parsed = self._parse_json(fp_rebuttal_raw)
        tp_reb_parsed = self._parse_json(tp_rebuttal_raw)

        f["fp_rebuttal"] = fp_reb_parsed.get("rebuttal", fp_rebuttal_raw)
        f["tp_rebuttal"] = tp_reb_parsed.get("rebuttal", tp_rebuttal_raw)

        # Phase 3: Judge
        judge_raw = self._call_ollama(
            MODELS["judge"],
            judge_prompt(
                f,
                json.dumps(fp_arg, indent=2),
                json.dumps(tp_arg, indent=2),
                json.dumps(fp_reb_parsed, indent=2),
                json.dumps(tp_reb_parsed, indent=2),
            ),
        )
        verdict = self._parse_json(judge_raw)

        # Apply judge's decision to the finding
        f["verdict"]           = verdict.get("verdict", "UNCERTAIN")
        f["council_confidence"]= float(verdict.get("confidence", 0.5))
        f["severity"]          = verdict.get("severity", f.get("severity", "MEDIUM"))
        f["include_in_report"] = verdict.get("include_in_report", f["verdict"] != "FALSE_POSITIVE")
        f["exploit_example"]   = verdict.get("exploit_example")
        f["secure_fix"]        = verdict.get("secure_fix")
        f["judge_reasoning"]   = verdict.get("reasoning", judge_raw)

        log.info(
            "[Council] %s:%s → %s (%.2f)",
            f.get("file", "?"), f.get("line", "?"),
            f["verdict"], f["council_confidence"],
        )
        return f

    # ------------------------------------------------------------------
    # Ollama helpers
    # ------------------------------------------------------------------

    def _call_ollama(self, model: str, prompt: str) -> str:
        """Send a prompt to Ollama and return the response text."""
        try:
            import ollama
            response = ollama.chat(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                options={"temperature": 0.1, "num_predict": 512},
            )
            return response["message"]["content"]
        except ImportError:
            log.error("[Council] ollama Python package not installed. Run: pip install ollama")
            return "{}"
        except Exception as exc:
            log.error("[Council] Ollama call failed for %s: %s", model, exc)
            return "{}"

    def _parse_json(self, text: str) -> dict:
        """Extract and parse JSON from LLM response (may contain surrounding text)."""
        try:
            # Try direct parse first
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        # Extract JSON block from markdown-style ```json ... ```
        m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if m:
            try:
                return json.loads(m.group(1))
            except json.JSONDecodeError:
                pass
        # Find first {...} block
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                pass
        log.debug("[Council] Could not parse JSON from: %s", text[:200])
        return {}

    def _check_ollama(self) -> bool:
        """Return True if Ollama daemon is reachable."""
        try:
            import ollama
            ollama.list()
            return True
        except Exception:
            log.warning("[Council] Ollama not reachable — council will be skipped. "
                        "Start with: ollama serve")
            return False
