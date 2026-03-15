"""
ML Classifier for the AI-SAST Platform.

Wraps the existing OWASPGuard ML pipeline (LightGBM + CodeBERT/HF)
and adds batch inference with smart routing:
  - confidence >= 0.9  → mark as direct TRUE_POSITIVE (skip council)
  - confidence <= 0.15 → mark as direct FALSE_POSITIVE (skip council)
  - 0.15 < confidence < 0.9 → route to AI Security Council

Reuses:
  - sys.path trick to import from the existing OWASPGuard core
"""
import sys
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

# Allow importing from the existing OWASPGuard core
_OWASPGUARD_CORE = Path(__file__).parent.parent.parent / "OWASPGuard"
if str(_OWASPGUARD_CORE) not in sys.path:
    sys.path.insert(0, str(_OWASPGUARD_CORE))

# Thresholds for bypassing the AI Council
DIRECT_TP_THRESHOLD  = 0.90   # very high ML confidence → auto TRUE_POSITIVE
DIRECT_FP_THRESHOLD  = 0.15   # very low ML confidence  → auto FALSE_POSITIVE


class MLClassifier:
    """
    Thin wrapper around the OWASPGuard VulnerabilityClassifier.

    Adds:
      - batch inference
      - context-window-aware snippet selection
      - council routing flags
    """

    def __init__(self, model_path: str = "models/vuln_classifier.txt"):
        self._clf = None
        try:
            from core.ml_classifier import VulnerabilityClassifier
            self._clf = VulnerabilityClassifier(model_path=model_path)
            log.info("[ML] Classifier ready")
        except Exception as exc:
            log.warning("[ML] Classifier unavailable: %s", exc)

    def classify_batch(self, findings: list[dict]) -> list[dict]:
        """
        Score every finding with ML and add routing metadata.

        Added keys per finding:
          ml_confidence  float   model confidence (0.0 – 1.0)
          ml_model       str     "lightgbm" | "codebert" | "heuristic"
          route_to_council bool  whether the AI Council should review it
          verdict        str|None  "TRUE_POSITIVE" or "FALSE_POSITIVE" if
                                   confidence is unambiguous, else None
        """
        for f in findings:
            snippet = f.get("context_window") or f.get("code_snippet", "")
            if not snippet.strip():
                f.setdefault("ml_confidence", None)
                f.setdefault("route_to_council", True)
                continue

            is_vuln, conf = self._predict(snippet, f)
            f["ml_confidence"] = round(conf, 4)

            # Determine which model answered (crude heuristic)
            if self._clf and self._clf.hf_classifier and self._clf.hf_classifier.is_ready and conf >= 0.5:
                f["ml_model"] = "codebert"
            elif self._clf and self._clf.model is not None:
                f["ml_model"] = "lightgbm"
            else:
                f["ml_model"] = "heuristic"

            # Routing decision
            if conf >= DIRECT_TP_THRESHOLD:
                f["verdict"]         = "TRUE_POSITIVE"
                f["route_to_council"] = False
            elif conf <= DIRECT_FP_THRESHOLD:
                f["verdict"]         = "FALSE_POSITIVE"
                f["route_to_council"] = False
                f["include_in_report"] = False
            else:
                f["verdict"]         = None
                f["route_to_council"] = True

        return findings

    def _predict(self, snippet: str, context: dict) -> tuple[bool, float]:
        if self._clf is None:
            return True, 0.5   # no classifier → neutral, route to council
        try:
            return self._clf.predict(snippet, context)
        except Exception as exc:
            log.debug("[ML] predict() error: %s", exc)
            return True, 0.5
