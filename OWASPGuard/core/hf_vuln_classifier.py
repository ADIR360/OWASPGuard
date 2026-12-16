"""
Hugging Face based vulnerability classifier.

Model waterfall (tried in order until one loads):
  1. mrm8488/codebert-base-finetuned-detect-insecure-code
        — Fine-tuned on Python/JS insecure code; best fit for our use-case.
  2. mahdin70/unixcoder-code-vulnerability-detector
        — UnixCoder fine-tuned on Devign (C/C++), useful cross-language signal.
  3. mahdin70/codebert-devign-code-vulnerability-detector
        — CodeBERT on Devign; final fallback.

If all models fail to load the classifier is disabled and downstream
code falls through to LightGBM / heuristic.
"""

from typing import Tuple, Dict, Optional

try:
    import os
    if os.environ.get("SKIP_ML_MODELS") == "1":
        raise ImportError("Skipping ML models because SKIP_ML_MODELS=1 is set")
    from transformers import AutoTokenizer, AutoModelForSequenceClassification
    import torch

    HF_AVAILABLE = True
except ImportError:
    HF_AVAILABLE = False
    AutoTokenizer = None  # type: ignore
    AutoModelForSequenceClassification = None  # type: ignore
    torch = None  # type: ignore


class HfVulnerabilityClassifier:
    """
    Wrapper around Hugging Face sequence classification models
    for code vulnerability detection.

    The interface matches the existing VulnerabilityClassifier.predict:
        predict(code_snippet, context) -> (is_vuln: bool, confidence: float)
    """

    # Model waterfall: Python/JS-trained first, C/C++ models as fallbacks.
    DEFAULT_MODELS = [
        "mrm8488/codebert-base-finetuned-detect-insecure-code",  # Python/JS fine-tune
        "mahdin70/unixcoder-code-vulnerability-detector",          # C/C++ fallback 1
        "mahdin70/codebert-devign-code-vulnerability-detector",    # C/C++ fallback 2
    ]

    def __init__(
        self,
        model_name: Optional[str] = None,
        use_cuda: bool = False,
    ):
        # If a specific model is requested, only try that one.
        self._candidate_models = [model_name] if model_name else list(self.DEFAULT_MODELS)
        self.model_name: Optional[str] = None
        self.use_cuda = use_cuda and HF_AVAILABLE and torch.cuda.is_available()
        self.tokenizer = None
        self.model = None

        if HF_AVAILABLE:
            self._load_best_model()

    def _load_best_model(self) -> None:
        """Try each candidate model in order; use the first that loads."""
        for candidate in self._candidate_models:
            try:
                self._load_model(candidate)
                self.model_name = candidate
                print(f"[ML] HF model loaded: {candidate}")
                return
            except Exception as exc:
                print(f"[ML] Could not load {candidate}: {exc}")
        # All models failed — stay disabled
        print("[ML] All HF models failed to load; falling back to LightGBM/heuristic.")

    def _load_model(self, model_name: str) -> None:
        """Load tokenizer and model from Hugging Face (raises on failure)."""
        tokenizer = AutoTokenizer.from_pretrained(  # type: ignore
            model_name,
            trust_remote_code=False,
        )
        model = AutoModelForSequenceClassification.from_pretrained(  # type: ignore
            model_name,
            trust_remote_code=False,
        )
        if self.use_cuda:
            model.to("cuda")  # type: ignore
        model.eval()  # type: ignore
        # Only assign if everything succeeded
        self.tokenizer = tokenizer
        self.model = model

    @property
    def is_ready(self) -> bool:
        """Return True if HF model is available and loaded."""
        return HF_AVAILABLE and self.tokenizer is not None and self.model is not None

    def predict(self, code_snippet: str, context: Dict = None) -> Tuple[bool, float]:
        """
        Predict if a code snippet is vulnerable.

        Returns:
            (is_vulnerable, confidence_score 0.0-1.0)
        """
        if not self.is_ready or not code_snippet.strip():
            # Not available – caller should treat this as "no signal"
            return False, 0.0

        try:
            # Tokenize
            inputs = self.tokenizer(  # type: ignore
                code_snippet,
                return_tensors="pt",
                truncation=True,
                padding="max_length",
                max_length=512,
            )

            if self.use_cuda:
                inputs = {k: v.to("cuda") for k, v in inputs.items()}

            with torch.no_grad():  # type: ignore
                outputs = self.model(**inputs)  # type: ignore
                logits = outputs.logits
                probs = torch.nn.functional.softmax(logits, dim=-1)  # type: ignore

            # Assumption: label 1 == vulnerable, label 0 == safe
            vulnerable_prob = float(probs[0, 1].item())
            is_vulnerable = vulnerable_prob >= 0.5

            return is_vulnerable, vulnerable_prob

        except Exception:
            # On any error, fail safe and return no decision
            return False, 0.0

