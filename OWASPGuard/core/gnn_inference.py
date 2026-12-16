"""
gnn_inference.py
================
GNN Inference Engine — scores findings as True-Positive or False-Positive
using the trained GCN checkpoint produced by gnn_trainer.py.

Usage
-----
    from core.gnn_inference import GNNInferenceEngine
    engine = GNNInferenceEngine()               # loads checkpoint once
    score  = engine.score_finding(finding_dict) # 0.0–1.0 TP probability
    scores = engine.score_findings_batch(dicts) # list[float]

Design
------
* Lazy-loads the PyG/torch runtime so the engine is importable even without
  PyG installed (score_finding returns 0.5 neutral in that case).
* Reloads the checkpoint if the file is newer than the in-memory model
  (auto-refresh after each training run without restart).
* Thread-safe via a per-instance lock so concurrent scan threads share one
  loaded model.
* Falls back to a lightweight heuristic score when PyG is unavailable or the
  checkpoint doesn't exist yet.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

# ── Path to the trained checkpoint ────────────────────────────────────────────
_MODULE_DIR            = Path(__file__).parent
_MODELS_DIR            = _MODULE_DIR.parent / "models"
GNN_LEARNED_MODEL_PATH = str(_MODELS_DIR / "gnn_learned.pt")

# ── Thresholds ─────────────────────────────────────────────────────────────────
GNN_TP_THRESHOLD   = float(os.getenv("GNN_TP_THRESHOLD",  "0.55"))  # ≥ this → flag as TP
GNN_FP_THRESHOLD   = float(os.getenv("GNN_FP_THRESHOLD",  "0.30"))  # ≤ this → suppress as FP
GNN_MIN_F1_TO_USE  = float(os.getenv("GNN_MIN_F1_TO_USE", "0.50"))  # only use model if F1 ≥ this

# ── Severity → heuristic score ─────────────────────────────────────────────────
_SEV_SCORE = {"CRITICAL": 0.82, "HIGH": 0.70, "MEDIUM": 0.55, "LOW": 0.35, "INFO": 0.20}


# =============================================================================
# Heuristic fallback (no model needed)
# =============================================================================

def _heuristic_score(finding_dict: dict) -> float:
    """
    Lightweight rule-based TP probability when the GNN model is unavailable.
    Uses severity, existing AI verdict, exploit flag, and confidence.
    Returns a float in [0.0, 1.0].
    """
    sev   = _SEV_SCORE.get((finding_dict.get("severity") or "MEDIUM").upper(), 0.55)
    conf  = float(finding_dict.get("ai_confidence") or 0.0)
    expl  = 0.15 if finding_dict.get("exploit_confirmed") else 0.0
    ai_v  = finding_dict.get("ai_verdict") or ""
    if ai_v == "TRUE_POSITIVE":
        return min(1.0, sev * 0.4 + conf * 0.4 + expl + 0.10)
    if ai_v == "FALSE_POSITIVE":
        return max(0.0, sev * 0.3 - 0.20)
    return min(1.0, sev * 0.6 + conf * 0.25 + expl)


# =============================================================================
# Inference Engine
# =============================================================================

class GNNInferenceEngine:
    """
    Singleton-friendly inference wrapper around the trained GCN checkpoint.

    Thread-safe: uses a lock to protect model loading and forward pass.
    Auto-refreshes the model when the checkpoint file is updated on disk.
    """

    def __init__(self):
        self._lock      = threading.Lock()
        self._model     = None          # loaded nn.Module
        self._hidden    = 64
        self._mtime     = 0.0           # checkpoint file mtime at last load
        self._f1        = 0.0           # val_f1 of loaded model
        self._pyg_ok    = None          # cached PyG availability check
        self._feat_dim  = 10            # must match FEATURE_DIM in feature_extractor.py

    # ── Public API ─────────────────────────────────────────────────────────────

    def score_finding(self, finding_dict: dict) -> float:
        """
        Return TP probability for one finding (0.0 = definitely FP, 1.0 = definitely TP).
        Falls back to heuristic if model unavailable.
        """
        self._maybe_reload()
        if self._model is None or self._f1 < GNN_MIN_F1_TO_USE:
            return _heuristic_score(finding_dict)
        try:
            return self._infer_one(finding_dict)
        except Exception as exc:
            log.debug("[GNNInfer] Inference failed: %s — heuristic fallback", exc)
            return _heuristic_score(finding_dict)

    def score_findings_batch(self, findings: List[dict]) -> List[float]:
        """Score a list of finding dicts. Returns a score per finding."""
        self._maybe_reload()
        if not findings:
            return []
        if self._model is None or self._f1 < GNN_MIN_F1_TO_USE:
            return [_heuristic_score(f) for f in findings]
        try:
            return self._infer_batch(findings)
        except Exception as exc:
            log.debug("[GNNInfer] Batch inference failed: %s — heuristic fallback", exc)
            return [_heuristic_score(f) for f in findings]

    def verdict(self, score: float) -> str:
        """Convert a score to a verdict string."""
        if score >= GNN_TP_THRESHOLD:
            return "TRUE_POSITIVE"
        if score <= GNN_FP_THRESHOLD:
            return "FALSE_POSITIVE"
        return "UNCERTAIN"

    @property
    def model_loaded(self) -> bool:
        return self._model is not None and self._f1 >= GNN_MIN_F1_TO_USE

    @property
    def model_f1(self) -> float:
        return self._f1

    # ── Internal ───────────────────────────────────────────────────────────────

    def _pyg_available(self) -> bool:
        if self._pyg_ok is not None:
            return self._pyg_ok
        try:
            import torch; import torch_geometric  # noqa
            self._pyg_ok = True
        except ImportError:
            self._pyg_ok = False
        return self._pyg_ok

    def _maybe_reload(self):
        """Reload checkpoint if file is newer than currently loaded version."""
        if not self._pyg_available():
            return
        chk = Path(GNN_LEARNED_MODEL_PATH)
        if not chk.exists():
            return
        mtime = chk.stat().st_mtime
        if mtime <= self._mtime:
            return  # already current
        with self._lock:
            if mtime <= self._mtime:
                return  # another thread already loaded
            try:
                import torch
                data = torch.load(str(chk), map_location="cpu", weights_only=False)
                f1   = float(data.get("val_f1") or 0.0)
                log.info("[GNNInfer] Loading checkpoint: val_f1=%.4f  training_size=%s",
                         f1, data.get("training_size", "?"))
                if f1 < GNN_MIN_F1_TO_USE:
                    log.info("[GNNInfer] Model F1 %.4f < threshold %.4f — using heuristic", f1, GNN_MIN_F1_TO_USE)
                    self._f1    = f1
                    self._mtime = mtime
                    return

                # Auto-detect architecture from state_dict keys
                sd = data["model_state_dict"]
                hidden = int(data.get("hidden_dim") or 64)
                # Count conv layers (conv1, conv2, conv3, ...)
                n_convs = sum(1 for k in sd if k.startswith("conv") and k.endswith(".bias"))
                # Read actual linear layer output dims from state_dict
                lin1_out = sd["lin1.weight"].shape[0] if "lin1.weight" in sd else hidden // 2
                model  = self._build_model(hidden, n_convs=n_convs, lin1_out=lin1_out)
                model.load_state_dict(sd)
                model.eval()

                self._model  = model
                self._hidden = hidden
                self._f1     = f1
                self._mtime  = mtime
                log.info("[GNNInfer] ✓ Model loaded (val_f1=%.4f, hidden=%d, n_convs=%d, lin1_out=%d)",
                         f1, hidden, n_convs, lin1_out)
            except Exception as exc:
                log.warning("[GNNInfer] Checkpoint load failed: %s", exc)

    def _build_model(self, hidden: int, n_convs: int = 3, lin1_out: int = 16):
        """
        Rebuild the GCN architecture dynamically from checkpoint metadata.
        Defaults match the production checkpoint:
          conv1(10→hidden), conv2(hidden→hidden), conv3(hidden→hidden//2),
          lin1(hidden//2→lin1_out), lin2(lin1_out→1)
        """
        import torch
        import torch.nn as nn
        try:
            from torch_geometric.nn import GCNConv, global_mean_pool
        except ImportError as e:
            raise ImportError("torch_geometric required for GNN inference") from e

        feat_dim  = self._feat_dim
        half      = hidden // 2

        class _GCN(nn.Module):
            def __init__(self):
                super().__init__()
                self.conv1 = GCNConv(feat_dim, hidden)
                self.conv2 = GCNConv(hidden,   hidden)
                # 3rd conv only when n_convs >= 3
                self.conv3 = GCNConv(hidden, half) if n_convs >= 3 else None
                pool_dim   = half if n_convs >= 3 else hidden
                self.lin1  = nn.Linear(pool_dim, lin1_out)
                self.lin2  = nn.Linear(lin1_out, 1)
                self.relu  = nn.ReLU()
                self.drop  = nn.Dropout(0.3)

            def forward(self, x, edge_index, batch):
                x = self.relu(self.conv1(x, edge_index))
                x = self.relu(self.conv2(x, edge_index))
                if self.conv3 is not None:
                    x = self.relu(self.conv3(x, edge_index))
                x = global_mean_pool(x, batch)
                x = self.drop(self.relu(self.lin1(x)))
                return self.lin2(x).squeeze(-1)

        return _GCN()

    def _finding_to_pyg(self, finding_dict: dict):
        """Convert one finding dict to a PyG Data object (same as trainer stub)."""
        import torch
        from torch_geometric.data import Data
        from core.gnn_trainer import (
            _build_cpg_for_finding,
            _finding_to_dict,
        )
        from core.gnn.feature_extractor import cpg_to_pyg, FEATURE_DIM

        # Try full CPG first; fall through to metadata stub
        graph = _build_cpg_for_finding(finding_dict)
        if isinstance(graph, Data):
            # Already a PyG stub from the metadata path
            return graph

        if graph is not None:
            data = cpg_to_pyg(graph, label=None)
            if data is not None:
                return data

        # Pure metadata stub (same as trainer)
        from core.gnn_trainer import _metadata_feature_vector
        feats = _metadata_feature_vector(finding_dict)
        if len(feats) < FEATURE_DIM:
            feats = feats + [0.0] * (FEATURE_DIM - len(feats))
        feats = feats[:FEATURE_DIM]
        x = torch.tensor([feats, feats], dtype=torch.float32)
        x[0, 0] = 1.0  # is_source
        x[1, 1] = 1.0  # is_sink
        edge_index = torch.tensor([[0, 1], [1, 0]], dtype=torch.long)
        data = Data(x=x, edge_index=edge_index)
        data.num_nodes = 2
        return data

    def _infer_one(self, finding_dict: dict) -> float:
        import torch
        with self._lock:
            data = self._finding_to_pyg(finding_dict)
            if data is None:
                return _heuristic_score(finding_dict)
            batch = torch.zeros(data.num_nodes, dtype=torch.long)
            with torch.no_grad():
                logit = self._model(data.x, data.edge_index, batch)
            return float(torch.sigmoid(logit).item())

    def _infer_batch(self, findings: List[dict]) -> List[float]:
        """Batch inference using PyG DataLoader for efficiency."""
        import torch
        from torch_geometric.data import Batch

        graphs, valid_idx = [], []
        for i, f in enumerate(findings):
            g = self._finding_to_pyg(f)
            if g is not None:
                graphs.append(g)
                valid_idx.append(i)

        scores = [_heuristic_score(f) for f in findings]
        if not graphs:
            return scores

        with self._lock:
            batch = Batch.from_data_list(graphs)
            with torch.no_grad():
                logits = self._model(batch.x, batch.edge_index, batch.batch)
            probs = torch.sigmoid(logits).tolist()
            if isinstance(probs, float):
                probs = [probs]

        for i, idx in enumerate(valid_idx):
            if i < len(probs):
                scores[idx] = float(probs[i])

        return scores


# =============================================================================
# Module-level singleton
# =============================================================================
_engine: Optional[GNNInferenceEngine] = None
_engine_lock = threading.Lock()


def get_inference_engine() -> GNNInferenceEngine:
    """Return the module-level singleton inference engine (lazy init)."""
    global _engine
    if _engine is None:
        with _engine_lock:
            if _engine is None:
                _engine = GNNInferenceEngine()
    return _engine


def score_finding(finding_dict: dict) -> float:
    """Convenience: score one finding dict. Returns TP probability 0–1."""
    return get_inference_engine().score_finding(finding_dict)


def score_findings_batch(findings: List[dict]) -> List[float]:
    """Convenience: score a list of finding dicts."""
    return get_inference_engine().score_findings_batch(findings)
