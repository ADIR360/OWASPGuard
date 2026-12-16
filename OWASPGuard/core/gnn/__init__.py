"""
OWASPGuard GNN Vulnerability Detection Engine
==============================================

Phase 4 — Learnable GCN replaces deterministic weights.

Pipeline:
  source code
    → graph_builder.py      : Code Property Graph (CPG) construction
    → vuln_patterns.py      : Source / sink / sanitizer taxonomy
    → message_passing.py    : k-hop taint propagation
    → taint_path.py         : Source→sink path reconstruction
    → feature_extractor.py  : CPG → PyG Data object (Phase 4)
    → gnn_trainer.py        : Learned GCN inference / training (Phase 4)
    → confidence_calibrator.py : Deterministic fallback calibration
    → gnn_scanner.py        : Top-level scanner interface

Feature flag:  OWASPGUARD_GNN_ENABLED=true  (default: false)
Confidence:    GNN_CONFIDENCE_THRESHOLD=0.65 (default)
"""
from pathlib import Path as _Path

GNN_VERSION = "deterministic-v1"  # overridden at runtime by gnn_trainer

# Path to the learned checkpoint (Phase 4)
GNN_LEARNED_MODEL_PATH: str = str(
    _Path(__file__).parent.parent / "models" / "gnn_learned.pt"
)


def get_active_model_version() -> str:
    """Return the active GNN model version string.

    Returns 'gcn-learned-vN' if a trained checkpoint exists,
    otherwise 'deterministic-v1'.
    """
    try:
        import torch as _torch
        ckpt = _torch.load(GNN_LEARNED_MODEL_PATH, map_location="cpu")
        epoch = ckpt.get("epoch", 0)
        return f"gcn-learned-v{epoch}"
    except Exception:
        return GNN_VERSION
