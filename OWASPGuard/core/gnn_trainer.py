"""
gnn_trainer.py
==============
Phase 4 — Learnable GCN for OWASPGuard.

Transitions from deterministic taint weights to a fully learnable
Graph Convolutional Network trained on labelled findings from:

  1. FP Feedback Engine  (user-confirmed false positives → label=0)
  2. Smart Auto-Triage   (ai_verdict TRUE/FALSE_POSITIVE → label=1/0)
  3. Deep AI History     (deep_context_verdict → label=1/0)
  4. Exploitability Eng. (exploit_confirmed=True → label=1)

Public API
----------
  train_from_feedback(label_count)   ← called by fp_feedback_engine
  load_model()                       ← called by gnn_scanner at startup
  GCNVulnModel                       ← the PyG model class
  GNN_LEARNED_MODEL_PATH             ← path to saved checkpoint
"""
from __future__ import annotations

import logging
import os
import time
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

# =============================================================================
# Global Training Progress State  (polled by /api/gnn/training-progress)
# =============================================================================
_progress_lock = threading.Lock()
_TRAINING_PROGRESS: Dict[str, Any] = {
    "is_running":     False,
    "phase":          "idle",
    "started_at":     None,
    "elapsed_s":      0,
    # collection
    "samples_total":  0,
    "graphs_built":   0,
    "graphs_failed":  0,
    # training
    "epoch":          0,
    "total_epochs":   0,
    "train_loss":     None,
    "val_f1":         None,
    "best_f1":        None,
    "f1_before":      None,
    "patience_left":  0,
    # web augmentation
    "web_enabled":    os.getenv("WEB_TRAIN_ENABLED", "1") == "1",
    "web_samples":    0,
    "local_samples":  0,
    "web_source":     "NVD CVE 2.0",
    # result
    "last_run_at":    None,
    "last_f1_before": None,
    "last_f1_after":  None,
    "last_epochs":    0,
    "last_samples":   0,
    "last_duration_s":0,
    "run_count":      0,
    "checkpoint_exists": False,
    "error":          None,
}


# Path for JSON sidecar that persists training history across restarts.
# Derived from __file__ directly (same models/ dir as GNN_LEARNED_MODEL_PATH)
# to avoid a forward-reference NameError since that constant is defined later.
_PROGRESS_SIDECAR = str(Path(__file__).parent.parent / "models" / "gnn_training_history.json")


def _load_training_history():
    """Load last-run stats from the JSON sidecar (survives server restarts)."""
    try:
        import json
        sidecar = Path(_PROGRESS_SIDECAR)
        if not sidecar.exists():
            return
        data = json.loads(sidecar.read_text())
        with _progress_lock:
            _TRAINING_PROGRESS.update({
                "last_run_at":    data.get("last_run_at"),
                "last_f1_before": data.get("last_f1_before"),
                "last_f1_after":  data.get("last_f1_after"),
                "last_epochs":    data.get("last_epochs", 0),
                "last_samples":   data.get("last_samples", 0),
                "last_duration_s":data.get("last_duration_s", 0),
                "run_count":      data.get("run_count", 0),
                "local_samples":  data.get("local_samples", 0),
                "web_samples":    data.get("web_samples", 0),
                "web_source":     data.get("web_source", "NVD CVE 2.0"),
                "checkpoint_exists": (Path(__file__).parent.parent / "models" / "gnn_learned.pt").exists(),
            })
        log.info(
            "[GNNTrainer] Loaded training history: run_count=%d last_f1=%.4f",
            data.get("run_count", 0), data.get("last_f1_after") or 0,
        )
    except Exception as exc:
        log.debug("[GNNTrainer] Could not load training history sidecar: %s", exc)


# Load history immediately when module is imported
_load_training_history()


def get_training_progress() -> Dict[str, Any]:
    """Return a snapshot of current training progress. Thread-safe."""
    with _progress_lock:
        snap = dict(_TRAINING_PROGRESS)
    if snap["is_running"] and snap.get("_t0"):
        snap["elapsed_s"] = round(time.monotonic() - snap["_t0"], 1)
    snap.pop("_t0", None)
    # Add checkpoint age
    chk = Path(GNN_LEARNED_MODEL_PATH)
    if chk.exists():
        snap["checkpoint_age_h"] = round((time.time() - chk.stat().st_mtime) / 3600, 1)
    else:
        snap["checkpoint_age_h"] = None
    return snap


def _set_progress(**kwargs):
    with _progress_lock:
        _TRAINING_PROGRESS.update(kwargs)


def _reset_progress(label_count: int):
    with _progress_lock:
        _TRAINING_PROGRESS.update({
            "is_running":     True,
            "phase":          "collecting",
            "started_at":     datetime.now(timezone.utc).isoformat(),
            "_t0":            time.monotonic(),
            "elapsed_s":      0,
            "samples_total":  label_count,
            "graphs_built":   0,
            "graphs_failed":  0,
            "epoch":          0,
            "total_epochs":   _EPOCHS,
            "train_loss":     None,
            "val_f1":         None,
            "best_f1":        None,
            "f1_before":      None,
            "patience_left":  _PATIENCE,
            "error":          None,
            # web augmentation
            "web_enabled":    os.getenv("WEB_TRAIN_ENABLED", "1") == "1",
            "web_samples":    0,
            "local_samples":  0,
            "web_source":     "NVD CVE 2.0",
        })


def _finish_progress(f1_before, f1_after, epochs, samples, duration):
    import json
    run_count = _TRAINING_PROGRESS.get("run_count", 0) + 1
    with _progress_lock:
        web_s  = _TRAINING_PROGRESS.get("web_samples", 0)
        local_s= _TRAINING_PROGRESS.get("local_samples", 0)
        web_src= _TRAINING_PROGRESS.get("web_source", "NVD CVE 2.0")
        _TRAINING_PROGRESS.update({
            "is_running":     False,
            "phase":          "done",
            "last_run_at":    datetime.now(timezone.utc).isoformat(),
            "last_f1_before": round(f1_before or 0, 4),
            "last_f1_after":  round(f1_after  or 0, 4),
            "last_epochs":    epochs,
            "last_samples":   samples,
            "last_duration_s":round(duration, 1),
            "run_count":      run_count,
            "checkpoint_exists": Path(GNN_LEARNED_MODEL_PATH).exists(),
        })
    # Persist to sidecar so history survives server restarts
    try:
        sidecar_data = {
            "last_run_at":    datetime.now(timezone.utc).isoformat(),
            "last_f1_before": round(f1_before or 0, 4),
            "last_f1_after":  round(f1_after  or 0, 4),
            "last_epochs":    epochs,
            "last_samples":   samples,
            "last_duration_s":round(duration, 1),
            "run_count":      run_count,
            "local_samples":  local_s,
            "web_samples":    web_s,
            "web_source":     web_src,
        }
        Path(_PROGRESS_SIDECAR).write_text(json.dumps(sidecar_data, indent=2))
        log.info("[GNNTrainer] Training history persisted to %s", _PROGRESS_SIDECAR)
    except Exception as exc:
        log.warning("[GNNTrainer] Could not persist training history: %s", exc)

    # ── Mirror this run into the DB FPRetrainRun table ───────────────────────
    # This bridges the sidecar (polled by /api/gnn/training-progress) and the
    # DB-backed retrain_history shown in the FP Metrics panel.
    try:
        from core.fp_feedback_engine import _log_retrain_run
        swapped = (f1_after or 0) >= (f1_before or 0)
        notes = (
            f"Web-augmented training — {web_s} NVD samples + {local_s} local samples. "
            f"F1: {f1_before:.4f} → {f1_after:.4f} in {epochs} epochs ({duration:.1f}s)"
        )
        _log_retrain_run(
            training_size = samples,
            f1_before     = round(f1_before or 0, 4),
            f1_after      = round(f1_after  or 0, 4),
            swapped       = swapped,
            notes         = notes,
            duration_s    = round(duration, 1),
        )
    except Exception as exc:
        log.debug("[GNNTrainer] Could not mirror run to DB (non-fatal): %s", exc)


def _fail_progress(error: str):
    with _progress_lock:
        _TRAINING_PROGRESS.update({
            "is_running": False,
            "phase":      "error",
            "error":      error,
        })

# ── Paths ────────────────────────────────────────────────────────────────────
_MODULE_DIR           = Path(__file__).parent
_MODELS_DIR           = _MODULE_DIR.parent / "models"
GNN_LEARNED_MODEL_PATH = str(_MODELS_DIR / "gnn_learned.pt")

# ── Hyper-parameters (all overridable via env) ────────────────────────────────
_HIDDEN    = int(os.getenv("GNN_HIDDEN_DIM",      "64"))
_EPOCHS    = int(os.getenv("GNN_MAX_EPOCHS",      "50"))
_LR        = float(os.getenv("GNN_LR",            "1e-3"))
_WD        = float(os.getenv("GNN_WEIGHT_DECAY",  "1e-5"))
_PATIENCE  = int(os.getenv("GNN_PATIENCE",        "5"))
_MIN_GRAPHS= int(os.getenv("GNN_MIN_GRAPHS",      "30"))
_VAL_SPLIT = float(os.getenv("GNN_VAL_SPLIT",     "0.20"))

# ── Confidence thresholds for labelling ──────────────────────────────────────
_AI_TP_CONF  = float(os.getenv("GNN_AI_TP_CONF",  "0.70"))
_AI_FP_CONF  = float(os.getenv("GNN_AI_FP_CONF",  "0.80"))
_DC_TP_CONF  = float(os.getenv("GNN_DC_TP_CONF",  "0.65"))
_DC_FP_CONF  = float(os.getenv("GNN_DC_FP_CONF",  "0.70"))


# =============================================================================
# GCN Model
# =============================================================================

def _pyg_available() -> bool:
    try:
        import torch_geometric  # noqa: F401
        import torch            # noqa: F401
        return True
    except ImportError:
        return False


class GCNVulnModel:
    """
    3-layer GCN binary classifier.

    Wraps torch.nn.Module so the rest of the codebase doesn't need to
    import torch at module load time (graceful degradation when PyG absent).
    """

    def __init__(self, hidden_dim: int = _HIDDEN):
        self._hidden = hidden_dim
        self._model  = None
        self._epoch  = 0

    def _build(self):
        import torch.nn as nn
        import torch.nn.functional as F
        from torch_geometric.nn import GCNConv, global_mean_pool

        hidden = self._hidden

        class _GCN(nn.Module):
            def __init__(self):
                super().__init__()
                self.conv1 = GCNConv(10, hidden)
                self.conv2 = GCNConv(hidden, hidden)
                self.conv3 = GCNConv(hidden, hidden // 2)
                self.lin1  = nn.Linear(hidden // 2, 16)
                self.lin2  = nn.Linear(16, 1)
                self.drop  = nn.Dropout(p=0.3)

            def forward(self, x, edge_index, batch=None):
                x = F.relu(self.conv1(x, edge_index))
                x = self.drop(x)
                x = F.relu(self.conv2(x, edge_index))
                x = self.drop(x)
                x = self.conv3(x, edge_index)
                x = global_mean_pool(x, batch)   # (B, hidden//2)
                x = F.relu(self.lin1(x))
                return self.lin2(x).squeeze(-1)   # (B,) logits

        self._model = _GCN()

    def build(self):
        self._build()
        return self._model

    def parameters(self):
        return self._model.parameters()

    def train_mode(self):
        self._model.train()

    def eval_mode(self):
        self._model.eval()

    def forward(self, data, batch=None):
        return self._model(data.x, data.edge_index, batch)


# =============================================================================
# Dataset Builder — queries DB for labelled findings
# =============================================================================

def _collect_training_samples(db) -> List[Tuple[dict, int]]:
    """
    Query the DB for findings with reliable labels from all 4 sources.
    Returns list of (finding_dict, label) where label ∈ {0, 1}.
    """
    from api.db import Finding, FPFeedback, FPPattern

    samples: List[Tuple[dict, int]] = []
    seen_ids: set = set()

    # ── Source 1: User-confirmed FP via FP Feedback Engine (label=0) ─────────
    try:
        fp_finding_ids = (
            db.query(FPFeedback.finding_id)
            .filter(FPFeedback.finding_id.isnot(None))
            .distinct()
            .all()
        )
        for (fid,) in fp_finding_ids:
            if fid in seen_ids:
                continue
            f = db.query(Finding).get(fid)
            if f is None:
                continue
            seen_ids.add(fid)
            samples.append((_finding_to_dict(f), 0))
        log.info("[GNNTrainer] FP Feedback source: %d label-0 samples", len(samples))
    except Exception as exc:
        log.warning("[GNNTrainer] FP Feedback query failed: %s", exc)

    # ── Source 2: Auto-suppressed patterns (strong FP signal, label=0) ───────
    try:
        suppressed = (
            db.query(FPPattern)
            .filter(FPPattern.auto_suppressed == True)  # noqa: E712
            .all()
        )
        before = len(samples)
        for pat in suppressed:
            # Find the most recent finding matching this pattern's fingerprint
            from api.db import FPFeedback as _FB
            fb = (
                db.query(_FB)
                .filter_by(fingerprint=pat.fingerprint)
                .order_by(_FB.created_at.desc())
                .first()
            )
            if fb is None or fb.finding_id is None or fb.finding_id in seen_ids:
                continue
            f = db.query(Finding).get(fb.finding_id)
            if f is None:
                continue
            seen_ids.add(fb.finding_id)
            samples.append((_finding_to_dict(f), 0))
        log.info("[GNNTrainer] Auto-suppressed patterns: %d additional label-0",
                 len(samples) - before)
    except Exception as exc:
        log.warning("[GNNTrainer] FPPattern query failed: %s", exc)

    # ── Source 3: AI Verdict from Smart Auto-Triage (label=0 or 1) ───────────
    try:
        ai_tp = (
            db.query(Finding)
            .filter(
                Finding.ai_verdict == "TRUE_POSITIVE",
                Finding.ai_confidence >= _AI_TP_CONF,
            )
            .limit(2000)
            .all()
        )
        before = len(samples)
        for f in ai_tp:
            if f.id in seen_ids:
                continue
            seen_ids.add(f.id)
            samples.append((_finding_to_dict(f), 1))

        ai_fp = (
            db.query(Finding)
            .filter(
                Finding.ai_verdict == "FALSE_POSITIVE",
                Finding.ai_confidence >= _AI_FP_CONF,
            )
            .limit(2000)
            .all()
        )
        for f in ai_fp:
            if f.id in seen_ids:
                continue
            seen_ids.add(f.id)
            samples.append((_finding_to_dict(f), 0))

        log.info("[GNNTrainer] AI Triage source: %d new samples", len(samples) - before)
    except Exception as exc:
        log.warning("[GNNTrainer] AI verdict query failed: %s", exc)

    # ── Source 4: Exploitability Engine (exploit_confirmed → label=1) ─────────
    try:
        exploitable = (
            db.query(Finding)
            .filter(Finding.exploit_confirmed == True)  # noqa: E712
            .limit(1000)
            .all()
        )
        before = len(samples)
        for f in exploitable:
            if f.id in seen_ids:
                continue
            seen_ids.add(f.id)
            samples.append((_finding_to_dict(f), 1))
        log.info("[GNNTrainer] Exploitability Engine source: %d label-1", len(samples) - before)
    except Exception as exc:
        log.warning("[GNNTrainer] Exploitability query failed: %s", exc)

    log.info("[GNNTrainer] Total labelled samples collected: %d", len(samples))
    return samples


def _finding_to_dict(f) -> dict:
    """Convert a Finding ORM object to a plain dict for the graph builder."""
    return {
        "id":               f.id,
        "file_path":        f.file_path or "",
        "line_number":      f.line_number or 0,
        "vuln_type":        f.vuln_type or "",
        "rule_id":          f.rule_id or "",
        "severity":         f.severity or "MEDIUM",
        "scan_type":        f.scan_type or "",
        "code_snippet":     f.code_snippet or "",
        "context_window":   f.context_window or "",
        "owasp_category":   f.owasp_category or "",
        "cwe_id":           f.cwe_id or "",
        "ai_verdict":       f.ai_verdict or "",
        "ai_confidence":    float(f.ai_confidence or 0),
        "exploit_confirmed": bool(f.exploit_confirmed),
    }


# =============================================================================
# Graph Building from Finding Dicts
# =============================================================================

# Severity → numeric score for feature vector
_SEV_SCORE = {"CRITICAL": 1.0, "HIGH": 0.8, "MEDIUM": 0.5, "LOW": 0.2, "INFO": 0.05}
# OWASP top-10 category → index
_OWASP_IDX = {
    "A01": 0, "A02": 1, "A03": 2, "A04": 3, "A05": 4,
    "A06": 5, "A07": 6, "A08": 7, "A09": 8, "A10": 9,
}


def _metadata_feature_vector(finding: dict) -> list:
    """
    10-dim feature vector derived purely from finding metadata.
    Used as node features when the CPG builder fails.
    Dimensions:
      0  severity score (0-1)
      1  ai_confidence (0-1)
      2  exploit_confirmed (0/1)
      3  is_true_positive  (0/1)
      4  is_false_positive (0/1)
      5  line_number normalised (0-1, log scale)
      6-9 OWASP category one-hot (A01-A04)
    """
    import math
    sev   = _SEV_SCORE.get((finding.get("severity") or "").upper(), 0.3)
    conf  = float(finding.get("ai_confidence") or 0)
    expl  = 1.0 if finding.get("exploit_confirmed") else 0.0
    is_tp = 1.0 if finding.get("ai_verdict") == "TRUE_POSITIVE"  else 0.0
    is_fp = 1.0 if finding.get("ai_verdict") == "FALSE_POSITIVE" else 0.0
    ln    = finding.get("line_number") or 0
    ln_n  = min(1.0, math.log1p(ln) / 10.0)
    owasp = (finding.get("owasp_category") or "")[:3].upper()
    oh    = [1.0 if _OWASP_IDX.get(owasp) == i else 0.0 for i in range(4)]
    return [sev, conf, expl, is_tp, is_fp, ln_n] + oh  # len=10


def _build_cpg_for_finding(finding: dict):
    """
    Build a CPG graph for a finding.

    Strategy (in order):
      1. Try full CPG build from code_snippet / context_window.
         Only accept if the result has >= 1 node (non-empty).
      2. If CPG fails OR produces an empty graph, build a PyG Data stub
         directly from finding metadata (severity, OWASP, confidence...).
         This ensures EVERY sample — including NVD web CVEs — trains the GNN.
    """
    # ── Attempt 1: real CPG ────────────────────────────────────────────────────
    try:
        from core.gnn.graph_builder import build_cpg
        from core.gnn.message_passing import propagate_taint

        source    = finding.get("context_window") or finding.get("code_snippet") or ""
        file_path = finding.get("file_path", "")
        ext       = Path(file_path).suffix.lower() if file_path else ""

        lang_map = {
            ".py": "python", ".js": "javascript", ".jsx": "jsx",
            ".ts": "typescript", ".tsx": "tsx", ".mjs": "javascript",
        }
        lang = lang_map.get(ext, "python")

        if source.strip():
            graph = build_cpg(source, lang, file_path)
            propagate_taint(graph, k=3)
            # Only accept non-empty graphs; prose text (NVD CVE descriptions)
            # often produces 0-node CPGs which cpg_to_pyg rejects anyway.
            if graph is not None and graph.number_of_nodes() > 0:
                return graph
            log.debug("[GNNTrainer] CPG empty (%d nodes) for %s — using metadata stub",
                      graph.number_of_nodes() if graph else -1, finding.get("id"))
    except Exception as exc:
        log.debug("[GNNTrainer] CPG build failed for %s: %s — using metadata stub",
                  finding.get("id"), exc)

    # ── Fallback: build PyG Data directly from metadata ────────────────────────
    # Bypasses both networkx and cpg_to_pyg entirely.
    # Produces a valid 2-node graph whose features encode the finding metadata.
    # This ensures EVERY sample (including NVD web CVEs) becomes trainable.
    try:
        import torch
        from torch_geometric.data import Data as _Data

        feats = _metadata_feature_vector(finding)
        # Pad / trim to match FEATURE_DIM=10
        from core.gnn.feature_extractor import FEATURE_DIM
        if len(feats) < FEATURE_DIM:
            feats = feats + [0.0] * (FEATURE_DIM - len(feats))
        feats = feats[:FEATURE_DIM]

        # 2 nodes: source (idx=0) and sink (idx=1)
        x = torch.tensor([feats, feats], dtype=torch.float32)
        # Mark node roles: node 0 → is_source, node 1 → is_sink
        x[0, 0] = 1.0  # is_source
        x[1, 1] = 1.0  # is_sink

        # Bidirectional edge 0↔1
        edge_index = torch.tensor([[0, 1], [1, 0]], dtype=torch.long)

        stub = _Data(x=x, edge_index=edge_index)
        stub.num_nodes = 2
        stub.file_path = finding.get("file_path", "")
        stub.lang      = "stub"
        stub._is_stub  = True
        return stub   # caller gets a real PyG Data — no cpg_to_pyg needed
    except (ImportError, Exception) as exc2:
        log.debug("[GNNTrainer] Metadata stub failed for %s: %s", finding.get("id"), exc2)
        return None



# =============================================================================
# Train / Eval Loop
# =============================================================================

def _compute_f1(preds: list, labels: list) -> float:
    """Compute binary F1 from raw prediction lists."""
    tp = sum(1 for p, l in zip(preds, labels) if p == 1 and l == 1)
    fp = sum(1 for p, l in zip(preds, labels) if p == 1 and l == 0)
    fn = sum(1 for p, l in zip(preds, labels) if p == 0 and l == 1)
    prec = tp / (tp + fp + 1e-9)
    rec  = tp / (tp + fn + 1e-9)
    return 2 * prec * rec / (prec + rec + 1e-9)


def _train_epoch(model, loader, optimizer, loss_fn, device):
    import torch
    model.train_mode()
    total_loss = 0.0
    for data in loader:
        data = data.to(device)
        optimizer.zero_grad()
        logits = model.forward(data, data.batch)
        loss   = loss_fn(logits, data.y)
        loss.backward()
        optimizer.step()
        total_loss += loss.item()
    avg = total_loss / max(len(loader), 1)
    _set_progress(train_loss=round(avg, 4))
    return avg


def _eval_epoch(model, loader, device) -> Tuple[float, list, list]:
    import torch
    model.eval_mode()
    all_preds, all_labels = [], []
    with torch.no_grad():
        for data in loader:
            data   = data.to(device)
            logits = model.forward(data, data.batch)
            preds  = (torch.sigmoid(logits) >= 0.5).long().tolist()
            labels = data.y.long().tolist()
            if isinstance(preds, int):
                preds  = [preds]
                labels = [labels]
            all_preds.extend(preds)
            all_labels.extend(labels)
    f1 = _compute_f1(all_preds, all_labels)
    return f1, all_preds, all_labels


def _run_training(dataset: list) -> Tuple[float, float, int]:
    """
    Run the full train/val loop.
    Returns (f1_before, f1_after, epochs_trained).
    """
    import torch
    import random
    from torch_geometric.loader import DataLoader

    random.shuffle(dataset)
    split_idx  = max(1, int(len(dataset) * (1 - _VAL_SPLIT)))
    train_set  = dataset[:split_idx]
    val_set    = dataset[split_idx:] or dataset[:max(1, len(dataset) // 5)]

    # Class imbalance: count positive labels
    n_pos = sum(1 for d in train_set if d.y.item() == 1)
    n_neg = len(train_set) - n_pos
    pos_weight = torch.tensor([n_neg / max(n_pos, 1)], dtype=torch.float32)
    log.info("[GNNTrainer] Train=%d Val=%d | pos=%d neg=%d pos_weight=%.2f",
             len(train_set), len(val_set), n_pos, n_neg, pos_weight.item())

    device = torch.device("cpu")

    gcn    = GCNVulnModel(hidden_dim=_HIDDEN)
    nn_mod = gcn.build()
    nn_mod = nn_mod.to(device)
    gcn._model = nn_mod

    optimizer = torch.optim.Adam(gcn.parameters(), lr=_LR, weight_decay=_WD)
    loss_fn   = torch.nn.BCEWithLogitsLoss(pos_weight=pos_weight.to(device))

    train_loader = DataLoader(train_set, batch_size=16, shuffle=True)
    val_loader   = DataLoader(val_set,   batch_size=32, shuffle=False)

    # F1 before training (random weights)
    f1_before, _, _ = _eval_epoch(gcn, val_loader, device)
    log.info("[GNNTrainer] F1 before training: %.4f", f1_before)

    best_f1     = f1_before
    best_state  = None
    patience_ct = 0
    epochs_done = 0

    for epoch in range(1, _EPOCHS + 1):
        loss = _train_epoch(gcn, train_loader, optimizer, loss_fn, device)
        f1, _, _ = _eval_epoch(gcn, val_loader, device)
        epochs_done = epoch
        _set_progress(
            epoch=epoch,
            total_epochs=_EPOCHS,
            train_loss=round(loss, 4),
            val_f1=round(f1, 4),
            best_f1=round(best_f1, 4),
            patience_left=max(0, _PATIENCE - patience_ct),
        )
        log.info("[GNNTrainer] Epoch %d/%d — loss=%.4f val_f1=%.4f best=%.4f patience=%d/%d",
                 epoch, _EPOCHS, loss, f1, best_f1, patience_ct, _PATIENCE)

        if f1 > best_f1 + 1e-4:
            best_f1    = f1
            best_state = {k: v.clone() for k, v in nn_mod.state_dict().items()}
            patience_ct = 0
        else:
            patience_ct += 1
            if patience_ct >= _PATIENCE:
                log.info("[GNNTrainer] Early stopping at epoch %d (patience=%d)", epoch, _PATIENCE)
                break

    # Restore best weights
    if best_state is not None:
        nn_mod.load_state_dict(best_state)

    # Save checkpoint
    _set_progress(phase="saving")
    _MODELS_DIR.mkdir(parents=True, exist_ok=True)
    torch.save(
        {
            "model_state_dict": nn_mod.state_dict(),
            "hidden_dim":       _HIDDEN,
            "epoch":            epochs_done,
            "val_f1":           best_f1,
            "f1_before":        f1_before,
            "training_size":    len(dataset),
        },
        GNN_LEARNED_MODEL_PATH,
    )
    _set_progress(checkpoint_exists=True)
    log.info("[GNNTrainer] Checkpoint saved → %s (val_f1=%.4f, samples=%d)",
             GNN_LEARNED_MODEL_PATH, best_f1, len(dataset))

    return f1_before, best_f1, epochs_done


# =============================================================================
# Public Entry Point — called by fp_feedback_engine
# =============================================================================

def train_from_feedback(label_count: int) -> None:
    """
    Main entry point called by the FP feedback engine's background thread.
    Collects all labelled data, builds CPG graphs (with metadata fallback),
    augments with web CVE data (NVD), runs GCN training, saves checkpoint,
    and logs the run to FPRetrainRun.

    Gracefully no-ops if PyG is not installed or dataset is too small.
    Progress is exposed via get_training_progress() for the UI.
    """
    t0 = time.monotonic()
    log.info("[GNNTrainer] train_from_feedback() triggered — label_count=%d", label_count)
    _reset_progress(label_count)

    if not _pyg_available():
        msg = ("PyTorch Geometric not installed. "
               "Install with: pip install torch-geometric — using deterministic mode.")
        log.warning("[GNNTrainer] %s", msg)
        _fail_progress(msg)
        return

    # ── Collect local labelled findings from DB ─────────────────────────────────
    _set_progress(phase="collecting")
    try:
        from api.db import SessionLocal
        db = SessionLocal()
        try:
            local_samples = _collect_training_samples(db)
        finally:
            db.close()
    except Exception as exc:
        log.exception("[GNNTrainer] DB collection failed: %s", exc)
        _fail_progress(str(exc))
        return

    log.info("[GNNTrainer] Local samples: %d", len(local_samples))
    _set_progress(local_samples=len(local_samples), samples_total=len(local_samples))

    # ── Augment with web CVE data ──────────────────────────────────────────────
    web_enabled = os.getenv("WEB_TRAIN_ENABLED", "1") == "1"
    web_min_local = int(os.getenv("WEB_TRAIN_MIN_LOCAL", "0"))  # 0 = always augment
    samples = list(local_samples)

    if web_enabled and len(local_samples) >= web_min_local:
        _set_progress(phase="fetching_web")
        try:
            from core.web_training_fetcher import fetch_web_training_samples, web_samples_summary
            web_summary = web_samples_summary()
            log.info("[GNNTrainer] Web cache: %s", web_summary)

            web_samp = fetch_web_training_samples()
            log.info("[GNNTrainer] Web samples fetched: %d", len(web_samp))
            samples.extend(web_samp)
            _set_progress(
                web_samples=len(web_samp),
                samples_total=len(samples),
                web_source=f"NVD CVE 2.0 ({web_summary.get('n_tp',0)} TP + {web_summary.get('n_fp',0)} FP)",
            )
        except Exception as exc:
            log.warning("[GNNTrainer] Web data fetch failed (continuing with local only): %s", exc)
    else:
        reason = "disabled" if not web_enabled else f"local ({len(local_samples)}) < min ({web_min_local})"
        log.info("[GNNTrainer] Web augmentation skipped: %s", reason)

    import random as _rnd
    _rnd.shuffle(samples)
    _set_progress(samples_total=len(samples))

    if len(samples) < _MIN_GRAPHS:
        msg = (f"Only {len(samples)} labelled samples (need {_MIN_GRAPHS}). "
               "Skipping — using deterministic mode.")
        log.info("[GNNTrainer] %s", msg)
        _fail_progress(msg)
        return

    # ── Build CPG graphs for each sample ─────────────────────────────────────
    _set_progress(phase="building")
    log.info("[GNNTrainer] Building graphs for %d samples (local=%d + web=%d)…",
             len(samples), len(local_samples), len(samples) - len(local_samples))
    from core.gnn.feature_extractor import cpg_to_pyg

    dataset = []
    failed  = 0
    for i, (finding_dict, label) in enumerate(samples):
        graph = _build_cpg_for_finding(finding_dict)
        if graph is None:
            failed += 1
            continue
        # _build_cpg_for_finding returns either:
        #   a) A networkx DiGraph (from CPG builder)  → needs cpg_to_pyg
        #   b) A PyG Data object  (from metadata stub) → already ready, just add label
        try:
            from torch_geometric.data import Data as _PyGData
            if isinstance(graph, _PyGData):
                # Already a PyG Data — just stamp the label and keep it
                import torch as _torch
                graph.y = _torch.tensor([label], dtype=_torch.float32)
                dataset.append(graph)
                if (i + 1) % 200 == 0:
                    _set_progress(graphs_built=len(dataset), graphs_failed=failed)
                continue
        except ImportError:
            pass

        data = cpg_to_pyg(graph, label=label)
        if data is not None:
            dataset.append(data)
        else:
            failed += 1
        # Update progress every 200 samples
        if (i + 1) % 200 == 0:
            _set_progress(graphs_built=len(dataset), graphs_failed=failed)


    _set_progress(graphs_built=len(dataset), graphs_failed=failed)
    log.info("[GNNTrainer] Graph build complete: %d usable / %d failed (total=%d)",
             len(dataset), failed, len(samples))

    if len(dataset) < _MIN_GRAPHS:
        msg = f"Dataset too small after graph build ({len(dataset)} usable). Skipping."
        log.info("[GNNTrainer] %s", msg)
        _fail_progress(msg)
        return

    # ── Run training ──────────────────────────────────────────────────────────
    _set_progress(phase="training")
    try:
        f1_before, f1_after, epochs = _run_training(dataset)
        swapped  = f1_after > f1_before
        duration = time.monotonic() - t0
        log.info(
            "[GNNTrainer] ✓ Done — f1: %.4f → %.4f | epochs=%d | samples=%d "
            "(local=%d web=%d) | duration=%.1fs | model_swapped=%s",
            f1_before, f1_after, epochs, len(dataset),
            len(local_samples), len(samples) - len(local_samples),
            duration, swapped,
        )
        _finish_progress(f1_before, f1_after, epochs, len(dataset), duration)
        _log_retrain_run(len(dataset), f1_before, f1_after, swapped, duration,
                         f"Epochs={epochs}, Samples={len(dataset)} "
                         f"(local={len(local_samples)}, web={len(samples)-len(local_samples)})")
    except Exception as exc:
        log.exception("[GNNTrainer] Training loop failed: %s", exc)
        _fail_progress(str(exc))
        _log_retrain_run(label_count, None, None, False, time.monotonic() - t0, str(exc))



def _log_retrain_run(
    training_size: int,
    f1_before: Optional[float],
    f1_after: Optional[float],
    swapped: bool,
    duration_s: float,
    notes: Optional[str] = None,
) -> None:
    """Persist a FPRetrainRun record."""
    try:
        from api.db import SessionLocal, FPRetrainRun
        db = SessionLocal()
        try:
            run = FPRetrainRun(
                training_size = training_size,
                f1_before     = f1_before,
                f1_after      = f1_after,
                model_swapped = swapped,
                duration_s    = round(duration_s, 1),
                notes         = notes,
            )
            db.add(run)
            db.commit()
        finally:
            db.close()
    except Exception as exc:
        log.warning("[GNNTrainer] Failed to log retrain run: %s", exc)


# =============================================================================
# Model Loading — called by gnn_scanner at inference time
# =============================================================================

def load_model() -> Optional[Tuple[object, int]]:
    """
    Load the saved GCN checkpoint.

    Returns (nn_module, epoch) if checkpoint exists and PyG is available,
    otherwise returns None (caller falls back to deterministic mode).
    """
    if not _pyg_available():
        return None

    path = Path(GNN_LEARNED_MODEL_PATH)
    if not path.exists():
        log.debug("[GNNTrainer] No learned model at %s — using deterministic", path)
        return None

    try:
        import torch
        checkpoint = torch.load(str(path), map_location="cpu")
        hidden     = checkpoint.get("hidden_dim", _HIDDEN)
        epoch      = checkpoint.get("epoch", 0)

        gcn    = GCNVulnModel(hidden_dim=hidden)
        nn_mod = gcn.build()
        nn_mod.load_state_dict(checkpoint["model_state_dict"])
        nn_mod.eval()

        log.info("[GNNTrainer] Loaded learned GCN (epoch=%d, val_f1=%.4f) from %s",
                 epoch, checkpoint.get("val_f1", 0.0), path)
        return nn_mod, epoch

    except Exception as exc:
        log.warning("[GNNTrainer] Failed to load checkpoint: %s — using deterministic", exc)
        return None


def infer_single(nn_mod, graph, epoch: int) -> Optional[float]:
    """
    Run inference on a single CPG graph using the learned model.

    Returns calibrated confidence [0,1] or None if inference fails.
    """
    try:
        import torch
        from torch_geometric.data import Batch
        from core.gnn.feature_extractor import cpg_to_pyg

        data = cpg_to_pyg(graph, label=None)
        if data is None:
            return None

        batch = Batch.from_data_list([data])
        with torch.no_grad():
            logit = nn_mod(data.x, data.edge_index, batch.batch)
            conf  = torch.sigmoid(logit).item()

        return round(float(conf), 3)
    except Exception as exc:
        log.debug("[GNNTrainer] Inference failed: %s", exc)
        return None
