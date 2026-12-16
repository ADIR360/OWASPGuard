"""
Train all vulnerability detection models — general + 9 specialized per-category.

Usage:
    python -m OWASPGuard.core.train_models

Produces:
    models/vuln_classifier.txt          — general model (all categories)
    models/vuln_sqli.txt                — SQL injection specialist
    models/vuln_cmdi.txt                — command injection specialist
    models/vuln_xss.txt                 — XSS specialist
    models/vuln_path.txt                — path traversal specialist
    models/vuln_crypto.txt              — crypto / hardcoded secrets specialist
    models/vuln_ssrf.txt                — SSRF specialist
    models/vuln_deser.txt               — deserialization specialist
    models/vuln_auth.txt                — authentication failures specialist
    models/vuln_log.txt                 — logging failures specialist
"""
import sys
import json
import numpy as np
from pathlib import Path

# Ensure project root is importable
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

try:
    import lightgbm as lgb
    LIGHTGBM_AVAILABLE = True
except ImportError:
    LIGHTGBM_AVAILABLE = False
    lgb = None

from core.training_data_generator import MassiveTrainingDataGenerator
from core.ml_classifier import VulnerabilityClassifier


# Category name → model file base (without .txt)
CATEGORY_MAP = {
    "sql_injection":       "vuln_sqli",
    "command_injection":   "vuln_cmdi",
    "xss":                 "vuln_xss",
    "path_traversal":      "vuln_path",
    "crypto":              "vuln_crypto",
    "ssrf":                "vuln_ssrf",
    "deserialization":     "vuln_deser",
    "auth":                "vuln_auth",
    "logging":             "vuln_log",
}

MODELS_DIR = project_root / "models"


def _train_single_model(
    name: str,
    training_data: list,
    model_path: Path,
    clf: VulnerabilityClassifier,
) -> dict:
    """Train and save one LightGBM model. Returns metrics dict."""
    if not LIGHTGBM_AVAILABLE:
        print(f"[!] LightGBM not available — skipping {name}")
        return {}

    print(f"\n{'='*60}")
    print(f"  Training: {name}  ({len(training_data)} examples)")
    print(f"{'='*60}")

    X, y = [], []
    for code, ctx, label in training_data:
        X.append(clf.extract_features(code, ctx))
        y.append(label)

    X = np.array(X)
    y = np.array(y)

    idx = np.random.permutation(len(X))
    X, y = X[idx], y[idx]

    split = int(len(X) * 0.8)
    X_train, X_val = X[:split], X[split:]
    y_train, y_val = y[:split], y[split:]

    # Tuned for large datasets
    params = {
        "objective": "binary",
        "metric": ["auc", "binary_logloss"],
        "boosting_type": "gbdt",
        "num_leaves": 63,
        "learning_rate": 0.05,
        "feature_fraction": 0.8,
        "bagging_fraction": 0.8,
        "bagging_freq": 5,
        "max_depth": 8,
        "min_data_in_leaf": 10,
        "lambda_l1": 0.1,
        "lambda_l2": 0.1,
        "verbose": -1,
    }

    train_ds = lgb.Dataset(X_train, label=y_train)
    val_ds = lgb.Dataset(X_val, label=y_val, reference=train_ds)

    model = lgb.train(
        params, train_ds,
        num_boost_round=500,
        valid_sets=[train_ds, val_ds],
        valid_names=["train", "valid"],
        callbacks=[lgb.early_stopping(20), lgb.log_evaluation(100)],
    )

    # Evaluate
    y_pred = model.predict(X_val)
    y_bin = (y_pred > 0.5).astype(int)

    try:
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
        metrics = {
            "accuracy":  round(accuracy_score(y_val, y_bin), 4),
            "precision": round(precision_score(y_val, y_bin, zero_division=0), 4),
            "recall":    round(recall_score(y_val, y_bin, zero_division=0), 4),
            "f1":        round(f1_score(y_val, y_bin, zero_division=0), 4),
        }
    except ImportError:
        metrics = {}

    # Save
    model_path.parent.mkdir(parents=True, exist_ok=True)
    txt_path = model_path.with_suffix(".txt")
    model.save_model(str(txt_path))
    json_path = model_path.with_suffix(".json")
    with open(json_path, "w") as f:
        json.dump({
            "name": name,
            "num_features": 55,
            "model_type": "lightgbm",
            "train_samples": len(X_train),
            "val_samples": len(X_val),
            "metrics": metrics,
        }, f, indent=2)

    print(f"\n  [{name}] Results:")
    for k, v in metrics.items():
        print(f"    {k:>10}: {v:.4f}")
    print(f"  Model saved: {txt_path}")
    return metrics


def train_all():
    """Train the general model + 9 specialized models."""
    if not LIGHTGBM_AVAILABLE:
        print("[!] LightGBM not installed. Run: pip install lightgbm")
        return

    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    # Shared feature extractor
    clf = VulnerabilityClassifier.__new__(VulnerabilityClassifier)
    clf.model = None
    clf.model_path = MODELS_DIR / "vuln_classifier.txt"
    clf.label_encoders = {}
    clf.hf_classifier = None

    # ── 1. General model (all 75K+ examples) ────────────────────────────
    print("\n" + "▓" * 60)
    print("  STEP 1: Generating 50K+ training data…")
    print("▓" * 60)
    all_data = MassiveTrainingDataGenerator.generate_all()

    general_metrics = _train_single_model(
        "general", all_data, MODELS_DIR / "vuln_classifier", clf,
    )

    # ── 2. Per-category specialized models ──────────────────────────────
    print("\n" + "▓" * 60)
    print("  STEP 2: Training 9 specialized per-vulnerability models…")
    print("▓" * 60)

    all_metrics = {"general": general_metrics}
    for category, file_base in CATEGORY_MAP.items():
        cat_data = MassiveTrainingDataGenerator.generate_for_category(category)
        m = _train_single_model(
            category, cat_data, MODELS_DIR / file_base, clf,
        )
        all_metrics[category] = m

    # ── Summary ─────────────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print("  TRAINING SUMMARY")
    print("=" * 60)
    print(f"  {'Model':<25} {'Acc':>7} {'Prec':>7} {'Recall':>7} {'F1':>7}")
    print("  " + "-" * 53)
    for name, m in all_metrics.items():
        print(f"  {name:<25} {m.get('accuracy',0):>7.4f} {m.get('precision',0):>7.4f} "
              f"{m.get('recall',0):>7.4f} {m.get('f1',0):>7.4f}")
    print("=" * 60)
    print("  ✓ All models trained and saved to:", MODELS_DIR)


if __name__ == "__main__":
    train_all()
