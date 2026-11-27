"""8-feature logistic-regression baseline on the same domain-grouped splits.

This is the project's existing URL-only model, retrained on exactly the same
train/val/test JSONL used for the Qwen classifier, so the numbers are directly
comparable.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from ml.dataset import URL_FEATURE_NAMES
from ml.calibration import select_threshold_for_max_fpr
from parsers.url_parser import parse_url


def read_split(path: Path) -> pd.DataFrame:
    rows = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return pd.DataFrame(rows)


def features(frame: pd.DataFrame) -> pd.DataFrame:
    records = []
    for url in frame["url"]:
        parsed = parse_url(str(url))
        records.append(
            {
                "is_ip_host": float(parsed.is_ip_host),
                "is_idn": float(parsed.is_idn),
                "shortener": float(bool(parsed.shortener)),
                "has_credentials": float(parsed.has_credentials),
                "non_standard_port": float(parsed.non_standard_port),
                "url_length": float(parsed.url_length),
                "subdomain_count": float(parsed.subdomain_count),
                "path_depth": float(parsed.path_depth),
            }
        )
    return pd.DataFrame(records, columns=URL_FEATURE_NAMES)


def binary_metrics(y_true, probs, threshold: float) -> dict:
    y_pred = [int(p >= threshold) for p in probs]
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "threshold": threshold,
        "accuracy": (tp + tn) / len(y_true),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "roc_auc": float(roc_auc_score(y_true, probs)),
        "pr_auc": float(average_precision_score(y_true, probs)),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=Path("data/processed/qwen_url"))
    parser.add_argument("--max-fpr", type=float, default=0.01)
    parser.add_argument("--out", type=Path, default=Path("llm/url_classifier/artifacts/baseline_metrics.json"))
    args = parser.parse_args()

    train = read_split(args.dir / "train.jsonl")
    val = read_split(args.dir / "val.jsonl")
    test = read_split(args.dir / "test.jsonl")

    X_train, X_val, X_test = features(train), features(val), features(test)
    y_train, y_val, y_test = train["label"].astype(int), val["label"].astype(int), test["label"].astype(int)

    model = make_pipeline(
        StandardScaler(),
        LogisticRegression(max_iter=2000, class_weight="balanced", solver="lbfgs", random_state=42),
    )
    model.fit(X_train, y_train)
    val_probs = model.predict_proba(X_val)[:, 1]
    test_probs = model.predict_proba(X_test)[:, 1]
    tuned = select_threshold_for_max_fpr(y_val, val_probs, args.max_fpr)

    result = {
        "model": "StandardScaler + class-weighted LogisticRegression",
        "feature_names": URL_FEATURE_NAMES,
        "train_samples": len(train),
        "val_samples": len(val),
        "test_samples": len(test),
        "test_at_0.5": binary_metrics(y_test.tolist(), test_probs.tolist(), 0.5),
        "test_at_val_fpr_threshold": binary_metrics(y_test.tolist(), test_probs.tolist(), tuned),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
