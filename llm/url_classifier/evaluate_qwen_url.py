"""Evaluate the Qwen3.5-4B URL classifier on a held-out JSONL split.

Reports the decision at p=0.5 (argmax of the two label tokens) and, when a
validation split is given, the decision at a threshold chosen on validation for
a target false-positive rate - the same protocol used by the baseline.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from core.config import QWEN_ADAPTER_PATH, URL_CLASSIFIER_ARTIFACTS_DIR
from llm.url_classifier.runtime import DEFAULT_MODEL, UrlClassifier

LABEL_NAMES = {0: "safe", 1: "phishing"}


def read_split(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def binary_metrics(y_true: list[int], probs: list[float], threshold: float) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score

    y_pred = [int(p >= threshold) for p in probs]
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "threshold": float(threshold),
        "n": len(y_true),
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
    parser.add_argument("--test", type=Path, default=Path("data/processed/qwen_url/test.jsonl"))
    parser.add_argument("--val", type=Path, default=Path("data/processed/qwen_url/val.jsonl"))
    parser.add_argument("--base", default=DEFAULT_MODEL)
    parser.add_argument("--adapter", type=Path, default=Path(QWEN_ADAPTER_PATH))
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(URL_CLASSIFIER_ARTIFACTS_DIR) / "qwen_test_metrics.json",
    )
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--max-fpr", type=float, default=0.01)
    parser.add_argument("--no-4bit", action="store_true")
    args = parser.parse_args()

    test_rows = read_split(args.test)
    if args.limit > 0:
        test_rows = test_rows[: args.limit]

    clf = UrlClassifier(args.base, args.adapter, load_4bit=not args.no_4bit)
    test_pred = clf.predict([r["url"] for r in test_rows], batch_size=args.batch_size)
    y_test = [int(r["label"]) for r in test_rows]
    p_test = [float(p["prob_phishing"]) for p in test_pred]

    result: dict = {
        "adapter": str(args.adapter),
        "test_file": str(args.test),
        "split_strategy": "registrable-domain-grouped; no domain appears in train/val/test",
        "test_at_0.5": binary_metrics(y_test, p_test, 0.5),
    }

    if args.val and args.val.exists():
        from ml.calibration import select_threshold_for_max_fpr

        val_rows = read_split(args.val)
        val_pred = clf.predict([r["url"] for r in val_rows], batch_size=args.batch_size)
        y_val = [int(r["label"]) for r in val_rows]
        p_val = [float(p["prob_phishing"]) for p in val_pred]
        tuned = select_threshold_for_max_fpr(np.asarray(y_val), np.asarray(p_val), args.max_fpr)
        result["validation_target_fpr"] = args.max_fpr
        result["test_at_val_fpr_threshold"] = binary_metrics(y_test, p_test, tuned)

    result["errors_sample"] = [
        {
            "url": p["url"],
            "truth": LABEL_NAMES[int(r["label"])],
            "pred": p["verdict"],
            "prob_phishing": p["prob_phishing"],
        }
        for r, p in zip(test_rows, test_pred)
        if int(r["label"]) != int(p["label"])
    ][:30]

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "errors_sample"}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
