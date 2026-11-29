"""Evaluate one adapter on the base, augmented and unseen-OOD splits in one load."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from core.config import QWEN_ADAPTER_PATH, URL_CLASSIFIER_ARTIFACTS_DIR
from llm.url_classifier.evaluate_qwen_url import binary_metrics, read_split
from llm.url_classifier.runtime import DEFAULT_MODEL, UrlClassifier

DEFAULT_BASE = Path("data/processed/qwen_url")
DEFAULT_OOD = Path("data/processed/qwen_url_ood")
DEFAULT_OUT = Path(URL_CLASSIFIER_ARTIFACTS_DIR)

SPLITS = {
    "qwen_test_metrics": (DEFAULT_BASE / "test.jsonl", DEFAULT_BASE / "val.jsonl"),
    "qwen_ood_test_metrics": (DEFAULT_OOD / "test.jsonl", DEFAULT_OOD / "val.jsonl"),
    "qwen_ood_probe_metrics": (DEFAULT_OOD / "probe.jsonl", DEFAULT_OOD / "val.jsonl"),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=DEFAULT_MODEL)
    parser.add_argument(
        "--adapter",
        type=Path,
        default=Path(QWEN_ADAPTER_PATH),
    )
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--no-4bit", action="store_true")
    args = parser.parse_args()

    clf = UrlClassifier(args.base, args.adapter, load_4bit=not args.no_4bit)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    for name, (test_path, val_path) in SPLITS.items():
        rows = read_split(test_path)
        preds = clf.predict([row["url"] for row in rows], batch_size=args.batch_size)
        y_true = [int(row["label"]) for row in rows]
        probs = [float(pred["prob_phishing"]) for pred in preds]
        result = {
            "adapter": str(args.adapter),
            "test_file": str(test_path),
            "validation_file": str(val_path),
            "test_at_0.5": binary_metrics(y_true, probs, 0.5),
            "errors_sample": [
                {
                    "url": pred["url"],
                    "truth": "safe" if row["label"] == 0 else "phishing",
                    "pred": pred["verdict"],
                    "prob_phishing": pred["prob_phishing"],
                }
                for row, pred in zip(rows, preds)
                if int(row["label"]) != int(pred["label"])
            ][:30],
        }
        out = args.out_dir / f"{name}.json"
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"{name}: {json.dumps(result['test_at_0.5'])}", flush=True)
        print(f"saved {out}", flush=True)


if __name__ == "__main__":
    main()
