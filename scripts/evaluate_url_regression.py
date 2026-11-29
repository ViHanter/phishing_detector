"""Evaluate URL v2 on the committed popular-domain regression set.

The regression set is deliberately small (100-500 URLs) and uses only Tranco
ranks reserved out of hard-negative training. It measures false alerts after
the structural gate and static-KB cap, and also reports the raw model FP rate
for visibility. URL v2 never emits a final phishing verdict.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from ml.model_registry import load_url_v2_model, predict_url_features
from ml.save_model import save_json_artifact

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SET = ROOT / "tests" / "data" / "popular_urls_regression.jsonl"
ARTIFACT = "url_v2_regression_metrics.json"


def read_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def evaluate(
    dataset: str | Path = DEFAULT_SET,
    max_fp_rate: float = 0.05,
    write_artifact: bool = True,
) -> dict:
    rows = read_jsonl(Path(dataset))
    if not 100 <= len(rows) <= 500:
        raise ValueError(f"Regression set must contain 100-500 URLs, got {len(rows)}")

    # The trainer saves fresh artifacts just before calling this function.
    load_url_v2_model.cache_clear()
    details = []
    for row in rows:
        ml = predict_url_features({"raw": row["url"]})
        if ml is None:
            raise RuntimeError("URL v2 model is not available")
        raw_probability = (
            ml.get("raw_probability")
            if ml.get("raw_probability") is not None
            else ml.get("probability")
        )
        threshold = float(ml.get("threshold_suspicious", 1.0))
        details.append({
            "url": row["url"],
            "domain": row.get("domain", ""),
            "variant": row.get("variant", ""),
            "verdict": ml.get("verdict"),
            "probability": ml.get("probability"),
            "raw_probability": raw_probability,
            "structural_risk": ml.get("structural_risk"),
            "gate_reason": ml.get("gate_reason"),
            "trusted_host_source": ml.get("trusted_host_source"),
            "alert": ml.get("verdict") in {"suspicious", "phishing"},
            "raw_alert": float(raw_probability or 0.0) >= threshold,
        })

    fp = sum(item["alert"] for item in details)
    raw_fp = sum(item["raw_alert"] for item in details)
    fpr = fp / len(details)
    raw_fpr = raw_fp / len(details)
    result = {
        "dataset": str(Path(dataset).relative_to(ROOT)) if Path(dataset).is_absolute() else str(dataset),
        "samples": len(details),
        "unique_domains": len({item["domain"] for item in details}),
        "target_max_fp_rate": max_fp_rate,
        "fp_after_gate_and_cap": fp,
        "fpr_after_gate_and_cap": round(fpr, 6),
        "raw_model_fp": raw_fp,
        "raw_model_fpr": round(raw_fpr, 6),
        "gated_samples": sum(item["gate_reason"] == "no_structural_risk" for item in details),
        "capped_samples": sum(
            item["raw_probability"] is not None
            and item["probability"] is not None
            and item["probability"] < item["raw_probability"]
            for item in details
        ),
        "verdict_counts": dict(Counter(item["verdict"] for item in details)),
        "variant_counts": dict(Counter(item["variant"] for item in details)),
        "pass": fpr <= max_fp_rate,
        "false_positive_examples": [item["url"] for item in details if item["alert"]][:10],
    }

    if write_artifact:
        save_json_artifact(result, ARTIFACT)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_SET)
    parser.add_argument("--max-fp-rate", type=float, default=0.05)
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()

    result = evaluate(args.dataset, args.max_fp_rate, write_artifact=not args.no_write)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if not result["pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
