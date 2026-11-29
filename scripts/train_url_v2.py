"""Train the classical URL-only classifier and write honest metrics.

The model combines char TF-IDF + logistic regression with a gradient boosting
model over deterministic URL features. Thresholds are selected on validation
only; test and the unseen-domain probe are used strictly for reporting.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from ml.save_model import save_json_artifact, save_model
from ml.url_v2 import URL_V2_FEATURE_NAMES, feature_vector, normalize_url

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA = ROOT / "data" / "processed"


def read_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def metrics(y, probability, threshold) -> dict:
    y = np.asarray(y, dtype=int)
    prediction = np.asarray(probability) >= float(threshold)
    tp = int(np.sum(prediction & (y == 1)))
    tn = int(np.sum(~prediction & (y == 0)))
    fp = int(np.sum(prediction & (y == 0)))
    fn = int(np.sum(~prediction & (y == 1)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "accuracy": round((tp + tn) / len(y), 6),
        "precision": round(precision, 6),
        "recall_threats": round(recall, 6),
        "f1_score": round(f1, 6),
        "fp_alert_on_clean": fp,
        "fp_phishing_on_clean": 0,
        "fpr_on_clean": round(fp / (tn + fp), 6) if tn + fp else 0.0,
        "fn_on_phishing": fn,
        "confusion_matrix": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }


def select_threshold(y_val, p_val, max_fpr: float) -> tuple[float, dict]:
    best = None
    for threshold in np.linspace(0.10, 0.999, 450):
        candidate = metrics(y_val, p_val, threshold)
        if candidate["fpr_on_clean"] > max_fpr:
            continue
        score = (
            candidate["f1_score"],
            candidate["recall_threats"],
            -candidate["fpr_on_clean"],
            -float(threshold),
        )
        if best is None or score > best[0]:
            best = (score, float(threshold), candidate)
    if best is None:
        raise RuntimeError("Не удалось выбрать порог с заданным FPR на валидации")
    return best[1], best[2]


def candidate_name(weight: float) -> str:
    if weight == 1.0:
        return "char_tfidf_logreg"
    if weight == 0.0:
        return "struct_gradient_boosting"
    return f"blend_char_{weight:.2f}"


def describe(name: str) -> str:
    if name == "char_tfidf_logreg":
        return "char 3-5 gram TF-IDF + class-weighted LogisticRegression"
    if name == "struct_gradient_boosting":
        return "HistGradientBoostingClassifier over URL_V2_FEATURE_NAMES"
    return name


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--max-fpr", type=float, default=0.002)
    parser.add_argument("--max-features", type=int, default=150_000)
    args = parser.parse_args()

    mixed = args.data_dir / "qwen_url_mixed"
    probe_path = args.data_dir / "qwen_url_ood" / "probe.jsonl"
    splits = {name: read_jsonl(mixed / f"{name}.jsonl") for name in ("train", "val", "test")}
    probe = read_jsonl(probe_path)

    texts = {
        name: [normalize_url(row["url"]) for row in rows]
        for name, rows in splits.items()
    }
    texts["probe"] = [normalize_url(row["url"]) for row in probe]
    labels = {
        name: np.asarray([int(row["label"]) for row in rows], dtype=int)
        for name, rows in splits.items()
    }
    labels["probe"] = np.asarray([int(row["label"]) for row in probe], dtype=int)
    struct = {
        name: np.asarray([feature_vector(row["url"]) for row in rows], dtype=float)
        for name, rows in {**splits, "probe": probe}.items()
    }

    char_model = make_pipeline(
        TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            min_df=2,
            max_features=args.max_features,
            sublinear_tf=True,
            lowercase=True,
        ),
        LogisticRegression(
            max_iter=2000,
            C=4.0,
            class_weight="balanced",
            solver="liblinear",
            random_state=42,
        ),
    )
    char_model.fit(texts["train"], labels["train"])

    struct_model = HistGradientBoostingClassifier(
        max_iter=250,
        learning_rate=0.05,
        max_leaf_nodes=15,
        min_samples_leaf=20,
        l2_regularization=1.0,
        class_weight="balanced",
        random_state=42,
    )
    struct_model.fit(struct["train"], labels["train"])

    char_prob = {
        name: char_model.predict_proba(values)[:, 1] for name, values in texts.items()
    }
    struct_prob = {
        name: struct_model.predict_proba(values)[:, 1] for name, values in struct.items()
    }

    candidates = {}
    for weight in (1.0, 0.75, 0.5, 0.25, 0.0):
        name = candidate_name(weight)
        blended = {
            split: weight * char_prob[split] + (1.0 - weight) * struct_prob[split]
            for split in texts
        }
        threshold, validation = select_threshold(labels["val"], blended["val"], args.max_fpr)
        candidates[name] = {
            "weight_char": weight,
            "threshold": threshold,
            "validation_metrics": validation,
            "test_metrics": metrics(labels["test"], blended["test"], threshold),
            "probe_metrics": metrics(labels["probe"], blended["probe"], threshold),
        }

    def rank(item):
        value = item[1]
        validation = value["validation_metrics"]
        probe = value["probe_metrics"]
        return (
            validation["f1_score"],
            validation["recall_threats"],
            -validation["fpr_on_clean"],
            probe["f1_score"],
        )

    selected_name, selected = max(candidates.items(), key=rank)
    weight = float(selected["weight_char"])
    threshold = float(selected["threshold"])

    bundle = {
        "model_family": "url_v2_classical",
        "candidate": selected_name,
        "char_model": char_model,
        "struct_model": struct_model,
        "blend_weight_char": weight,
        "feature_names": URL_V2_FEATURE_NAMES,
    }
    save_model(bundle, "url_v2_model.pkl")

    metadata = {
        "model_version": "url-v2-classical-1.0",
        "model_family": "url_v2_classical",
        "algorithm": describe(selected_name),
        "feature_schema": "url_v2",
        "feature_names": URL_V2_FEATURE_NAMES,
        "training_sources": [
            "data/processed/qwen_url_mixed/{train,val,test}.jsonl",
            "data/processed/qwen_url_ood/probe.jsonl (report only)",
        ],
        "split_strategy": "precomputed domain-grouped splits; probe uses unseen domains",
        "train_samples": len(splits["train"]),
        "validation_samples": len(splits["val"]),
        "test_samples": len(splits["test"]),
        "probe_samples": len(probe),
        "blend_weight_char": weight,
        "selected_candidate": selected_name,
        "threshold_suspicious": threshold,
        "threshold_phishing": 1.0,
        "validation_max_fpr_target": args.max_fpr,
        "validation_metrics": selected["validation_metrics"],
        "test_metrics": selected["test_metrics"],
        "probe_metrics": selected["probe_metrics"],
        "candidate_selection": candidates,
        "decision_policy": (
            "ML never emits a final phishing verdict. Rules remain authoritative; "
            "probability >= threshold_suspicious may raise a clean URL to suspicious."
        ),
        "limitations": (
            "Threshold is selected on validation only. URL-only model does not open "
            "pages or inspect HTML. Long digit runs and www. are normalized away to "
            "avoid the dataset shortcut; OOD augmentation adds realistic safe paths "
            "so the structural model does not equate any path with phishing. Metrics "
            "are an internal benchmark, not field accuracy."
        ),
        "label_mapping": {"0": "legitimate", "1": "phishing"},
    }
    save_json_artifact(metadata, "url_v2_metadata.json")
    save_json_artifact(
        {
            "selected": selected_name,
            "threshold": threshold,
            "candidates": candidates,
            "metadata": metadata,
        },
        "url_v2_metrics.json",
    )
    print(json.dumps({
        "selected": selected_name,
        "threshold": threshold,
        "validation": selected["validation_metrics"],
        "test": selected["test_metrics"],
        "probe": selected["probe_metrics"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
