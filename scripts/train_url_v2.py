"""Train the classical URL-only classifier with domain-grouped cross-validation.

The model combines char TF-IDF + logistic regression with a gradient boosting
model over deterministic URL features. Train and validation are rebuilt with
GroupKFold so no registrable domain appears in both sides of a fold. Thresholds
and candidate selection use only out-of-fold predictions; test and the unseen
domain probe are reported strictly after selection.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline

from ml.save_model import save_json_artifact, save_model
from ml.url_v2 import URL_V2_FEATURE_NAMES, feature_vector, normalize_char_input
from scripts.evaluate_url_regression import evaluate as evaluate_url_regression
from scripts.url_hard_negatives import REGRESSION_DOMAIN_RESERVE, build_hard_negatives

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
    for threshold in np.linspace(0.05, 0.999, 950):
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
        raise RuntimeError("Не удалось выбрать порог с заданным FPR")
    return best[1], best[2]


def candidate_name(weight: float) -> str:
    if weight == 0.0:
        return "struct_gradient_boosting"
    if weight == 1.0:
        return "char_tfidf_logreg"
    return f"blend_char_{weight:.2f}"


def describe(name: str, char_view: str) -> str:
    if name == "char_tfidf_logreg":
        return f"char 3-5 gram TF-IDF + LogisticRegression ({char_view} view)"
    if name == "struct_gradient_boosting":
        return "HistGradientBoostingClassifier over URL_V2_FEATURE_NAMES"
    return f"blend of char {char_view} TF-IDF and structural gradient boosting"


def make_char_model(char_c: float, max_features: int):
    return make_pipeline(
        TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            min_df=2,
            max_features=max_features,
            sublinear_tf=True,
            lowercase=True,
        ),
        LogisticRegression(
            max_iter=2000,
            C=char_c,
            class_weight="balanced",
            solver="liblinear",
            random_state=42,
        ),
    )


def make_struct_model():
    return HistGradientBoostingClassifier(
        max_iter=250,
        learning_rate=0.05,
        max_leaf_nodes=15,
        min_samples_leaf=20,
        l2_regularization=1.0,
        class_weight="balanced",
        random_state=42,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--max-fpr", type=float, default=0.006)
    parser.add_argument("--max-features", type=int, default=150_000)
    parser.add_argument("--cv-folds", type=int, default=5)
    parser.add_argument("--char-view", choices=("host_path", "path_query"), default="path_query")
    parser.add_argument("--char-c", type=float, default=4.0)
    parser.add_argument(
        "--min-char-weight",
        type=float,
        default=0.10,
        help="Keep at least this much char signal: structural-only drifts on unseen paths.",
    )
    parser.add_argument(
        "--hard-negative-domains",
        type=int,
        default=500,
        help="Number of popular domains used to generate benign hard negatives.",
    )
    parser.add_argument(
        "--hard-negative-start-rank",
        type=int,
        default=REGRESSION_DOMAIN_RESERVE + 1,
        help="Skip this many top ranks so the regression benchmark stays unseen.",
    )
    args = parser.parse_args()

    mixed = args.data_dir / "qwen_url_mixed"
    probe_path = args.data_dir / "qwen_url_ood" / "probe.jsonl"
    splits = {name: read_jsonl(mixed / f"{name}.jsonl") for name in ("train", "val", "test")}
    probe = read_jsonl(probe_path)

    # Cross-validation replaces the old single hold-out: train + val are pooled
    # and re-split by registrable domain, so no domain crosses a fold boundary.
    hard_negatives = build_hard_negatives(
        max_domains=args.hard_negative_domains,
        start_rank=args.hard_negative_start_rank,
    )
    cv_rows = splits["train"] + splits["val"] + hard_negatives
    y_cv = np.asarray([int(row["label"]) for row in cv_rows], dtype=int)
    groups = np.asarray([str(row.get("domain") or "").strip() or "unknown" for row in cv_rows])
    cv_texts = [normalize_char_input(row["url"], args.char_view) for row in cv_rows]
    cv_struct = np.asarray([feature_vector(row["url"]) for row in cv_rows], dtype=float)

    folds = list(GroupKFold(n_splits=args.cv_folds).split(cv_struct, y_cv, groups))
    char_oof = np.zeros(len(cv_rows), dtype=float)
    struct_oof = np.zeros(len(cv_rows), dtype=float)
    for train_idx, val_idx in folds:
        if set(groups[train_idx]) & set(groups[val_idx]):
            raise RuntimeError("GroupKFold domains overlap between train and validation")
        if len(set(y_cv[train_idx])) < 2 or len(set(y_cv[val_idx])) < 2:
            raise RuntimeError("A CV fold has only one class")

        char_model = make_char_model(args.char_c, args.max_features)
        char_model.fit([cv_texts[i] for i in train_idx], y_cv[train_idx])
        char_oof[val_idx] = char_model.predict_proba([cv_texts[i] for i in val_idx])[:, 1]

        struct_model = make_struct_model()
        struct_model.fit(cv_struct[train_idx], y_cv[train_idx])
        struct_oof[val_idx] = struct_model.predict_proba(cv_struct[val_idx])[:, 1]

    candidates = {}
    for weight in (0.0, 0.10, 0.15, 0.25, 0.5, 1.0):
        name = candidate_name(weight)
        oof = weight * char_oof + (1.0 - weight) * struct_oof
        threshold, cv_metrics = select_threshold(y_cv, oof, args.max_fpr)
        candidates[name] = {
            "weight_char": weight,
            "threshold": threshold,
            "cv_metrics": cv_metrics,
        }

    # Prefer the smallest char weight within 0.005 F1 of the best CV candidate,
    # but keep a nonzero char signal: structural-only overfits the path shapes
    # of this dataset and drifts on unseen content URLs.
    best_f1 = max(item["cv_metrics"]["f1_score"] for item in candidates.values())
    practical = [
        (name, item) for name, item in candidates.items()
        if item["cv_metrics"]["f1_score"] >= best_f1 - 0.005
        and item["weight_char"] >= args.min_char_weight
    ]
    selected_name, selected = min(
        practical, key=lambda item: (item[1]["weight_char"], -item[1]["cv_metrics"]["f1_score"])
    )
    weight = float(selected["weight_char"])
    threshold = float(selected["threshold"])

    # Final model is fit on all CV rows; test and probe stay untouched.
    char_final = make_char_model(args.char_c, args.max_features)
    char_final.fit(cv_texts, y_cv)
    struct_final = make_struct_model()
    struct_final.fit(cv_struct, y_cv)

    def final_probability(rows: list[dict]) -> np.ndarray:
        texts = [normalize_char_input(row["url"], args.char_view) for row in rows]
        matrix = np.asarray([feature_vector(row["url"]) for row in rows], dtype=float)
        return weight * char_final.predict_proba(texts)[:, 1] + (1.0 - weight) * struct_final.predict_proba(matrix)[:, 1]

    test_probability = final_probability(splits["test"])
    probe_probability = final_probability(probe)
    y_test = np.asarray([int(row["label"]) for row in splits["test"]], dtype=int)
    y_probe = np.asarray([int(row["label"]) for row in probe], dtype=int)
    test_metrics = metrics(y_test, test_probability, threshold)
    probe_metrics = metrics(y_probe, probe_probability, threshold)

    bundle = {
        "model_family": "url_v2_classical",
        "candidate": selected_name,
        "char_model": char_final,
        "struct_model": struct_final,
        "blend_weight_char": weight,
        "char_view": args.char_view,
        "char_c": args.char_c,
        "feature_names": URL_V2_FEATURE_NAMES,
    }
    save_model(bundle, "url_v2_model.pkl")

    metadata = {
        "model_version": "url-v2-classical-1.0",
        "model_family": "url_v2_classical",
        "algorithm": describe(selected_name, args.char_view),
        "feature_schema": "url_v2",
        "feature_names": URL_V2_FEATURE_NAMES,
        "training_sources": [
            "data/processed/qwen_url_mixed/{train,val} pooled for GroupKFold CV",
            f"Tranco/Majestic hard negatives: {args.hard_negative_domains} popular domains "
            f"from rank {args.hard_negative_start_rank} with apex/www, /login, /verify, "
            "/channels/123 and numeric paths",
            "data/processed/qwen_url_mixed/test.jsonl (report only)",
            "data/processed/qwen_url_ood/probe.jsonl (report only)",
        ],
        "split_strategy": "GroupKFold by registrable domain; zero train/validation domain overlap",
        "train_samples": len(splits["train"]),
        "validation_samples": len(splits["val"]),
        "hard_negative_samples": len(hard_negatives),
        "hard_negative_domains": args.hard_negative_domains,
        "regression_domain_reserve": args.hard_negative_start_rank - 1,
        "cv_samples": len(cv_rows),
        "cv_folds": args.cv_folds,
        "cv_groups": int(len(set(groups))),
        "test_samples": len(splits["test"]),
        "probe_samples": len(probe),
        "blend_weight_char": weight,
        "char_view": args.char_view,
        "char_c": args.char_c,
        "selected_candidate": selected_name,
        "selection_rule": (
            f"smallest char weight >= {args.min_char_weight} within 0.005 CV F1 of the best candidate"
        ),
        "threshold_suspicious": threshold,
        "threshold_phishing": 1.0,
        "validation_max_fpr_target": args.max_fpr,
        "cv_metrics": selected["cv_metrics"],
        "validation_metrics": selected["cv_metrics"],  # alias for older readers
        "test_metrics": test_metrics,
        "probe_metrics": probe_metrics,
        "candidate_selection": candidates,
        "decision_policy": (
            "ML never emits a final phishing verdict. Rules remain authoritative; "
            "probability >= threshold_suspicious may raise a clean URL to suspicious "
            "only when at least one structural risk feature is present. Brand and "
            "Tranco/Majestic apex/www hosts additionally cap the probability."
        ),
        "limitations": (
            "Threshold is selected on domain-grouped out-of-fold predictions only. "
            "URL-only model does not open pages or inspect HTML. Path/query char view "
            "and path-only entropy reduce domain-name shortcuts; OOD augmentation "
            "and Tranco hard negatives add realistic safe paths. Metrics are internal "
            "benchmarks, not field accuracy."
        ),
        "label_mapping": {"0": "legitimate", "1": "phishing"},
    }
    # Save once so the regression evaluator loads the freshly trained model, then
    # enrich the committed metadata/metrics with the measured popular-domain FP.
    save_json_artifact(metadata, "url_v2_metadata.json")
    regression_metrics = evaluate_url_regression()
    metadata["regression_metrics"] = regression_metrics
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
        "char_view": args.char_view,
        "weight_char": weight,
        "threshold": threshold,
        "cv": selected["cv_metrics"],
        "test": test_metrics,
        "probe": probe_metrics,
        "regression": {
            "fpr_after_gate_and_cap": regression_metrics["fpr_after_gate_and_cap"],
            "raw_model_fpr": regression_metrics["raw_model_fpr"],
            "pass": regression_metrics["pass"],
        },
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
