"""Train and evaluate the URL-only classifier with domain-grouped splits."""
import argparse
import json
from pathlib import Path

from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import classification_report
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
import tldextract

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=[])

from ml.dataset import load_feature_csv, URL_FEATURE_NAMES
from ml.calibration import select_threshold_for_max_fpr
from ml.evaluate import evaluate_binary
from ml.save_model import save_model, save_json_artifact


def registered_domain(url: str) -> str:
    ext = _TLD_EXTRACTOR(str(url))
    return ext.top_domain_under_public_suffix or ext.domain or str(url)


def grouped_splits(frame, groups, seed=42):
    """Create approximately 70/15/15 splits without sharing registrable domains."""
    first = GroupShuffleSplit(n_splits=30, test_size=0.30, random_state=seed)
    for train_idx, hold_idx in first.split(frame, groups=groups):
        hold_groups = groups.iloc[hold_idx]
        second = GroupShuffleSplit(n_splits=30, test_size=0.50, random_state=seed + 1)
        for val_rel, test_rel in second.split(frame.iloc[hold_idx], groups=hold_groups):
            val_idx, test_idx = hold_idx[val_rel], hold_idx[test_rel]
            parts = [frame.iloc[train_idx], frame.iloc[val_idx], frame.iloc[test_idx]]
            if all(set(part.label.unique()) == {0, 1} for part in parts):
                return train_idx, val_idx, test_idx
    raise ValueError("Не удалось получить train/validation/test с обоими классами при group split. Используйте больший датасет.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv")
    parser.add_argument("--label", default="label")
    parser.add_argument("--max-fpr", type=float, default=0.01)
    args = parser.parse_args()

    import pandas as pd
    raw = pd.read_csv(args.csv)
    if not 0.0 <= args.max_fpr <= 1.0:
        raise ValueError("--max-fpr должен быть в диапазоне от 0 до 1")
    X, y = load_feature_csv(args.csv, args.label)
    frame = X.copy()
    frame["label"] = y.to_numpy()
    if "url" in raw.columns:
        urls = raw.loc[frame.index, "url"].astype(str)
    elif "URL" in raw.columns:
        urls = raw.loc[frame.index, "URL"].astype(str)
    else:
        raise ValueError("CSV должен содержать колонку url или URL для группировки по домену")
    groups = urls.map(registered_domain)
    train_idx, val_idx, test_idx = grouped_splits(frame, groups)

    X_train, y_train = X.iloc[train_idx], y.iloc[train_idx]
    X_val, y_val = X.iloc[val_idx], y.iloc[val_idx]
    X_test, y_test = X.iloc[test_idx], y.iloc[test_idx]
    model = make_pipeline(
        StandardScaler(),
        LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            solver="lbfgs",
            random_state=42,
        ),
    )
    model.fit(X_train, y_train)
    threshold = select_threshold_for_max_fpr(y_val, model.predict_proba(X_val)[:, 1], args.max_fpr)
    probabilities = model.predict_proba(X_test)[:, 1]
    metrics = evaluate_binary(y_test, probabilities, threshold)
    report = classification_report(y_test, probabilities >= threshold, output_dict=True, zero_division=0)

    save_model(model, "url_model_real.pkl")
    save_json_artifact({
        "model_version": "url-real-v2",
        "model_type": "StandardScaler + class-weighted LogisticRegression",
        "training_source": str(Path(args.csv).name),
        "feature_names": URL_FEATURE_NAMES,
        "split_strategy": "registrable-domain-grouped 70/15/15; domains do not cross splits",
        "train_samples": len(train_idx), "validation_samples": len(val_idx), "test_samples": len(test_idx),
        "train_domains": int(groups.iloc[train_idx].nunique()),
        "validation_domains": int(groups.iloc[val_idx].nunique()),
        "test_domains": int(groups.iloc[test_idx].nunique()),
        "threshold_phishing": float(threshold),
        "validation_max_fpr_target": args.max_fpr,
        "test_metrics": metrics,
        "classification_report": report,
        "label_mapping": {"0": "legitimate", "1": "phishing"},
        "limitations": "Threshold is selected on validation only. Validation FPR target is not a guarantee on test or future traffic. URL-only model does not inspect page content.",
    }, "url_model_real_metadata.json")
    print(json.dumps({"threshold": threshold, "metrics": metrics, "classification_report": report}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
