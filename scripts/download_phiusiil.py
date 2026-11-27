"""Download PhiUSIIL from UCI and derive URL-only runtime features.

UCI labels: 0=phishing, 1=legitimate. Project labels: 1=phishing, 0=legitimate.
No page is fetched: all features are extracted from the URL string only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import asdict
from pathlib import Path

import pandas as pd
from ucimlrepo import fetch_ucirepo

from parsers.url_parser import parse_url
from ml.dataset import URL_FEATURE_NAMES

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "data" / "processed" / "phiusiil_url_features.csv"


def make_feature_row(url: str) -> dict[str, float]:
    parsed = parse_url(str(url))
    return {
        "is_ip_host": float(parsed.is_ip_host),
        "is_idn": float(parsed.is_idn),
        "shortener": float(bool(parsed.shortener)),
        "has_credentials": float(parsed.has_credentials),
        "non_standard_port": float(parsed.non_standard_port),
        "url_length": float(parsed.url_length),
        "subdomain_count": float(parsed.subdomain_count),
        "path_depth": float(parsed.path_depth),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--limit", type=int, default=0, help="Optional small sample for a smoke test")
    args = parser.parse_args()

    print("Downloading UCI dataset 967 (PhiUSIIL)...")
    dataset = fetch_ucirepo(id=967)
    source = dataset.data.features
    targets = dataset.data.targets
    if "URL" not in source.columns:
        raise ValueError(f"UCI response has no URL column: {list(source.columns)}")
    label_column = "label" if "label" in targets.columns else targets.columns[0]
    frame = pd.DataFrame({"url": source["URL"], "uci_label": targets[label_column]})
    frame["url"] = frame["url"].astype(str).str.strip()
    frame = frame[(frame.url != "") & frame.uci_label.isin([0, 1])]
    frame = frame.drop_duplicates(subset="url", keep="first")
    if args.limit < 0:
        raise ValueError("--limit не может быть отрицательным")
    if args.limit > 0:
        frame = frame.head(args.limit)

    rows = [make_feature_row(url) for url in frame.url]
    features = pd.DataFrame(rows, columns=URL_FEATURE_NAMES)
    # PhiUSIIL: 0=phishing, 1=legitimate. Our convention: 1=phishing.
    features["label"] = (1 - frame.uci_label.astype(int)).to_numpy()
    features.insert(0, "url", frame.url.to_numpy())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    features.to_csv(args.output, index=False)

    digest = hashlib.sha256(args.output.read_bytes()).hexdigest()
    metadata = {
        "dataset": "PhiUSIIL Phishing URL (Website)",
        "uci_id": 967,
        "source": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        "authors": ["Arvind Prasad", "Shalini Chandra"],
        "citation": "Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website). UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545",
        "license": "CC BY 4.0",
        "uci_label_mapping": {"0": "phishing", "1": "legitimate"},
        "project_label_mapping": {"0": "legitimate", "1": "phishing"},
        "rows": len(features),
        "class_counts": {str(k): int(v) for k, v in features.label.value_counts().sort_index().items()},
        "feature_names": URL_FEATURE_NAMES,
        "feature_source": "URL string only, recomputed using this project's runtime parser; webpage-derived UCI columns are not used",
        "csv_sha256": digest,
    }
    metadata_path = args.output.with_suffix(".metadata.json")
    metadata_path.write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Saved {len(features):,} rows to {args.output}")
    print(f"Class counts (0=benign, 1=phishing): {metadata['class_counts']}")
    print(f"SHA-256: {digest}")
    print(f"Metadata: {metadata_path}")


if __name__ == "__main__":
    main()
