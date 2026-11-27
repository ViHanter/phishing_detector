"""Build domain-grouped train/val/test splits from the PhiUSIIL dataset.

Input is the raw UCI CSV (``PhiUSIIL_Phishing_URL_Dataset.csv``) with the
``URL`` and ``label`` columns. UCI labels are 0=phishing / 1=legitimate; this
project uses 0=legitimate / 1=phishing, so labels are inverted here.

Splits are grouped by registrable domain, so a domain never appears in more
than one split. This is the honest evaluation protocol: the classifier cannot
memorise "this exact host was phishing in training".

Output (under ``--out-dir``):
  train.jsonl, val.jsonl, test.jsonl   one {"url", "label", "domain"} per line
  stats.json                           counts, class balance, domain counts
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd
import tldextract

# Offline suffix list: never touches the network during data prep.
_TLD = tldextract.TLDExtract(suffix_list_urls=())

DEFAULT_CSV = Path("data") / "raw" / "PhiUSIIL_Phishing_URL_Dataset.csv"
DEFAULT_OUT = Path("data") / "processed" / "qwen_url"


def registrable_domain(url: str) -> str:
    ext = _TLD(str(url))
    return (ext.top_domain_under_public_suffix or ext.domain or str(url)).lower()


def load_raw(csv_path: Path) -> pd.DataFrame:
    frame = pd.read_csv(csv_path, encoding="utf-8", on_bad_lines="skip", low_memory=False)
    if "URL" not in frame.columns:
        raise ValueError(f"CSV has no URL column: {list(frame.columns)[:10]}")
    if "label" not in frame.columns:
        raise ValueError(f"CSV has no label column: {list(frame.columns)[:10]}")

    frame = pd.DataFrame(
        {
            "url": frame["URL"].astype(str).str.strip(),
            "label": pd.to_numeric(frame["label"], errors="coerce"),
        }
    )
    frame = frame[frame["url"].ne("") & frame["label"].isin([0, 1])].copy()
    # UCI 0=phishing, 1=legitimate -> project 1=phishing, 0=legitimate.
    frame["label"] = (1 - frame["label"].astype(int)).astype(int)
    frame = frame.drop_duplicates(subset="url", keep="first").reset_index(drop=True)
    frame["domain"] = frame["url"].map(registrable_domain)
    return frame


def grouped_split(frame: pd.DataFrame, seed: int) -> tuple[pd.Index, pd.Index, pd.Index]:
    """70/15/15 split where registrable domains never cross split boundaries."""
    from sklearn.model_selection import GroupShuffleSplit

    groups = frame["domain"]
    first = GroupShuffleSplit(n_splits=50, test_size=0.30, random_state=seed)
    for train_idx, hold_idx in first.split(frame, groups=groups):
        hold_groups = groups.iloc[hold_idx]
        second = GroupShuffleSplit(n_splits=50, test_size=0.50, random_state=seed + 1)
        for val_rel, test_rel in second.split(frame.iloc[hold_idx], groups=hold_groups):
            val_idx, test_idx = hold_idx[val_rel], hold_idx[test_rel]
            parts = [frame.iloc[train_idx], frame.iloc[val_idx], frame.iloc[test_idx]]
            if all(set(part["label"].unique()) == {0, 1} for part in parts):
                return frame.index[train_idx], frame.index[val_idx], frame.index[test_idx]
    raise ValueError("could not build domain-grouped splits with both classes in every part")


def balanced_sample(part: pd.DataFrame, per_class: int, seed: int) -> pd.DataFrame:
    """Take at most ``per_class`` rows of each label (0 if unlimited)."""
    if per_class <= 0:
        return part
    chunks = []
    for label in (0, 1):
        pool = part[part["label"] == label]
        take = min(per_class, len(pool))
        chunks.append(pool.sample(n=take, random_state=seed + label))
    return pd.concat(chunks).sample(frac=1.0, random_state=seed).reset_index(drop=True)


def write_jsonl(frame: pd.DataFrame, path: Path) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for row in frame.itertuples(index=False):
            fh.write(json.dumps({"url": row.url, "label": int(row.label), "domain": row.domain}, ensure_ascii=False) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--train-per-class", type=int, default=20_000, help="0 = use everything")
    parser.add_argument("--val-per-class", type=int, default=2_500, help="0 = use everything")
    parser.add_argument("--test-per-class", type=int, default=2_500, help="0 = use everything")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    if not args.csv.exists():
        raise SystemExit(f"dataset not found: {args.csv}")

    frame = load_raw(args.csv)
    train_idx, val_idx, test_idx = grouped_split(frame, args.seed)

    parts = {
        "train": balanced_sample(frame.loc[train_idx], args.train_per_class, args.seed),
        "val": balanced_sample(frame.loc[val_idx], args.val_per_class, args.seed + 10),
        "test": balanced_sample(frame.loc[test_idx], args.test_per_class, args.seed + 20),
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    stats: dict = {
        "source_csv": str(args.csv),
        "source_rows_after_clean": int(len(frame)),
        "label_mapping": {"0": "legitimate", "1": "phishing"},
        "split_strategy": "registrable-domain-grouped 70/15/15; domains never cross splits",
        "seed": args.seed,
        "splits": {},
    }
    for name, part in parts.items():
        write_jsonl(part, args.out_dir / f"{name}.jsonl")
        stats["splits"][name] = {
            "rows": int(len(part)),
            "class_counts": {str(k): int(v) for k, v in part["label"].value_counts().sort_index().items()},
            "domains": int(part["domain"].nunique()),
            "mean_url_length": float(part["url"].str.len().mean()),
            "max_url_length": int(part["url"].str.len().max()),
        }

    overlap = (
        set(parts["train"]["domain"]) & set(parts["val"]["domain"])
        | set(parts["train"]["domain"]) & set(parts["test"]["domain"])
        | set(parts["val"]["domain"]) & set(parts["test"]["domain"])
    )
    stats["domain_overlap_between_splits"] = len(overlap)
    if overlap:
        raise SystemExit(f"domain leakage detected: {len(overlap)} shared domains")

    (args.out_dir / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(stats, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
