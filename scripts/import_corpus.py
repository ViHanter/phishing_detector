"""Import a labelled corpus into the knowledge base and build leak-free splits.

Expected layout (the Customer corpus is provided separately):

    <root>/phishing/...
    <root>/legit/...    (or <root>/clean/...)

Splits are grouped by DOM hash for HTML files (or by SHA-256 otherwise) so that
near-duplicate pages from one campaign never land in both train and test.
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

SPLIT_RATIOS = (0.7, 0.15, 0.15)


def _group_key(data: bytes, name: str) -> str:
    if name.lower().endswith((".html", ".htm")):
        try:
            from kb.cluster import get_dom_hash

            return get_dom_hash(data.decode("utf-8", errors="replace"))
        except Exception:
            pass
    return hashlib.sha256(data).hexdigest()


def group_aware_split(
    entries: list[dict],
    ratios: tuple[float, float, float] = SPLIT_RATIOS,
    seed: int = 13,
) -> dict[str, list[dict]]:
    """Split entries into train/val/test keeping each ``group`` intact."""
    parts: dict[str, list[dict]] = {"train": [], "val": [], "test": []}
    if not entries:
        return parts

    grouped: dict[str, list[dict]] = defaultdict(list)
    for item in entries:
        key = str(item.get("group") or item.get("sha256") or id(item))
        grouped[key].append(item)

    keys = sorted(grouped)
    rng = random.Random(seed)
    rng.shuffle(keys)

    total = len(entries)
    target_train = int(total * ratios[0])
    target_val = int(total * ratios[1])
    n_groups = len(keys)

    for idx, key in enumerate(keys):
        group_items = grouped[key]
        remaining_groups = n_groups - idx - 1
        if len(parts["train"]) < target_train and (
            n_groups < 3 or remaining_groups >= 2 or not parts["train"]
        ):
            parts["train"].extend(group_items)
        elif len(parts["val"]) < target_val and (
            n_groups < 3 or remaining_groups >= 1 or not parts["val"]
        ):
            parts["val"].extend(group_items)
        else:
            parts["test"].extend(group_items)

    return parts


def count_group_leaks(parts: dict[str, list[dict]]) -> int:
    """Return number of group keys appearing in more than one split."""
    seen_in: dict[str, set[str]] = defaultdict(set)
    for split_name, items in parts.items():
        for item in items:
            key = str(item.get("group") or "")
            if key:
                seen_in[key].add(split_name)
    return sum(1 for splits in seen_in.values() if len(splits) > 1)


def import_corpus(
    root: Path,
    *,
    split_out: Path | None = None,
    save: bool = True,
    deep: bool = False,
    seed: int = 13,
) -> dict:
    from core.logger import StageTimer, log_event
    from core.pipeline import analyze_object
    from kb.db import init_db, save_result

    labels = {"phishing": "phishing", "legit": "clean", "clean": "clean", "benign": "clean"}
    entries: list[dict] = []
    stats = {"phishing": 0, "suspicious": 0, "clean": 0, "unknown": 0}

    if save:
        init_db()

    with StageTimer() as timer:
        for subdir, label in labels.items():
            folder = root / subdir
            if not folder.exists():
                continue
            for path in sorted(folder.rglob("*")):
                if not path.is_file():
                    continue
                data = path.read_bytes()
                result = analyze_object(data, path.name, deep=deep)
                stats[result.verdict] = stats.get(result.verdict, 0) + 1
                group = _group_key(data, path.name)
                if save:
                    save_result(asdict(result), group)
                entries.append(
                    {
                        "path": str(path),
                        "label": label,
                        "sha256": result.sha256,
                        "group": group,
                    }
                )

    report: dict = {
        "root": str(root),
        "objects": len(entries),
        "groups": len({item["group"] for item in entries}),
        "duration_ms": timer.elapsed_ms,
        "analysis_verdicts": stats,
        "label_counts": {
            label: sum(1 for item in entries if item["label"] == label)
            for label in ("phishing", "clean")
        },
    }

    if split_out and entries:
        split_out.mkdir(parents=True, exist_ok=True)
        parts = group_aware_split(entries, SPLIT_RATIOS, seed=seed)
        for name, items in parts.items():
            (split_out / f"{name}.json").write_text(
                json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        report["split_sizes"] = {name: len(items) for name, items in parts.items()}
        report["group_leak_count"] = count_group_leaks(parts)

    log_event(
        "corpus_imported",
        root=str(root),
        objects=report["objects"],
        groups=report["groups"],
        group_leak_count=report.get("group_leak_count"),
        duration_ms=timer.elapsed_ms,
    )
    return report


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Импорт размеченного корпуса в базу знаний")
    parser.add_argument("root", type=Path)
    parser.add_argument("--split-out", type=Path, default=None)
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--deep", action="store_true")
    args = parser.parse_args(argv)

    report = import_corpus(
        args.root, split_out=args.split_out, save=not args.no_save, deep=args.deep
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
