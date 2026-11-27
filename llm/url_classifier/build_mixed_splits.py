"""Merge the base PhiUSIIL splits with the OOD augmentation for training."""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

BASE = Path("data/processed/qwen_url")
OOD = Path("data/processed/qwen_url_ood")
DEFAULT_OUT = Path("data/processed/qwen_url_mixed")


def read(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=BASE)
    parser.add_argument("--ood", type=Path, default=OOD)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    stats: dict = {"seed": args.seed, "sources": [str(args.base), str(args.ood)], "splits": {}}
    for split in ("train", "val", "test"):
        rows = read(args.base / f"{split}.jsonl") + read(args.ood / f"{split}.jsonl")
        by_url = {row["url"]: row for row in rows}
        merged = list(by_url.values())
        random.Random(args.seed).shuffle(merged)
        with (args.out_dir / f"{split}.jsonl").open("w", encoding="utf-8") as fh:
            for row in merged:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        stats["splits"][split] = {
            "rows": len(merged),
            "class_counts": {
                str(label): sum(1 for row in merged if int(row["label"]) == label)
                for label in (0, 1)
            },
            "domains": len({row["domain"] for row in merged}),
        }

    domains = {
        split: {row["domain"] for row in read(args.out_dir / f"{split}.jsonl")}
        for split in ("train", "val", "test")
    }
    stats["domain_overlap_between_splits"] = sum(
        len(domains[a] & domains[b])
        for i, a in enumerate(("train", "val", "test"))
        for b in ("train", "val", "test")[i + 1 :]
    )
    if stats["domain_overlap_between_splits"]:
        raise SystemExit("domain leakage detected in mixed splits")
    (args.out_dir / "stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(stats, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
