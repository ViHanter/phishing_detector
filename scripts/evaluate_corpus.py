"""Evaluate the detector on a labelled corpus.

The Customer corpus is not bundled with the repository.  This script consumes a
manifest (JSON Lines) where each line has:

    {"path": "relative/or/absolute/path", "label": "phishing|suspicious|clean", "base_url": "optional"}

It reports accuracy, precision/recall for phishing, false positives on benign
objects and a per-label confusion matrix.  Use it with the Customer's 4000-email
/ 1000-page corpus to reproduce the acceptance metrics; no synthetic numbers are
produced here.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def _iter_manifest(manifest: Path):
    for line_no, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        item = json.loads(line)
        path = Path(item["path"])
        if not path.is_absolute():
            path = manifest.parent / path
        yield path, item.get("label", "unknown"), item.get("base_url", "")


def evaluate(manifest: Path, deep: bool = False) -> dict:
    from core.logger import StageTimer, log_event
    from core.pipeline import analyze_object

    matrix: dict[tuple[str, str], int] = {}
    misses: list[str] = []

    with StageTimer() as eval_timer:
        for path, label, base_url in _iter_manifest(manifest):
            if not path.exists():
                misses.append(f"missing: {path}")
                continue
            result = analyze_object(path.read_bytes(), path.name, base_url, deep=deep)
            matrix[(label, result.verdict)] = matrix.get((label, result.verdict), 0) + 1

    total = sum(matrix.values())
    correct = sum(count for (expected, actual), count in matrix.items() if expected == actual)
    tp = matrix.get(("phishing", "phishing"), 0)
    tp_threat = sum(
        count
        for (expected, actual), count in matrix.items()
        if expected == "phishing" and actual in ("phishing", "suspicious")
    )
    phishing_total = sum(count for (expected, _), count in matrix.items() if expected == "phishing")
    fp = sum(
        count
        for (expected, actual), count in matrix.items()
        if expected != "phishing" and actual == "phishing"
    )
    fp_suspicious = sum(
        count
        for (expected, actual), count in matrix.items()
        if expected == "clean" and actual == "suspicious"
    )
    clean_total = sum(count for (expected, _), count in matrix.items() if expected == "clean")
    benign_total = sum(count for (expected, _), count in matrix.items() if expected != "phishing")

    report = {
        "total": total,
        "duration_ms": eval_timer.elapsed_ms,
        "accuracy": round(correct / total, 4) if total else 0.0,
        "recall_phishing": round(tp / phishing_total, 4) if phishing_total else 0.0,
        "recall_phishing_plus_suspicious": round(tp_threat / phishing_total, 4) if phishing_total else 0.0,
        "false_positives_on_benign": fp,
        "suspicious_on_clean": fp_suspicious,
        "suspicious_rate_on_clean": round(fp_suspicious / clean_total, 4) if clean_total else 0.0,
        "benign_total": benign_total,
        "false_positive_rate": round(fp / benign_total, 4) if benign_total else 0.0,
        "confusion": {f"{expected}->{actual}": count for (expected, actual), count in sorted(matrix.items())},
        "missing": misses,
    }
    log_event(
        "corpus_evaluated",
        manifest=str(manifest),
        total=total,
        duration_ms=eval_timer.elapsed_ms,
        recall_phishing=report["recall_phishing"],
        recall_threats=report["recall_phishing_plus_suspicious"],
        fp_on_benign=fp,
    )
    return report


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Оценка детектора на размеченном корпусе")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--deep", action="store_true")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = evaluate(args.manifest, deep=args.deep)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(text)
    if args.json_out:
        args.json_out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
