"""Classify URLs with the locally trained Qwen3.5-4B adapter.

Example:
    python -m llm.url_classifier.classify <url1>
    python -m llm.url_classifier.classify <url1> <url2>
"""
from __future__ import annotations

import argparse
import json
import sys

from core.config import QWEN_ADAPTER_PATH
from llm.url_classifier.runtime import DEFAULT_MODEL, UrlClassifier


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("urls", nargs="+")
    parser.add_argument("--base", default=DEFAULT_MODEL)
    parser.add_argument("--adapter", default=QWEN_ADAPTER_PATH)
    parser.add_argument("--no-4bit", action="store_true")
    args = parser.parse_args()

    clf = UrlClassifier(args.base, args.adapter, load_4bit=not args.no_4bit)
    results = clf.predict(args.urls)
    if len(results) == 1:
        print(json.dumps(results[0], ensure_ascii=False))
    else:
        print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    sys.exit(main())
