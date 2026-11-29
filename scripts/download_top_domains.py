"""Download the Tranco top-1M list into a small local static KB file.

Tranco already aggregates Majestic together with Cisco Umbrella, Farsight,
CRUX and Cloudflare Radar, so this single list is the requested
Tranco/Majestic top-1M source. The generated file is intentionally excluded
from git: it is a local runtime knowledge base, not code or metrics.

The checked URLs are never fetched. This script is a developer/build-time
utility and is not called by the API.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

DEFAULT_URL = "https://tranco-list.eu/top-1m.csv.zip"
DEFAULT_ID_URL = "https://tranco-list.eu/top-1m-id"


def _read_id(url: str) -> str:
    try:
        with urlopen(Request(url, headers={"User-Agent": "phishing-detector-mvp"}), timeout=30) as fh:
            return fh.read().decode("utf-8").strip()[:64]
    except Exception:
        return ""


def download(
    url: str = DEFAULT_URL,
    output: str | Path = "kb/top_domains.txt",
    meta_output: str | Path = "kb/top_domains_meta.json",
    limit: int = 1_000_000,
) -> dict:
    out = Path(output)
    meta_out = Path(meta_output)
    request = Request(url, headers={"User-Agent": "phishing-detector-mvp"})

    with urlopen(request, timeout=300) as fh:
        archive_bytes = fh.read()

    rows: list[tuple[int, str]] = []
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        member = next((name for name in archive.namelist() if name.endswith(".csv")), archive.namelist()[0])
        with archive.open(member) as raw:
            reader = csv.reader(io.TextIOWrapper(raw, encoding="utf-8"))
            for row in reader:
                if len(row) < 2:
                    continue
                try:
                    rank = int(row[0])
                except ValueError:
                    continue
                domain = row[1].strip().lower()
                if domain:
                    rows.append((rank, domain))
                if len(rows) >= limit:
                    break

    rows.sort(key=lambda item: item[0])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "\n".join(f"{rank},{domain}" for rank, domain in rows) + "\n",
        encoding="utf-8",
    )

    meta = {
        "source": "Tranco top-1M (includes Majestic, Cisco Umbrella, Farsight, CRUX and Cloudflare Radar)",
        "source_url": url,
        "list_id": _read_id(DEFAULT_ID_URL),
        "downloaded_at": datetime.now(timezone.utc).isoformat(),
        "domain_count": len(rows),
        "format": "rank,domain",
        "file": out.as_posix(),
    }
    meta_out.parent.mkdir(parents=True, exist_ok=True)
    meta_out.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--output", default="kb/top_domains.txt")
    parser.add_argument("--meta-output", default="kb/top_domains_meta.json")
    parser.add_argument("--limit", type=int, default=1_000_000)
    args = parser.parse_args()

    meta = download(args.url, args.output, args.meta_output, args.limit)
    print(json.dumps(meta, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
