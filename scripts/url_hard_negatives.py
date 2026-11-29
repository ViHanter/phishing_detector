"""Deterministic popular-domain hard negatives for URL v2 training/evaluation.

All generated URLs are legitimate by construction: they come from the static
Tranco top-1M list and only use benign paths that previously fooled structural
shortcuts (``/login``, ``/verify``, numeric IDs and ``/channels/123``).

The first ``REGRESSION_DOMAIN_RESERVE`` ranks are reserved for the committed
regression set, so training hard negatives never leak into that benchmark.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterator

REGRESSION_DOMAIN_RESERVE = 100

PATH_VARIANTS = (
    "/login",
    "/verify",
    "/channels/123",
    "/1234567890",
)
HOST_PREFIXES = ("", "www.")


def _kb_path(path: str | Path | None = None) -> Path:
    if path is not None:
        return Path(path)
    return Path(__file__).resolve().parents[1] / "kb" / "top_domains.txt"


def read_ranked_domains(path: str | Path | None = None) -> list[tuple[int, str]]:
    """Read ``rank,domain`` rows from the local top-domain KB."""
    rows: list[tuple[int, str]] = []
    source = _kb_path(path)
    if not source.is_file():
        return rows
    with source.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "," in line:
                rank_text, domain = line.rsplit(",", 1)
                try:
                    rank = int(rank_text)
                except ValueError:
                    continue
            else:
                rank, domain = len(rows) + 1, line
            domain = domain.strip().lower().rstrip(".")
            if domain and "." in domain:
                rows.append((rank, domain))
    rows.sort(key=lambda item: item[0])
    return rows


def iter_hard_negatives(
    max_domains: int = 1_000,
    start_rank: int = REGRESSION_DOMAIN_RESERVE + 1,
    path: str | Path | None = None,
) -> Iterator[dict]:
    """Yield labelled-negative rows for popular domains outside the reserve."""
    produced = 0
    for rank, domain in read_ranked_domains(path):
        if rank < start_rank:
            continue
        for prefix in HOST_PREFIXES:
            host = f"{prefix}{domain}"
            yield {
                "url": f"https://{host}/",
                "label": 0,
                "domain": domain,
                "rank": rank,
                "variant": "www_apex" if prefix else "apex",
                "origin": "tranco_hard_negative",
            }
            for variant in PATH_VARIANTS:
                yield {
                    "url": f"https://{host}{variant}",
                    "label": 0,
                    "domain": domain,
                    "rank": rank,
                    "variant": f"www_{variant[1:]}" if prefix else variant[1:],
                    "origin": "tranco_hard_negative",
                }
        produced += 1
        if produced >= max_domains:
            return


def build_hard_negatives(max_domains: int = 1_000, **kwargs) -> list[dict]:
    return list(iter_hard_negatives(max_domains=max_domains, **kwargs))
