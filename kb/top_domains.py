"""Lazy loader for the local Tranco/Majestic top-1M domain knowledge base.

The file is a build-time artifact and is excluded from git because of its size.
The API never fetches checked URLs; this is a plain static set of registrable
domains used only to cap URL-model confidence.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

_ENV_VAR = "TOP_DOMAINS_FILE"
_FALLBACK_PATHS = (
    Path(__file__).with_name("top_domains.txt"),
    Path("/app/top_domains.txt"),
)


def _candidate_paths() -> list[Path]:
    paths: list[Path] = []
    configured = os.getenv(_ENV_VAR, "").strip()
    if configured:
        paths.append(Path(configured))
    paths.extend(_FALLBACK_PATHS)
    return paths


def _parse_line(line: str) -> str:
    line = line.strip().lower().rstrip(".")
    if not line or line.startswith("#"):
        return ""
    # Current format is ``rank,domain``; accept a bare domain list as well.
    if "," in line:
        return line.rsplit(",", 1)[1].strip()
    return line


@lru_cache(maxsize=1)
def load_top_domains() -> frozenset[str]:
    """Return the static set of popular domains, empty when the KB is absent."""
    for path in _candidate_paths():
        try:
            if not path.is_file():
                continue
            domains: set[str] = set()
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    domain = _parse_line(line)
                    if domain and "." in domain:
                        domains.add(domain)
            return frozenset(domains)
        except OSError:
            continue
    return frozenset()


def is_top_domain(domain: str) -> bool:
    """True when ``domain`` is a registrable domain from the top-1M list."""
    if not domain:
        return False
    return domain.strip().lower().rstrip(".") in load_top_domains()


def top_domain_count() -> int:
    return len(load_top_domains())


def clear_cache() -> None:
    """Mostly useful for tests that swap the KB file."""
    load_top_domains.cache_clear()
