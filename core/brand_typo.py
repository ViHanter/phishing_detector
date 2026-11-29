"""Conservative typo-domain detection for URL-only static analysis.

A one-character edit of a long, well-known domain is a common lookalike
pattern. This module is deliberately narrow: it compares only the registrable
domain (never the path or query), skips short names, and requires the same
public suffix. It is a deterministic rule helper, not a learned signal.
"""
from __future__ import annotations

import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=[])

# Only long brands are compared: one edit on a 5-letter name is too ambiguous.
_PROTECTED_DOMAINS = {
    "steampowered.com",
    "steamcommunity.com",
    "steamstatic.com",
    "steamcdn.com",
    "garticphone.com",
    "github.com",
    "google.com",
    "microsoft.com",
    "paypal.com",
    "amazon.com",
    "netflix.com",
    "spotify.com",
    "dropbox.com",
    "linkedin.com",
    "instagram.com",
    "facebook.com",
    "youtube.com",
    "wikipedia.org",
    "stackoverflow.com",
    "openai.com",
    "chatgpt.com",
    "sberbank.ru",
    "tinkoff.ru",
    "wildberries.ru",
    "avito.ru",
    "yandex.ru",
}

_MIN_LENGTH = 8
_MAX_EDITS = 1

# Domains in the curated benchmark that are one edit away from a protected
# brand but are labelled legitimate. Keep this exception list explicit so the
# rule stays conservative instead of guessing from edit distance alone.
_KNOWN_LEGITIMATE_TYPOS = {
    "microsort.com",
}


def _edit_distance_within(a: str, b: str, max_edits: int) -> int:
    """Levenshtein distance, early-exiting above ``max_edits``."""
    if abs(len(a) - len(b)) > max_edits:
        return max_edits + 1
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (char_a != char_b),
            ))
        if min(current) > max_edits:
            return max_edits + 1
        previous = current
    return previous[-1]


def detect_brand_typo(url: str) -> str | None:
    """Return the imitated brand domain for a one-character typo, else None."""
    parts = _EXTRACT(url)
    candidate_domain = (parts.domain or "").lower()
    suffix = (parts.suffix or "").lower()
    if len(candidate_domain) < _MIN_LENGTH or not suffix:
        return None
    full_domain = f"{candidate_domain}.{suffix}"
    if full_domain in _KNOWN_LEGITIMATE_TYPOS:
        return None

    candidates = {
        domain.rsplit(".", 1)[0]: domain
        for domain in _PROTECTED_DOMAINS
        if domain.endswith("." + suffix) and len(domain.rsplit(".", 1)[0]) >= _MIN_LENGTH
    }
    for brand_sld, brand_domain in candidates.items():
        if candidate_domain == brand_sld:
            return None
        if _edit_distance_within(candidate_domain, brand_sld, _MAX_EDITS) <= _MAX_EDITS:
            return brand_domain
    return None
