"""Check whether an experimental Qwen signal has structural support.

Qwen is trained on URL strings and can overfit dataset shortcuts, e.g. a long
alphanumeric path id without ``www.``. The final verdict may only be raised by
Qwen when the URL also has at least one deterministic risk indicator. This is
a safety layer, not a replacement for the rule engine.
"""
from __future__ import annotations

from urllib.parse import urlsplit

RISK_TOKENS = (
    "login", "signin", "secure", "verify", "account", "pay", "auth",
    "recovery", "confirm", "reset",
)

DETERMINISTIC_FLAGS = (
    "is_ip_host", "shortener", "has_credentials", "is_idn", "non_standard_port",
)


def qwen_signal_supported(url: str, features: dict | None = None) -> bool:
    """Return True when Qwen's phishing signal is backed by URL structure."""
    features = features or {}
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    labels = [label for label in host.split(".") if label]

    subdomains = features.get("subdomain_labels") or labels[:-2]
    registered = features.get("domain") or (labels[-2] if len(labels) >= 2 else host)

    joined = " ".join(labels + [part for part in path.split("/") if part])
    if any(token in joined for token in RISK_TOKENS):
        return True

    # A hyphen is only useful as supporting evidence together with subdomains;
    # hyphenated legitimate domains alone produce false positives.
    if subdomains and "-" in str(registered):
        return True

    if any(features.get(flag) for flag in DETERMINISTIC_FLAGS):
        return True

    # Long ids, missing www and brand tokens are deliberately NOT evidence:
    # the training data makes Qwen overreact to those shortcuts.
    return False
