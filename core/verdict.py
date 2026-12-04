"""Combined verdict policy.

A single deterministic indicator must never produce the ``phishing`` verdict on
its own.  TZ p. 4.1.4 and 4.2.2 require the verdict to be based on the
combination of independent features: one suspicious sign is ``suspicious``,
while ``phishing`` needs corroboration from several independent technique
categories (or a brand/domain mismatch plus another sign).

The mapping below groups reason codes by the *technique* they describe, not by
file type.  For example, a password field and a cross-domain form action are two
independent techniques even though both appear in one HTML file.
"""
from __future__ import annotations

from .schemas import Reason

# Technique category for every reason code produced by the pipeline.
REASON_CATEGORY: dict[str, str] = {
    # URL-level obfuscation
    "URL_IP_HOST": "url",
    "URL_SHORTENER": "url",
    "URL_CREDENTIALS": "url",
    "URL_IDN": "url",
    "URL_PORT": "url",
    # Visual / brand deception
    "BRAND_DOMAIN_MISMATCH": "brand",
    "BRAND_TYPO_DOMAIN": "brand",
    "HTML_LINK_MISMATCH": "display_deception",
    # Credential theft
    "HTML_PASSWORD_CAPTURE": "credential",
    "HTML_CROSS_DOMAIN_ACTION": "exfiltration",
    # Redirect / cloaking
    "HTML_META_REFRESH": "redirect",
    # Scripts and executable content
    "SUSPICIOUS_JS": "script",
    "PDF_JS": "executable",
    "OFFICE_MACROS": "executable",
    "ARCHIVE_PATH_TRAVERSAL": "executable",
    # Email spoofing
    "EML_REPLY_TO_MISMATCH": "email_spoofing",
    "EML_AUTH_FAIL": "email_auth",
    # Embedded content / links
    "PDF_EMBEDDED_LINKS": "embed",
    "PDF_EMBEDDED_FILES": "embed",
    # QR payloads
    "QR_EMBEDDED_URL": "qr",
    "QR_SUSPICIOUS_URL": "qr",
    # Statistical / ML signals
    "ML_URL_SIGNAL": "ml",
    "ML_URL_V2_SIGNAL": "ml",
}

# Corroborating pairs that are strong enough for a phishing verdict even though
# they only span two categories.  A domain/brand mismatch next to exfiltration
# is the classic credential-phishing pattern.
STRONG_PAIRS = (
    frozenset({"brand", "exfiltration"}),
    frozenset({"brand", "credential"}),
    frozenset({"executable", "qr"}),
)

PHISHING = "phishing"
SUSPICIOUS = "suspicious"
CLEAN = "clean"


def reason_category(code: str) -> str:
    """Return the technique category for a reason code (``other`` if unknown)."""
    return REASON_CATEGORY.get(code, "other")


def compute_verdict(reasons: list[Reason]) -> str:
    """Compute a verdict from the list of detected reasons.

    Rules:

    * no reasons -> ``clean``;
    * ``phishing`` when at least two *phishing-level* reason categories agree,
      or when the reasons span three independent technique categories, or when
      a strong pair (brand mismatch + exfiltration/credential, executable + QR)
      is present;
    * otherwise any reason -> ``suspicious``.
    """
    if not reasons:
        return CLEAN

    categories = {reason_category(r.code) for r in reasons}
    phishing_categories = {
        reason_category(r.code) for r in reasons if r.level == PHISHING
    }

    if len(phishing_categories) >= 2:
        return PHISHING
    if len(categories) >= 3:
        return PHISHING
    for pair in STRONG_PAIRS:
        if pair <= categories:
            return PHISHING

    return SUSPICIOUS
