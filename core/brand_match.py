"""Text/domain brand matching used by the static analysis pipeline.

The module intentionally avoids perceptual hashing of synthetic reference
images: the previous Shopify-style placeholders were not real logos and could
produce meaningless matches.  It works with a curated list of brands, their
legitimate domains and textual markers, and flags a *brand-domain mismatch*
only when a page both presents a known brand and collects credentials on a
non-legitimate domain.

The list is a curated subset of well-known brands.  The Customer's full registry
of 175 brands must be supplied separately (see ``docs/tz-compliance.md``); it is
not fabricated here.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_BRAND_FILE = _PROJECT_ROOT / "data" / "brand_domains.json"

# Curated brand -> legitimate registrable domains / hosts.
BRAND_DOMAINS: dict[str, list[str]] = {
    "Сбер": ["sber.ru", "sberbank.ru", "online.sberbank.ru", "sberbank.com", "sberdevices.ru"],
    "Тинькофф": ["tinkoff.ru", "tbank.ru", "id.tbank.ru", "acq.tinkoff.ru"],
    "ВТБ": ["vtb.ru", "online.vtb.ru", "vtb24.ru"],
    "Альфа-Банк": ["alfabank.ru", "click.alfabank.ru", "alfa.me"],
    "Газпромбанк": ["gazprombank.ru"],
    "Россельхозбанк": ["rshb.ru"],
    "Открытие": ["open.ru"],
    "Райффайзен": ["raiffeisen.ru"],
    "Совкомбанк": ["sovcombank.ru"],
    "Госуслуги": ["gosuslugi.ru", "esia.gosuslugi.ru", "gu-st.ru"],
    "Ozon": ["ozon.ru", "seller.ozon.ru", "finance.ozon.ru"],
    "Wildberries": ["wildberries.ru", "seller.wildberries.ru", "wb.ru"],
    "Авито": ["avito.ru"],
    "Доктор Веб": ["drweb.ru", "drweb.com", "download.drweb.ru", "support.drweb.ru"],
    "Яндекс": ["yandex.ru", "ya.ru", "passport.yandex.ru", "dzen.ru", "yandex.com", "yandex.cloud", "clck.ru"],
    "VK": ["vk.com", "vk.ru", "id.vk.com", "mail.ru", "vkvideo.ru", "ok.ru", "vk.cc"],
    "Telegram": ["telegram.org", "t.me"],
    "Почта России": ["pochta.ru"],
    "РЖД": ["rzd.ru"],
    "Аэрофлот": ["aeroflot.ru"],
    "МТС": ["mts.ru"],
    "Билайн": ["beeline.ru"],
    "МегаФон": ["megafon.ru"],
    "СберМаркет": ["sbermarket.ru"],
    "Самокат": ["samokat.ru"],
    "Яндекс Маркет": ["market.yandex.ru"],
    "Google": ["google.com", "google.ru", "accounts.google.com", "gmail.com"],
    "Microsoft": ["microsoft.com", "office.com", "outlook.com", "live.com", "login.microsoftonline.com"],
    "Apple": ["apple.com", "icloud.com", "appleid.apple.com"],
    "Amazon": ["amazon.com", "aws.amazon.com"],
    "PayPal": ["paypal.com"],
    "Stripe": ["stripe.com"],
    "OpenAI": ["openai.com", "chatgpt.com"],
    "GitHub": ["github.com", "github.io", "githubusercontent.com"],
    "GitLab": ["gitlab.com"],
    "Cloudflare": ["cloudflare.com"],
    "Netflix": ["netflix.com"],
    "Spotify": ["spotify.com"],
    "Dropbox": ["dropbox.com"],
    "Facebook": ["facebook.com"],
    "Instagram": ["instagram.com"],
    "LinkedIn": ["linkedin.com"],
    "WhatsApp": ["whatsapp.com", "wa.me"],
    "YouTube": ["youtube.com", "youtu.be"],
    "Wikipedia": ["wikipedia.org"],
    "Steam": ["steampowered.com", "steamcommunity.com"],
    "TikTok": ["tiktok.com"],
}

BRAND_KEYWORDS: dict[str, list[str]] = {
    "Сбер": ["сбер", "сбербанк", "sber", "sberbank", "сберонлайн", "sberonline"],
    "Тинькофф": ["тинькофф", "tinkoff", "т-банк", "t-bank", "tbank"],
    "ВТБ": ["втб", "vtb", "втб24"],
    "Альфа-Банк": ["альфа-банк", "альфа банк", "alfabank", "alfa-bank"],
    "Газпромбанк": ["газпромбанк", "gazprombank"],
    "Россельхозбанк": ["россельхозбанк", "rshb"],
    "Открытие": ["банк открытие", "открытие банк"],
    "Райффайзен": ["райффайзен", "raiffeisen"],
    "Совкомбанк": ["совкомбанк", "sovcombank"],
    "Госуслуги": ["госуслуги", "gosuslugi", "есиа", "есия", "портал государственных услуг"],
    "Ozon": ["ozon", "озон"],
    "Wildberries": ["wildberries", "вайлдберриз", "вайлдбериз"],
    "Авито": ["авито", "avito"],
    "Доктор Веб": ["доктор веб", "doctor web", "dr.web", "drweb"],
    "Яндекс": ["яндекс", "yandex", "яндекс паспорт"],
    "VK": ["вконтакте", "vkontakte", "vk id"],
    "Telegram": ["telegram", "телеграм"],
    "Почта России": ["почта россии", "pochta"],
    "РЖД": ["ржд", "rzd"],
    "Аэрофлот": ["аэрофлот", "aeroflot"],
    "МТС": ["мтс", "mts"],
    "Билайн": ["билайн", "beeline"],
    "МегаФон": ["мегафон", "megafon"],
    "СберМаркет": ["сбермаркет", "sbermarket"],
    "Самокат": ["самокат", "samokat"],
    "Google": ["google", "гугл", "gmail"],
    "Microsoft": ["microsoft", "майкрософт", "outlook", "office 365"],
    "Apple": ["apple", "icloud", "эпл", "apple id"],
    "Amazon": ["amazon", "амазон"],
    "PayPal": ["paypal", "пейпал"],
    "Stripe": ["stripe"],
    "OpenAI": ["openai", "chatgpt", "чатгпт"],
    "GitHub": ["github", "гитхаб"],
    "GitLab": ["gitlab"],
    "Cloudflare": ["cloudflare"],
    "Netflix": ["netflix", "нетфликс"],
    "Spotify": ["spotify", "спотифай"],
    "Dropbox": ["dropbox", "дропбокс"],
    "Facebook": ["facebook", "фейсбук"],
    "Instagram": ["instagram", "инстаграм"],
    "LinkedIn": ["linkedin", "линкедин"],
    "WhatsApp": ["whatsapp", "вотсап"],
    "YouTube": ["youtube", "ютуб"],
    "Wikipedia": ["wikipedia", "википедия"],
    "Steam": ["steam", "стим"],
    "TikTok": ["tiktok", "тикток"],
}

# Very short tokens are ambiguous; they only count as a brand marker when they
# appear as a standalone word (the boundary check below always applies).
_MIN_KEYWORD_LEN = 2
_BOUNDARY = r"(?<![0-9a-zа-яё]){}(?![0-9a-zа-яё])"
_URL_DISPLAY_RE = re.compile(
    r"^(?:https?://)?([0-9a-zа-яё.-]+\.[a-zа-яё]{2,})(?:[/?#].*)?$", re.IGNORECASE
)


def _load_extra_brands() -> dict[str, list[str]]:
    path = Path(_DEFAULT_BRAND_FILE)
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(payload, dict):
        return {}
    return {
        str(brand): [str(domain) for domain in domains]
        for brand, domains in payload.items()
        if isinstance(domains, list)
    }


BRAND_DOMAINS = {**BRAND_DOMAINS, **_load_extra_brands()}


def normalize_domain(url_or_domain: str) -> str:
    """Return a bare lowercase host from a URL or host string."""
    value = (url_or_domain or "").strip().lower()
    if not value:
        return ""
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    value = value.rsplit("@", 1)[-1]
    if value.startswith("["):  # IPv6 literal
        return ""
    if ":" in value:
        value = value.split(":", 1)[0]
    return value.strip(".")


def is_legit_domain(brand: str, url_or_domain: str) -> bool:
    """True when the host belongs to the brand's curated legitimate set."""
    legit = BRAND_DOMAINS.get(brand)
    if not legit:
        return True
    domain = normalize_domain(url_or_domain)
    if not domain:
        return True
    for allowed in legit:
        allowed = allowed.lower()
        if domain == allowed or domain.endswith("." + allowed):
            return True
    return False


def official_brand_for_domain(url_or_domain: str) -> Optional[str]:
    """Return the brand whose curated domain set contains this host.

    Used to avoid false positives on official brand domains that also act as
    link shorteners: ``t.me`` (Telegram), ``wa.me`` (WhatsApp), ``youtu.be``
    (YouTube), ``clck.ru`` (Yandex) and ``vk.cc`` (VK) are legitimate.
    """
    domain = normalize_domain(url_or_domain)
    if not domain:
        return None
    for brand, domains in BRAND_DOMAINS.items():
        for allowed in domains:
            allowed = allowed.lower()
            if domain == allowed or domain.endswith("." + allowed):
                return brand
    return None


def _keyword_hits(text: str, keyword: str) -> int:
    if len(keyword) < _MIN_KEYWORD_LEN:
        return 0
    pattern = _BOUNDARY.format(re.escape(keyword))
    return len(re.findall(pattern, text, flags=re.IGNORECASE))


def detect_brand(text: str) -> tuple[Optional[str], float]:
    """Return the most likely brand mentioned in ``text`` and a confidence."""
    if not text:
        return None, 0.0
    scores: dict[str, int] = {}
    for brand, keywords in BRAND_KEYWORDS.items():
        hits = sum(_keyword_hits(text, keyword) for keyword in keywords)
        if hits:
            scores[brand] = hits
    if not scores:
        return None, 0.0
    brand = max(scores, key=scores.get)
    confidence = min(0.95, 0.6 + 0.1 * scores[brand])
    return brand, round(confidence, 3)


def detect_brand_domain_mismatch(
    text: str,
    url_or_domain: str,
    *,
    min_confidence: float = 0.7,
    require_credentials: bool = True,
    has_credentials: bool = False,
) -> Optional[dict[str, object]]:
    """Detect a ``brand-domain mismatch``.

    ``require_credentials`` keeps the rule conservative: simply mentioning a
    brand in an article must not be flagged.  It is only a mismatch when the
    page also presents a credential form and lives on a foreign domain.
    """
    domain = normalize_domain(url_or_domain)
    if not domain:
        return None
    if require_credentials and not has_credentials:
        return None
    brand, confidence = detect_brand(text)
    if not brand or confidence < min_confidence:
        return None
    if is_legit_domain(brand, domain):
        return None
    return {
        "brand": brand,
        "confidence": confidence,
        "domain": domain,
        "reason_code": "BRAND_DOMAIN_MISMATCH",
    }


def displayed_link_host(text: str) -> str:
    """Extract a host from link text that looks like a bare domain/URL."""
    value = (text or "").strip()
    match = _URL_DISPLAY_RE.match(value)
    if not match:
        return ""
    host = normalize_domain(match.group(1))
    if host.startswith("www."):
        host = host[4:]
    return host


def is_link_text_mismatch(display_text: str, actual_url: str) -> bool:
    """True when the visible link text advertises a different host than href."""
    shown = displayed_link_host(display_text)
    actual = normalize_domain(actual_url)
    if not shown or not actual:
        return False
    if shown.startswith("www."):
        shown = shown[4:]
    return not (
        actual == shown
        or actual.endswith("." + shown)
        or shown.endswith("." + actual)
    )
