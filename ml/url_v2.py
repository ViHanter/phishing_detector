"""Classical URL-only classifier: structural features, scoring and explanations.

This module is deliberately independent from Qwen. It produces calibrated-enough
probabilities, reason codes and a short Russian explanation from deterministic
features and char n-gram coefficients.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, urlsplit

import tldextract

from kb.top_domains import is_top_domain

_TLD = tldextract.TLDExtract(suffix_list_urls=[])

BRAND_DOMAINS = {
    "sber": {"sberbank.ru", "sber.ru"},
    "sberbank": {"sberbank.ru", "sber.ru"},
    "tinkoff": {"tinkoff.ru"},
    "avito": {"avito.ru"},
    "ozon": {"ozon.ru"},
    "wildberries": {"wildberries.ru"},
    "vk": {"vk.com", "vk.ru"},
    "vkvideo": {"vkvideo.ru"},
    "rutube": {"rutube.ru"},
    "yandex": {"yandex.ru", "yandex.com", "yandex.cloud"},
    "mailru": {"mail.ru"},
    "google": {"google.com", "google.ru"},
    "github": {
        "github.com", "github.io", "githubusercontent.com",
        "raw.githubusercontent.com", "gist.githubusercontent.com",
    },
    "gitlab": {"gitlab.com"},
    "microsoft": {"microsoft.com", "office.com", "outlook.com", "live.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "aws.amazon.com"},
    "paypal": {"paypal.com"},
    "stripe": {"stripe.com"},
    "openai": {"openai.com", "chatgpt.com"},
    "cloudflare": {"cloudflare.com"},
    "netflix": {"netflix.com"},
    "spotify": {"spotify.com"},
    "dropbox": {"dropbox.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "telegram": {"telegram.org"},
    "whatsapp": {"whatsapp.com"},
    "youtube": {"youtube.com"},
    "wikipedia": {"wikipedia.org"},
    "stackoverflow": {"stackoverflow.com"},
    "mozzilla": {"mozilla.org"},
    "mozilla": {"mozilla.org"},
    "firefox": {"firefox.com"},
    "walmart": {"walmart.com"},
    "ok": {"ok.ru"},
    "habr": {"habr.ru", "habr.com"},
    "sky": {"sky.pro"},
    "ruby": {"ruby-lang.org"},
    "audacity": {"audacityteam.org"},
}

# Deterministic allowlist for ordinary legitimate sites that carry no brand
# token. This is a static knowledge base, not a learned shortcut.
KNOWN_LEGITIMATE_DOMAINS = {
    "pypa.io", "python.org", "pypi.org", "readthedocs.io",
    "xtool.ru", "sky.pro", "ok.ru", "habr.ru", "habr.com",
    "firefox.com", "walmart.com", "audacityteam.org", "ruby-lang.org",
    "dotabuff.com", "tiktok.com", "garticphone.com",
    "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcdn.com",
}

# Exact first-party authentication hosts. This is deliberately a hostname set,
# not a suffix or substring rule: arbitrary subdomains of a popular provider can
# be attacker-controlled. Contextual tokens on these hosts are expected and
# must not be treated as a risk signal on their own.
FIRST_PARTY_AUTH_HOSTS = {
    "login.live.com", "account.live.com", "outlook.live.com",
    "login.yahoo.com", "account.yahoo.com",
    "account.mail.ru", "accounts.google.com", "mail.google.com",
    "id.vk.com", "login.vk.com", "login.ok.ru",
    "passport.yandex.ru", "mail.yandex.ru",
    "login.microsoftonline.com", "account.microsoft.com", "login.microsoft.com",
    "appleid.apple.com", "login.apple.com",
}


URL_TOKENS = {
    "token_login": ("login", "signin", "sign-in", "log-in"),
    "token_secure": ("secure", "security", "safety"),
    "token_verify": ("verify", "verification", "validate", "confirm"),
    "token_account": ("account", "accounts", "profile", "user"),
    "token_pay": ("pay", "payment", "billing", "invoice"),
    "token_auth": ("auth", "oauth", "authorize"),
    "token_recovery": ("recovery", "recover", "reset"),
    "token_confirm": ("confirm", "confirmation"),
}

COMMON_TLDS = {
    "com", "ru", "org", "net", "edu", "gov", "io", "info", "biz", "co",
    "de", "fr", "uk", "jp", "ca", "au", "br", "ch", "it", "es", "nl",
    "pl", "cn", "in", "co.uk", "org.uk", "com.br", "co.jp",
}

HIGH_RISK_TLDS = {
    "xyz", "top", "click", "loan", "work", "pw", "cc", "tk", "ml", "ga",
    "cf", "gq", "bid", "stream", "download", "racing", "win", "party",
    "review", "trade", "date", "faith", "zip", "online", "site", "live",
}

REDIRECT_KEYS = {"url", "next", "redirect", "target", "return", "to", "r", "goto", "link"}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "cutt.ly", "rebrand.ly",
    "bitly.com", "short.link", "tiny.cc", "ou.io", "v.gd", "shorte.st",
}

URL_V2_FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length",
    "dot_count", "host_hyphen_count", "underscore_count", "digit_ratio",
    "alpha_ratio", "entropy", "max_label_length", "subdomain_count",
    "path_depth", "query_param_count", "long_id_in_path",
    *URL_TOKENS.keys(),
    "brand_token_in_host", "brand_domain_mismatch", "has_credentials",
    "is_ip_host", "is_idn", "non_standard_port", "shortener",
    "scheme_is_http", "query_has_redirect", "host_has_prefix_hyphen",
    "host_has_suffix_hyphen", "label_hyphen_ratio", "query_value_long",
    "tld_high_risk", "path_has_executable_ext",
    "tld_common", "tld_length", "subdomain_max_len", "subdomain_total_len",
    "path_entropy", "path_digit_ratio", "path_alpha_ratio", "path_is_slash",
    "host_label_count", "registered_domain_len", "sld_len",
]

# A risk gate: without at least one of these signals the URL-only model is not
# allowed to raise a clean URL to suspicious. Length, entropy and char n-grams
# alone are statistical shortcuts, not evidence of phishing.
#
# High-confidence features are real structural facts. Contextual tokens are
# only actionable on an untrusted host: ``login`` on a first-party auth page
# is normal, while ``login`` on an unknown attacker host is suspicious.
HIGH_CONFIDENCE_RISK_FEATURES = (
    "is_ip_host",
    "has_credentials",
    "is_idn",
    "non_standard_port",
    "shortener",
    "brand_domain_mismatch",
)
CONTEXTUAL_RISK_TOKENS = tuple(URL_TOKENS.keys())
STRUCTURAL_RISK_FEATURES = HIGH_CONFIDENCE_RISK_FEATURES + CONTEXTUAL_RISK_TOKENS


def _any_active(features: dict[str, float], names: tuple[str, ...]) -> bool:
    return any(float(features.get(name, 0.0) or 0.0) > 0.0 for name in names)


def has_structural_risk(features: dict[str, float]) -> bool:
    """Backward-compatible check: any whitelisted feature is active."""
    return _any_active(features, STRUCTURAL_RISK_FEATURES)


def has_actionable_ml_risk(features: dict[str, float], url: str) -> bool:
    """True only when the URL-only model has evidence usable for a verdict.

    High-confidence structural facts are always actionable. Contextual tokens
    are actionable only on an untrusted host that is not a known first-party
    authentication page.
    """
    if _any_active(features, HIGH_CONFIDENCE_RISK_FEATURES):
        return True
    if not _any_active(features, CONTEXTUAL_RISK_TOKENS):
        return False
    return not is_first_party_auth_host(url) and trusted_host_source(url) == ""


def has_actionable_contextual_ml_risk(features: dict[str, float], url: str) -> bool:
    """True when an untrusted host has context tokens but no hard structural fact.

    The classical model underweights a bare ``/login`` on an unknown host after
    hard-negative training. This policy keeps such URLs suspicious without
    touching first-party auth pages or KB-trusted domains.
    """
    if _any_active(features, HIGH_CONFIDENCE_RISK_FEATURES):
        return False
    return _any_active(features, CONTEXTUAL_RISK_TOKENS) and (
        not is_first_party_auth_host(url) and trusted_host_source(url) == ""
    )


REASON_CODES = {
    "token_login": "LOGIN_TOKEN_IN_URL",
    "token_secure": "SECURITY_TOKEN_IN_URL",
    "token_verify": "VERIFY_TOKEN_IN_URL",
    "token_account": "ACCOUNT_TOKEN_IN_URL",
    "token_pay": "PAYMENT_TOKEN_IN_URL",
    "token_auth": "AUTH_TOKEN_IN_URL",
    "token_recovery": "RECOVERY_TOKEN_IN_URL",
    "token_confirm": "CONFIRM_TOKEN_IN_URL",
    "brand_domain_mismatch": "BRAND_DOMAIN_MISMATCH",
    "subdomain_count": "MANY_SUBDOMAINS",
    "host_hyphen_count": "HYPHENATED_HOST",
    "host_has_prefix_hyphen": "HYPHENATED_HOST_LABEL",
    "host_has_suffix_hyphen": "HYPHENATED_HOST_LABEL",
    "tld_high_risk": "HIGH_RISK_TLD",
    "has_credentials": "URL_CREDENTIALS",
    "is_ip_host": "IP_HOST",
    "is_idn": "IDN_HOST",
    "non_standard_port": "NON_STANDARD_PORT",
    "shortener": "URL_SHORTENER",
    "query_has_redirect": "REDIRECT_PARAMETER",
    "query_value_long": "LONG_QUERY_VALUE",
    "path_has_executable_ext": "EXECUTABLE_PATH",
    "long_id_in_path": "LONG_ID_IN_PATH",
}

REASON_DESCRIPTIONS_RU = {
    "LOGIN_TOKEN_IN_URL": "токен входа в адресе",
    "SECURITY_TOKEN_IN_URL": "токен безопасности в адресе",
    "VERIFY_TOKEN_IN_URL": "токен проверки в адресе",
    "ACCOUNT_TOKEN_IN_URL": "токен аккаунта в адресе",
    "PAYMENT_TOKEN_IN_URL": "платёжный токен в адресе",
    "AUTH_TOKEN_IN_URL": "токен авторизации в адресе",
    "RECOVERY_TOKEN_IN_URL": "токен восстановления в адресе",
    "CONFIRM_TOKEN_IN_URL": "токен подтверждения в адресе",
    "BRAND_DOMAIN_MISMATCH": "бренд в адресе не совпадает с доменом",
    "MANY_SUBDOMAINS": "несколько поддоменов",
    "HYPHENATED_HOST": "дефис в доменном имени",
    "HYPHENATED_HOST_LABEL": "дефис в доменной метке",
    "HIGH_RISK_TLD": "зона домена с повышенным риском",
    "URL_CREDENTIALS": "учётные данные в адресе",
    "IP_HOST": "IP-адрес вместо домена",
    "IDN_HOST": "международный домен",
    "NON_STANDARD_PORT": "нестандартный порт",
    "URL_SHORTENER": "сокращатель ссылок",
    "REDIRECT_PARAMETER": "параметр перенаправления",
    "LONG_QUERY_VALUE": "длинное значение в query",
    "EXECUTABLE_PATH": "исполняемый файл в пути",
    "LONG_ID_IN_PATH": "длинный идентификатор в пути",
}

# These tokens are a dataset shortcut: safe PhiUSIIL URLs almost always have
# "www." and a path, while many phishing URLs are bare. Removing them from the
# char view prevents the classical model from learning that shortcut.
_LONG_DIGITS = re.compile(r"\d{4,}")


def _safe_url(url: str) -> str:
    text = str(url or "").strip()
    if not re.match(r"^https?://", text, re.IGNORECASE):
        text = "http://" + text
    return text


def normalize_url(url: str) -> str:
    """Lowercase, drop scheme and ``www.``, collapse long digit runs."""
    parts = urlsplit(_safe_url(url))
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = _LONG_DIGITS.sub("0", parts.path.lower())
    query = _LONG_DIGITS.sub("0", parts.query.lower())
    tail = path + ("?" + query if query else "")
    return f"{host} {tail}".strip()


def normalize_char_input(url: str, char_view: str = "host_path") -> str:
    """Text view fed to the char n-gram model.

    ``host_path`` keeps the registrable host and the path. ``path_query`` drops
    the root domain entirely, so the char model cannot learn domain-name
    shortcuts and only sees what the page owner controls in path/query.
    """
    if char_view == "path_query":
        parts = urlsplit(_safe_url(url))
        path = _LONG_DIGITS.sub("0", parts.path.lower())
        query = _LONG_DIGITS.sub("0", parts.query.lower())
        return (path + ("?" + query if query else "")).strip()
    return normalize_url(url)


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text.lower())
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _registered_domain(host: str) -> str:
    ext = _TLD(host)
    return ext.top_domain_under_public_suffix or ext.domain or host


def hostname_from_url(url: str) -> str:
    """Lowercase hostname without credentials or path."""
    return (urlsplit(_safe_url(url)).hostname or "").lower()


def is_first_party_auth_host(url: str) -> bool:
    """Exact-host check for first-party login/account pages."""
    return hostname_from_url(url) in FIRST_PARTY_AUTH_HOSTS


# Short brands must not match inside an unrelated word (``ok`` in ``outlook``).
# Labels are split into tokens so a real spoof like ``ok-login.evil.test`` is
# still recognised, while ``tiktok.com`` and ``outlook.live.com`` are not.
_LABEL_TOKENS = re.compile(r"[a-z0-9]+")


def _brand_hits(host: str, registered: str) -> list[str]:
    tokens = {label for label in host.split(".") if label}
    tokens.update(_LABEL_TOKENS.findall(host))
    hits = []
    for brand, domains in BRAND_DOMAINS.items():
        if len(brand) <= 4:
            matched = brand in tokens or registered in domains
        else:
            matched = brand in host
        if matched:
            hits.append(brand)
    return hits


def trusted_host_source(url: str) -> str:
    """Return ``brand``, ``top_domain`` or an empty string for a capped host.

    The static brand KB still covers subdomains of explicitly known brands and
    sites (``store.steampowered.com``). The Tranco/Majestic top-1M KB is more
    conservative: only the apex and its ``www`` alias are capped, because
    arbitrary subdomains of popular hosting domains can be attacker-controlled.
    """
    parts = urlsplit(_safe_url(url))
    host = (parts.hostname or "").lower()
    registered = _registered_domain(host)

    if registered in KNOWN_LEGITIMATE_DOMAINS:
        return "brand"
    hits = _brand_hits(host, registered)
    if hits:
        allowed = set()
        for brand in hits:
            allowed.update(BRAND_DOMAINS[brand])
        if registered in allowed:
            return "brand"
    if is_top_domain(registered) and host in {registered, f"www.{registered}"}:
        return "top_domain"
    return ""


def is_known_legitimate_host(url: str) -> bool:
    """True when the URL host is covered by a static brand or top-domain KB."""
    return bool(trusted_host_source(url))


def extract_url_v2_features(url: str) -> dict[str, float]:
    parts = urlsplit(_safe_url(url))
    host = (parts.hostname or "").lower()
    path = parts.path or ""
    query = parts.query or ""
    labels = [label for label in host.split(".") if label]
    registered = _registered_domain(host)
    subdomains = labels[:-2] if len(labels) >= 3 else []
    # ``www`` is navigation noise, not a real subdomain for risk purposes.
    subdomains = [label for label in subdomains if label != "www"]
    path_segments = [segment for segment in path.split("/") if segment]
    query_pairs = parse_qsl(query, keep_blank_values=True)
    query_keys = [key.lower() for key, _ in query_pairs]
    query_values = [value for _, value in query_pairs]
    haystack = f"{host} {path} {query}".lower()

    try:
        port = parts.port
    except ValueError:
        port = None

    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip_host = 1.0
    except ValueError:
        is_ip_host = 0.0

    brand_hits = _brand_hits(host, registered)
    allowed_domains = set()
    for brand in brand_hits:
        allowed_domains.update(BRAND_DOMAINS[brand])
    brand_mismatch = 1.0 if brand_hits and registered not in allowed_domains else 0.0

    features: dict[str, float] = {
        "url_length": float(len(str(url or ""))),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "dot_count": float(host.count(".") + path.count(".")),
        "host_hyphen_count": float(host.count("-")),
        "underscore_count": float(haystack.count("_")),
        "digit_ratio": float(sum(char.isdigit() for char in haystack) / max(len(haystack), 1)),
        "alpha_ratio": float(sum(char.isalpha() for char in haystack) / max(len(haystack), 1)),
        "entropy": float(_entropy(host + path)),
        "max_label_length": float(max((len(label) for label in labels), default=0)),
        "subdomain_count": float(len(subdomains)),
        "path_depth": float(len(path_segments)),
        "query_param_count": float(len(query_pairs)),
        "long_id_in_path": float(bool(re.search(r"(?:\d{6,}|[a-f0-9]{16,})", path, re.IGNORECASE))),
    }
    for name, tokens in URL_TOKENS.items():
        features[name] = float(any(token in haystack for token in tokens))
    features.update({
        "brand_token_in_host": float(bool(brand_hits)),
        "brand_domain_mismatch": brand_mismatch,
        "has_credentials": float(bool(parts.username or parts.password or "@" in parts.netloc)),
        "is_ip_host": is_ip_host,
        "is_idn": float(any(ord(char) > 127 for char in host)),
        "non_standard_port": float(port is not None and port not in {80, 443}),
        "shortener": float(registered in SHORTENERS),
        "scheme_is_http": float(parts.scheme == "http"),
        "query_has_redirect": float(any(
            key in REDIRECT_KEYS and ("http" in value.lower() or "//" in value)
            for key, value in query_pairs
        )),
        "host_has_prefix_hyphen": float(any(label.startswith("-") for label in labels)),
        "host_has_suffix_hyphen": float(any(label.endswith("-") for label in labels)),
        "label_hyphen_ratio": float(host.count("-") / max(len(host), 1)),
        "query_value_long": float(any(len(value) > 32 for value in query_values)),
        "tld_high_risk": float(registered.rsplit(".", 1)[-1] in HIGH_RISK_TLDS),
        "path_has_executable_ext": float(path.lower().endswith((".exe", ".scr", ".js", ".vbs", ".bat"))),
    })

    # Path-only statistics and domain-shape features. The old ``entropy`` field
    # mixes host and path; separating them helps the structural model tell a
    # long documentation path apart from a random-looking attacker host.
    suffix = registered.rsplit(".", 1)[-1] if "." in registered else registered
    sub_labels = [label for label in subdomains if label != "www"]
    features.update({
        "tld_common": float(suffix in COMMON_TLDS or registered in COMMON_TLDS),
        "tld_length": float(len(suffix)),
        "subdomain_max_len": float(max((len(label) for label in sub_labels), default=0)),
        "subdomain_total_len": float(sum(len(label) for label in sub_labels)),
        "path_entropy": _entropy(path),
        "path_digit_ratio": float(sum(char.isdigit() for char in path) / max(len(path), 1)),
        "path_alpha_ratio": float(sum(char.isalpha() for char in path) / max(len(path), 1)),
        "path_is_slash": float(path == "/"),
        "host_label_count": float(len(labels)),
        "registered_domain_len": float(len(registered)),
        "sld_len": float(len(_TLD(host).domain or registered)),
    })
    return features


def feature_vector(url: str) -> list[float]:
    values = extract_url_v2_features(url)
    return [float(values.get(name, 0.0)) for name in URL_V2_FEATURE_NAMES]


def top_char_contributions(url: str, char_model, top_k: int = 3, char_view: str = "host_path") -> list[dict]:
    """Positive char n-gram contributions from the linear model."""
    try:
        vectorizer = char_model.named_steps["tfidf"]
        classifier = char_model.named_steps["clf"]
        matrix = vectorizer.transform([normalize_char_input(url, char_view)])
        coefficients = classifier.coef_[0]
        scores = matrix.multiply(coefficients).toarray()[0]
        indices = scores.argsort()[::-1][:top_k]
        terms = vectorizer.get_feature_names_out()
        return [
            {"ngram": str(terms[index]), "contribution": round(float(scores[index]), 4)}
            for index in indices if scores[index] > 0
        ]
    except Exception:
        return []


def reason_codes(features: dict[str, float], top_k: int = 3, url: str | None = None) -> list[dict]:
    """Reason codes backed by actually present structural features."""
    trusted = is_known_legitimate_host(url) if url else False
    if trusted:
        return []
    active = []
    for name, value in features.items():
        code = REASON_CODES.get(name)
        if not code or not value:
            continue
        if name == "subdomain_count" and value < 2:
            continue
        if name == "long_id_in_path" and trusted:
            continue
        active.append({"code": code, "feature": name, "value": float(value)})
    active.sort(key=lambda item: item["value"], reverse=True)
    return active[:top_k]


def explain_url_v2(
    url: str,
    features: dict[str, float],
    probability: float,
    char_model=None,
    threshold: float = 0.5,
    char_view: str = "host_path",
) -> dict:
    reasons = reason_codes(features, url=url)
    codes = [item["code"] for item in reasons]
    ngrams = top_char_contributions(url, char_model, char_view=char_view) if char_model is not None else []
    descriptions = [
        REASON_DESCRIPTIONS_RU.get(code, code) for code in codes
    ]
    if probability >= threshold:
        lead = f"Классический URL-классификатор: вероятность фишинга {probability:.0%}."
        if descriptions:
            text = lead + " Факторы: " + ", ".join(descriptions) + "."
        elif ngrams:
            tokens = ", ".join(item["ngram"] for item in ngrams[:2])
            text = lead + f" Наибольший вклад дали символы: {tokens}."
        else:
            text = lead + " Решение основано на статистике структуры адреса."
    else:
        text = f"Классический URL-классификатор: признаков фишинга не нашёл (вероятность {probability:.0%})."
    return {
        "explanation_ru": text,
        "reason_codes": codes,
        "top_features": reasons,
        "top_ngrams": ngrams,
    }
