from dataclasses import dataclass, field
from urllib.parse import urlsplit, parse_qsl

import tldextract

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=[])


@dataclass
class UrlFeatures:
    raw: str = ""
    path: str = ""
    netloc: str = ""
    suffix: str = ""
    hostname: str | None = None
    scheme: str = ""
    port: int | None = None
    query: str = ""
    fragment: str = ""
    domain: str = ""
    subdomain_labels: list[str] = field(default_factory=list)
    path_segments: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    query_params: dict[str, str] = field(default_factory=dict)


def parse_url(raw: str) -> UrlFeatures:
    f = UrlFeatures(raw=raw)
    text = raw.strip()

    if not text:
        f.errors.append("empty url")
        return f

    try:
        parts = urlsplit(text)
    except ValueError as e:
        f.errors.append(f"urlsplit error {e}")
        return f

    f.path = parts.path
    f.scheme = parts.scheme
    f.netloc = parts.netloc
    f.query = parts.query
    f.fragment = parts.fragment
    f.hostname = parts.hostname

    try:
        f.port = parts.port
    except ValueError as e:
        f.port = None
        f.errors.append(f"bad port: {e}")

    f.path_segments = [seq for seq in parts.path.split("/") if seq != "." and seq]
    f.query_params = dict(parse_qsl(parts.query, keep_blank_values=True))

    ext = _TLD_EXTRACTOR(text)
    f.domain = ext.domain or ""
    f.suffix = ext.suffix or ""
    f.subdomain_labels = [x for x in ext.subdomain.split(".") if x]
    if not ext.domain and not parts.hostname:
        f.errors.append("no host")

    return f
