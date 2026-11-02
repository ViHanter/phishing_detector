from dataclasses import dataclass, field
from urllib.parse import urlsplit, parse_qsl
import ipaddress
from pathlib import Path

import tldextract

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=[])
_DATA_DIR = Path(__file__).resolve().parent / "data"
URL_SHORTENERS_FILE = _DATA_DIR / "url_shorteners.txt"

url_shorteners: set[str] = set()
if URL_SHORTENERS_FILE.exists():
    for line in URL_SHORTENERS_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            url_shorteners.add(line.lower())


@dataclass
class UrlFeatures:
    # 1 слой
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

    # 2 слой
    is_ip_host: bool = False
    is_idn: bool = False
    idn_labels: list[str] = field(default_factory=list)
    shortener: str = ""
    has_credentials: bool = False
    non_standard_port: bool = False

    url_length: int = 0
    subdomain_count: int = 0
    path_depth: int = 0


def parse_url(raw: str) -> UrlFeatures:

    # 1 слой - базовые характеристики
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

    # 2 слой - фишинг-признаки

    # признак: хост - это IP адрес, а не доменное имя
    try:
        ipaddress.ip_address(parts.hostname or "")
        f.is_ip_host = True
    except ValueError:
        pass

    # признак: интернационализированный домен
    if parts.hostname:
        for label in parts.hostname.split("."):
            if label.lower().startswith("xn--") or not label.isascii():
                f.is_idn = True
                f.idn_labels.append(label)

    # признак: домен совпадает с одним из известных сокращений
    if f"{ext.domain}.{ext.suffix}" in url_shorteners:
        f.shortener = f"{ext.domain}.{ext.suffix}"

    # признак: в netloc есть user:pass@
    if "@" in f.netloc:
        f.has_credentials = True

    # признак: не стандартный порт
    if f.port is not None and f.port not in (80, 443):
        f.non_standard_port = True

    f.url_length = len(f.raw)
    f.subdomain_count = len(f.subdomain_labels)
    f.path_depth = len(f.path_segments)

    return f


if __name__ == "__main__":
    import json
    import sys
    from dataclasses import asdict

    if len(sys.argv) != 2:
        print("usage: python -m parsers.url_parser <URL>", file=sys.stderr)
        sys.exit(2)

    features = parse_url(sys.argv[1])
    print(json.dumps(asdict(features), ensure_ascii=False, indent=2))
