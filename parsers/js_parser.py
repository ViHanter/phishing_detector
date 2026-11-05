import hashlib
import math
import re
from dataclasses import dataclass, field

ENTROPY_OBFUSCATION_THRESHOLD = 5.2  # признак: выше - подозреваем обфускацию
BLOB_MIN_LENGTH = 200  # признак: длинные блобы base64/hex, короткие - это просто текст

BLOB_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}|[0-9a-fA-F]{200,}")
URL_RE = re.compile(r"https?://[^\s\"'`<>()\\]+")
HANDLER_RE = re.compile(r"addEventListener\s*\(\s*[\"']([\w:-]+)[\"']")


@dataclass
class JsFeatures:
    # 1 слой
    sha256: str = ""
    raw_size: int = 0
    entropy: float = 0.0
    blob_count: int = 0

    eval_count: int = 0
    dom_write_count: int = 0
    dom_build_count: int = 0
    network_call_count: int = 0
    storage_call_count: int = 0
    timer_count: int = 0

    event_handlers: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

    # 2 слой
    looks_obfuscated: bool = False
    writes_dom: bool = False
    defers_load: bool = False
    posts_input_data: bool = False
    checks_antibot: bool = False

    # ошибки
    errors: list[str] = field(default_factory=list)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0

    freq: dict[str, int] = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1

    entropy = 0.0
    for count in freq.values():
        prob = count / len(text)
        entropy -= prob * math.log2(prob)

    return entropy


def _findall(source: str, pattern: str) -> int:
    return len(re.findall(pattern, source, re.IGNORECASE))


def parse_js(source: str) -> JsFeatures:

    # 1 слой
    f = JsFeatures(raw_size=len(source))

    text = source.strip()

    if not text:
        f.errors.append("empty script")
        return f

    f.sha256 = hashlib.sha256(source.encode("utf-8", errors="replace")).hexdigest()

    f.entropy = _shannon_entropy(text)
    f.blob_count = len(BLOB_RE.findall(text))

    # группа: вызовы API - счётчики по группам
    f.eval_count = _findall(text, r"\b(?:eval|atob|unescape)\s*\(")
    f.eval_count += _findall(text, r"\bnew\s+Function\s*\(")
    f.dom_write_count = _findall(text, r"\binnerHTML\s*=[^=]")
    f.dom_write_count += _findall(text, r"\bouterHTML\s*=[^=]")
    f.dom_write_count += _findall(text, r"\bdocument\s*\.\s*write(?:ln)?\s*\(")
    f.dom_build_count = _findall(
        text, r"\b(?:createElement|appendChild|insertBefore|replaceChild)\b"
    )
    f.network_call_count = _findall(
        text, r"\bfetch\s*\(|\bXMLHttpRequest\b|\bsendBeacon\s*\("
    )
    f.storage_call_count = _findall(
        text,
        r"\b(?:localStorage|sessionStorage|indexedDB)\b|\bdocument\s*\.\s*cookie\b",
    )
    f.timer_count = _findall(text, r"\b(?:setTimeout|setInterval)\s*\(")

    # группа: обработчики событий и url-литералы в коде
    f.event_handlers = list(dict.fromkeys(HANDLER_RE.findall(text)))
    f.urls = list(dict.fromkeys(URL_RE.findall(text)))

    # 2 слой

    # признак: длинные блобы в связке с исполнением строк или высокая энтропия - классическая обфускация
    if f.entropy >= ENTROPY_OBFUSCATION_THRESHOLD:
        f.looks_obfuscated = True
    if f.blob_count >= 1 and f.eval_count >= 1:
        f.looks_obfuscated = True

    # признак: скрипт строит или перезаписывает DOM в рантайме
    if f.dom_write_count + f.dom_build_count > 0:
        f.writes_dom = True

    # признак: отложенная работа по таймеру или по событию загрузки
    if f.timer_count > 0 or any(
        name in f.event_handlers for name in ("load", "DOMContentLoaded")
    ):
        f.defers_load = True

    # признак: обработчики ввода/отправки + сетевой вызов - вероятная передача данных формы на сторону (FormData или fetch из обработчика)
    input_events = {"submit", "input", "change", "keyup"}
    if any(name in f.event_handlers for name in input_events) and (
        f.network_call_count > 0 or "FormData" in text
    ):
        f.posts_input_data = True

    # признак: скрипт проверяет признаки анализа/автоматизации
    antibots = ("navigator.webdriver", "webdriver", "phantomjs", "selenium", "headless")
    lower_text = text.lower()
    f.checks_antibot = any(token in lower_text for token in antibots)

    return f


def aggregate_jfeatures(parts: list[JsFeatures]) -> JsFeatures:
    f = JsFeatures()

    for part in parts:
        f.entropy = max(f.entropy, part.entropy)
        f.raw_size += part.raw_size
        f.blob_count += part.blob_count
        f.eval_count += part.eval_count
        f.dom_write_count += part.dom_write_count
        f.dom_build_count += part.dom_build_count
        f.network_call_count += part.network_call_count
        f.storage_call_count += part.storage_call_count
        f.timer_count += part.timer_count
        f.event_handlers = list(
            dict.fromkeys(f.event_handlers + part.event_handlers)
        )
        f.urls = list(dict.fromkeys(f.urls + part.urls))
        f.looks_obfuscated = f.looks_obfuscated or part.looks_obfuscated
        f.writes_dom = f.writes_dom or part.writes_dom
        f.defers_load = f.defers_load or part.defers_load
        f.posts_input_data = f.posts_input_data or part.posts_input_data
        f.checks_antibot = f.checks_antibot or part.checks_antibot
        f.errors.extend(part.errors)

    return f


if __name__ == "__main__":
    import json
    import sys
    from dataclasses import asdict

    if len(sys.argv) != 2:
        print("usage: python -m parsers.js_parser <FILE>", file=sys.stderr)
        sys.exit(2)

    with open(sys.argv[1], encoding="utf-8") as fh:
        source = fh.read()

    print(json.dumps(asdict(parse_js(source)), ensure_ascii=False, indent=2))
