import hashlib
import re
import time
import zipfile
from dataclasses import asdict, dataclass, field
from io import BytesIO
from pathlib import Path

from .archive_parser import parse_archive
from .eml_parser import parse_eml
from .html_parser import parse_html
from .js_parser import parse_js
from .office_parser import parse_office
from .pdf_parser import parse_pdf
from .qr_parser import parse_qr
from .url_parser import parse_url

PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR_MAGIC = b"Rar!"
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\xae\x1a"

IMAGE_MAGICS = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"BM",
    b"II*\x00",
    b"MM\x00*",
)

URL_LINE_RE = re.compile(r"^https?://\S+$", re.IGNORECASE)
HTML_SNIPPET_RE = re.compile(
    r"<(?:!doctype|html|head|body|script|form|div|iframe|meta|title)\b", re.IGNORECASE
)
JS_SNIPPET_RE = re.compile(
    r"\b(?:function|var|let|const|import|window\.|document\.|=>)\b"
)
EML_HEADER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9\-]{1,40}:\s")

# если по содержимому тип не понятен - доверяем расширению файла
EXT_KINDS: dict[str, str] = {
    ".pdf": "pdf",
    ".docx": "office",
    ".xlsx": "office",
    ".pptx": "office",
    ".doc": "office",
    ".xls": "office",
    ".ppt": "office",
    ".zip": "archive",
    ".7z": "archive",
    ".rar": "archive",
    ".png": "qr",
    ".jpg": "qr",
    ".jpeg": "qr",
    ".gif": "qr",
    ".bmp": "qr",
    ".tif": "qr",
    ".tiff": "qr",
    ".eml": "eml",
    ".html": "html",
    ".htm": "html",
    ".js": "js",
}


@dataclass
class DispatchResult:
    source: str = ""
    kind: str = ""

    sha256: str = ""
    raw_size: int = 0

    # 1 слой: всё, что вернул профильный экстрактор, включая его errors внутри
    features: dict[str, object] = field(default_factory=dict)

    errors: list[str] = field(default_factory=list)


def _looks_eml(text: str) -> bool:
    first_lines = [line for line in text.splitlines() if line.strip()][:1]
    for line in first_lines:
        return bool(EML_HEADER_RE.match(line))
    return False


def _looks_url_list(text: str) -> bool:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return False
    return all(URL_LINE_RE.match(line) for line in lines)


def _detect_kind(data: bytes, source: str) -> str:

    # бинарные форматы узнаём по сигнатуре, содержимое сильно надёжнее имени
    if data.startswith(PDF_MAGIC):
        return "pdf"

    if data.startswith(ZIP_MAGIC):
        # наш ooxml-документ подбирает только office parser (у него общая регистрация)
        try:
            with zipfile.ZipFile(BytesIO(data)) as package:
                if "[Content_Types].xml" in package.namelist():
                    return "office"
        except Exception:
            # битый zip - не отличаем пакет от архива, пусть playlist решит archive
            pass
        return "archive"

    if data.startswith(SEVENZ_MAGIC) or data.startswith(RAR_MAGIC):
        return "archive"

    if data.startswith(OLE_MAGIC):
        # старые Office-форматы: office отдаст "not a zip", но факт видно
        return "office"

    for magic in IMAGE_MAGICS:
        if data.startswith(magic):
            return "qr"

    # сигнатур нет - пробуем расширение файла
    ext = Path(source).suffix.lower()
    if ext in EXT_KINDS:
        return EXT_KINDS[ext]

    # сигнал по содержимому техтем
    text = data.decode("utf-8", errors="replace")
    if _looks_url_list(text):
        return "url"
    if _looks_eml(text):
        return "eml"
    snippet = text[:4096]
    if HTML_SNIPPET_RE.search(snippet):
        return "html"
    if JS_SNIPPET_RE.search(snippet):
        return "js"

    return ""


def dispatch(data: bytes, source: str = "") -> DispatchResult:
    f = DispatchResult(source=source, raw_size=len(data))

    if data:
        f.sha256 = hashlib.sha256(data).hexdigest()
    else:
        f.errors.append("empty object")
        return f

    kind = _detect_kind(data, source)
    if not kind:
        f.errors.append("unsupported object")
        return f

    f.kind = kind

    if kind == "pdf":
        features = parse_pdf(data)
    elif kind == "office":
        features = parse_office(data)
    elif kind == "archive":
        features = parse_archive(data)
    elif kind == "qr":
        features = parse_qr(data)
    elif kind == "eml":
        features = parse_eml(data)
    elif kind == "html":
        features = parse_html(data.decode("utf-8", errors="replace"))
    elif kind == "js":
        features = parse_js(data.decode("utf-8", errors="replace"))
    elif kind == "url":
        lines = [
            line.strip()
            for line in data.decode("utf-8", errors="replace").splitlines()
            if line.strip()
        ]
        f.features["urls"] = [asdict(parse_url(line)) for line in lines]
        return f
    else:
        f.errors.append("unsupported object")
        return f

    f.features = asdict(features)

    return f


def dispatch_file(path: Path) -> DispatchResult:
    source = path.as_posix()

    try:
        data = path.read_bytes()
    except Exception as e:
        f = DispatchResult(source=source)
        f.errors.append(f"file read error {e}")
        return f

    return dispatch(data, source)


def dispatch_directory(directory: Path) -> list[DispatchResult]:
    results = []

    for path in sorted(directory.rglob("*")):
        if path.is_file():
            results.append(dispatch_file(path))

    return results


if __name__ == "__main__":
    import json
    import sys

    args = sys.argv[1:]
    if not args:
        print(
            "usage: python -m parsers.dispatcher <FILE> | <DIR> --out <JSONL>",
            file=sys.stderr,
        )
        sys.exit(2)

    if len(args) == 1:
        result = dispatch_file(Path(args[0]))
        print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
        sys.exit(0)

    if len(args) == 3 and args[1] == "--out":
        directory = Path(args[0])
        out_path = Path(args[2])
        count = 0
        with out_path.open("w", encoding="utf-8") as fh:
            for path in sorted(directory.rglob("*")):
                if not path.is_file():
                    continue
                started = time.perf_counter()
                result = dispatch_file(path)
                elapsed_ms = (time.perf_counter() - started) * 1000
                # журнал хода анализа: файл, тип, время, ошибки
                print(
                    f"{result.source} kind={result.kind or 'unknown'} "
                    f"time_ms={elapsed_ms:.1f}",
                    file=sys.stderr,
                )
                fh.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")
                count += 1
        print(f"processed {count} objects -> {out_path}", file=sys.stderr)
        sys.exit(0)

    print(
        "usage: python -m parsers.dispatcher <FILE> | <DIR> --out <JSONL>",
        file=sys.stderr,
    )
    sys.exit(2)
