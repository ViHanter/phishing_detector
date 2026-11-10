import re
import zipfile
from io import BytesIO
from parsers import (
    url_parser,
    html_parser,
    eml_parser,
    pdf_parser,
    office_parser,
    archive_parser,
    qr_parser,
    js_parser,
)

def detect_and_parse(data: bytes, filename: str = "", base_url: str = ""):
    if not data:
        return "empty", {}, ["empty data"]

    # 1. Бинарные форматы
    if data.startswith(b"%PDF-"):
        f = pdf_parser.parse_pdf(data)
        return "pdf", f, f.errors

    if data.startswith(b"PK\x03\x04"):
        try:
            if "[Content_Types].xml" in zipfile.ZipFile(BytesIO(data)).namelist():
                f = office_parser.parse_office(data)
                return "office", f, f.errors
            else:
                f = archive_parser.parse_archive(data)
                return "archive", f, f.errors
        except Exception:
            pass

    if data.startswith(b"Rar!") or data.startswith(b"7z\xbc\xaf\x27\x1c"):
        f = archive_parser.parse_archive(data)
        return "archive", f, f.errors

    # 2. Текстовые форматы
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="ignore")

    if "MIME-Version:" in text[:2048] or "From:" in text[:2048]:
        f = eml_parser.parse_eml(data)
        return "eml", f, f.errors

    if any(
        tag in text.lower()
        for tag in ("<html", "<body", "<form", "<script", "<div", "<base")
    ):
        f = html_parser.parse_html(text, base_url)
        return "html", f, f.errors

    if text.startswith("http://") or text.startswith("https://"):
        f = url_parser.parse_url(text.strip())
        return "url", f, f.errors

    if filename.lower().endswith(".js") or re.search(
        r"\b(?:function|var|const|let)\b", text
    ):
        f = js_parser.parse_js(text)
        return "js", f, f.errors

    # 3. Картинки (QR)
    f = qr_parser.parse_qr(data)
    return "qr", f, f.errors