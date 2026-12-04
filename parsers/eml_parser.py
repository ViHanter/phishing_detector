import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from .html_parser import HtmlFeatures, parse_html

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)

MAX_EML_DEPTH = 3
MAX_NESTED_BYTES = 20_000_000


@dataclass
class AttachmentFeatures:
    name: str = ""
    content_type: str = ""
    size: int = 0
    sha256: str = ""
    # Result of a recursive, depth-limited analysis of the attachment.
    nested_type: str = ""
    nested_flags: list[str] = field(default_factory=list)
    depth: int = 0


@dataclass
class EmlFeatures:
    # 1 слой
    sha256: str = ""
    raw_size: int = 0

    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    subject: str = ""
    message_id: str = ""
    date: str = ""
    received_count: int = 0
    auth_results: str = ""

    text_plain: str = ""
    text_urls: list[str] = field(default_factory=list)
    body_html: HtmlFeatures = field(default_factory=HtmlFeatures)

    attachments: list[AttachmentFeatures] = field(default_factory=list)

    # 2 слой
    reply_to_domain_mismatch: bool = False

    # ошибки
    errors: list[str] = field(default_factory=list)


def _analyze_attachment(
    payload: bytes, name: str, content_type: str, depth: int
) -> AttachmentFeatures:
    """Depth-limited recursive analysis of a single MIME attachment.

    Nested emails (``message/rfc822``), PDF, Office and archive attachments are
    inspected with the same static parsers used by the top-level dispatcher.
    Only compact flags are stored, so the feature object stays JSON-serialisable
    and bounded in size.
    """
    attachment = AttachmentFeatures(
        name=name,
        content_type=content_type,
        size=len(payload) if payload else 0,
        depth=depth,
    )
    if not payload:
        return attachment

    attachment.sha256 = hashlib.sha256(payload).hexdigest()
    if depth >= MAX_EML_DEPTH or len(payload) > MAX_NESTED_BYTES:
        attachment.nested_flags.append("depth_limit")
        return attachment

    is_eml = content_type == "message/rfc822" or name.lower().endswith(".eml")

    try:
        if is_eml:
            nested = parse_eml(payload, _depth=depth + 1)
            attachment.nested_type = "eml"
            if nested.reply_to_domain_mismatch:
                attachment.nested_flags.append("EML_REPLY_TO_MISMATCH")
            if "fail" in nested.auth_results.lower():
                attachment.nested_flags.append("EML_AUTH_FAIL")
            for child in nested.attachments:
                attachment.nested_flags.extend(child.nested_flags)
            if nested.body_html.cross_domain_action:
                attachment.nested_flags.append("HTML_CROSS_DOMAIN_ACTION")
            return attachment

        if payload.startswith(b"%PDF-"):
            from .pdf_parser import parse_pdf

            nested = parse_pdf(payload)
            attachment.nested_type = "pdf"
            if nested.has_javascript:
                attachment.nested_flags.append("PDF_JS")
            return attachment

        if payload.startswith(b"PK\x03\x04"):
            import zipfile
            from io import BytesIO

            names: list[str] = []
            try:
                names = zipfile.ZipFile(BytesIO(payload)).namelist()
            except Exception:
                names = []

            if "[Content_Types].xml" in names:
                from .office_parser import parse_office

                nested = parse_office(payload)
                attachment.nested_type = "office"
                if nested.has_macros:
                    attachment.nested_flags.append("OFFICE_MACROS")
            else:
                from .archive_parser import parse_archive

                nested = parse_archive(payload)
                attachment.nested_type = "archive"
                if nested.has_path_traversal:
                    attachment.nested_flags.append("ARCHIVE_PATH_TRAVERSAL")
                if nested.qr_codes:
                    attachment.nested_flags.append("QR_EMBEDDED_URL")
            return attachment

        if payload.startswith((b"Rar!", b"7z\xbc\xaf\x27\x1c")):
            from .archive_parser import parse_archive

            nested = parse_archive(payload)
            attachment.nested_type = "archive"
            if nested.has_path_traversal:
                attachment.nested_flags.append("ARCHIVE_PATH_TRAVERSAL")
            if nested.qr_codes:
                attachment.nested_flags.append("QR_EMBEDDED_URL")
    except Exception as exc:
        attachment.nested_flags.append(f"analysis_error:{type(exc).__name__}")

    return attachment


def parse_eml(raw: bytes, _depth: int = 0) -> EmlFeatures:

    # 1 слой - базовые характеристики
    f = EmlFeatures(
        sha256=hashlib.sha256(raw).hexdigest() if raw else "", raw_size=len(raw)
    )

    if not raw.strip():
        f.errors.append("empty eml")
        return f

    try:
        # парсим из байтов: при разборе из str python превращает 8-битные
        # не-ascii текстовые части в \uXXXX-эскейпы
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as e:
        f.errors.append(f"eml parse error {e}")
        return f

    f.from_addr = parseaddr(str(msg.get("From", "")))[1]
    f.reply_to = parseaddr(str(msg.get("Reply-To", "")))[1]
    f.return_path = str(msg.get("Return-Path", ""))
    f.subject = str(msg.get("Subject", ""))
    f.message_id = str(msg.get("Message-ID", ""))
    f.date = str(msg.get("Date", ""))
    f.received_count = len(msg.get_all("Received") or [])
    f.auth_results = str(msg.get("Authentication-Results", ""))

    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue

        content_type = part.get_content_type()
        disposition = part.get_content_disposition()
        filename = part.get_filename() or ""

        # группа: вложения - файлы приписанные к письму; разбираются рекурсивно
        if disposition == "attachment" or content_type == "message/rfc822" or filename.lower().endswith(".eml"):
            payload = part.get_payload(decode=True)
            if payload is None and content_type == "message/rfc822":
                nested_msg = part.get_payload()
                if nested_msg is not None:
                    payload = nested_msg.as_bytes()
            f.attachments.append(
                _analyze_attachment(
                    payload or b"", filename, content_type, _depth
                )
            )
            continue

        if content_type == "text/plain":
            try:
                f.text_plain += part.get_content()
            except Exception as e:
                f.errors.append(f"text decode error {e}")

        elif content_type == "text/html":
            # признак: html-часть письма разбирается реюзом html_parser
            try:
                f.body_html = parse_html(part.get_content())
            except Exception as e:
                f.errors.append(f"html decode error {e}")

    # группа: url из текстовой части (html-ссылки уже внутри body_html)
    f.text_urls = list(dict.fromkeys(URL_RE.findall(f.text_plain)))

    # 2 слой - фишинг-признаки

    # признак: Reply-To ведёт на домен, чужой для From - классика фишинга
    from_domain = f.from_addr.split("@")[-1].lower() if "@" in f.from_addr else ""
    reply_domain = f.reply_to.split("@")[-1].lower() if "@" in f.reply_to else ""
    if from_domain and reply_domain:
        f.reply_to_domain_mismatch = reply_domain != from_domain

    return f


if __name__ == "__main__":
    import json
    import sys
    from dataclasses import asdict

    if len(sys.argv) != 2:
        print("usage: python -m parsers.eml_parser <FILE>", file=sys.stderr)
        sys.exit(2)

    with open(sys.argv[1], "rb") as fh:
        raw = fh.read()

    print(json.dumps(asdict(parse_eml(raw)), ensure_ascii=False, indent=2))
