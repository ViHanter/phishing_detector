import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from .html_parser import HtmlFeatures, parse_html

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


@dataclass
class AttachmentFeatures:
    name: str = ""
    content_type: str = ""
    size: int = 0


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


def parse_eml(raw: bytes) -> EmlFeatures:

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

        # группа: вложения - файлы приписанные к письму
        if part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True)
            f.attachments.append(
                AttachmentFeatures(
                    name=part.get_filename() or "",
                    content_type=part.get_content_type(),
                    size=len(payload) if payload else 0,
                )
            )
            continue

        if part.get_content_type() == "text/plain":
            try:
                f.text_plain += part.get_content()
            except Exception as e:
                f.errors.append(f"text decode error {e}")

        elif part.get_content_type() == "text/html":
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
