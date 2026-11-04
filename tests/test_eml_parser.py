from pathlib import Path

from parsers.eml_parser import EmlFeatures, parse_eml

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_phishing_letter() -> None:
    raw = (FIXTURES / "sample.eml").read_bytes()
    f = parse_eml(raw)

    assert isinstance(f, EmlFeatures)
    assert f.errors == []
    assert f.from_addr == "support@sber-secure.ru"
    assert f.reply_to == "support-reply@evil-mail.ru"
    assert f.return_path == "<bounce@evil-mail.ru>"
    assert f.subject == "Необходимо подтвердить счёт"
    assert f.message_id == "<20261104091501.7a2b1c@mail.example.com>"
    assert f.received_count == 0
    assert "spf=fail" in f.auth_results

    # текстовая часть: url вытащен регуляркой
    assert f.text_urls == ["https://sber-secure-pay.ru/verify?id=993"]

    # html-часть разобрана реюзом html_parser
    assert f.body_html.title == "Подтверждение счёта"
    assert f.body_html.forms[0].action_resolved == "https://evil.ru/pay"
    assert f.body_html.password_capture is True

    # вложение: имя, тип, размер
    assert len(f.attachments) == 1
    att = f.attachments[0]
    assert att.name == "invoice.pdf"
    assert att.content_type == "application/pdf"
    assert att.size == len(b"stub payload bytes")

    # 2 слой: Reply-To ведёт на чужой домен
    assert f.reply_to_domain_mismatch is True


def test_matching_reply_to() -> None:
    raw = (
        "From: Alice <alice@example.com>\n"
        "Reply-To: bob@example.com\n"
        "Subject: hi\n"
        "\n"
        "body\n"
    )
    f = parse_eml(raw.encode("utf-8"))

    assert f.errors == []
    assert f.from_addr == "alice@example.com"
    assert f.reply_to == "bob@example.com"
    assert f.reply_to_domain_mismatch is False


def test_broken_letter() -> None:
    # не письмо вовсе - parser не падает и выдаёт пустые факты
    f = parse_eml(b"hello, not an email")

    assert isinstance(f, EmlFeatures)
    assert f.subject == ""
    assert f.attachments == []
    assert f.text_urls == []
    assert f.reply_to_domain_mismatch is False


def test_empty_bytes() -> None:
    f = parse_eml(b"")

    assert f.errors == ["empty eml"]
    assert f.sha256 == ""
    assert f.raw_size == 0
