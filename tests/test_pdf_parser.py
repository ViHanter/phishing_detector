from pathlib import Path

from parsers.pdf_parser import PdfFeatures, parse_pdf

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_links_and_attachments() -> None:
    f = parse_pdf((FIXTURES / "phishing_doc.pdf").read_bytes())

    assert isinstance(f, PdfFeatures)
    assert f.errors == []
    assert f.links == ["https://evil.ru/steal"]
    assert f.embedded_files == ["payload.txt"]
    assert f.page_count == 1
    assert f.open_action_present is False
    assert f.has_javascript is False
    assert f.has_xfa is False
    assert f.qr_codes == []


def test_open_action_javascript() -> None:
    f = parse_pdf((FIXTURES / "js_doc.pdf").read_bytes())

    assert f.errors == []
    assert f.open_action_present is True
    assert f.has_javascript is True


def test_qr_from_page_images() -> None:
    f = parse_pdf((FIXTURES / "qr_doc.pdf").read_bytes())

    assert f.errors == []
    assert f.page_count == 2
    # обе страницы - обычный и инвертированный код с одним url
    assert f.qr_codes == ["https://evil.ru/phish", "https://evil.ru/phish"]


def test_broken_pdf() -> None:
    f = parse_pdf(b"%PDF-1.4 garbage")

    assert isinstance(f, PdfFeatures)
    assert f.errors != []
    assert f.page_count == 0
    assert f.links == []
    assert f.sha256 != ""


def test_not_pdf() -> None:
    f = parse_pdf(b"just some text")

    assert f.errors == ["not a pdf"]
    assert f.page_count == 0


def test_empty_bytes() -> None:
    f = parse_pdf(b"")

    assert f.errors == ["empty pdf"]
    assert f.sha256 == ""
    assert f.raw_size == 0
