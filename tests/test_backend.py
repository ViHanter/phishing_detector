from pathlib import Path

from backend.adapters import scan_payload, to_check_request
from parsers.dispatcher import dispatch, dispatch_file

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def kind_of(name: str):
    return dispatch_file(FIXTURES / name)


def test_html_result_has_password_flag() -> None:
    result = dispatch_file(FIXTURES / "phish_login.html")
    payload = scan_payload(result, page_url="https://bank.example/login")

    assert payload is not None
    assert payload["source_url"] == "https://bank.example/login"
    assert payload["has_password_form"] is True
    assert payload["detected_brand"] is None


def test_html_without_page_url_is_skipped() -> None:
    # страница-вложение без известного своего url - нечего грузить в базу
    payload = scan_payload(dispatch_file(FIXTURES / "phish_login.html"))

    assert payload is None


def test_eml_result_takes_first_link_and_form_flag() -> None:
    payload = scan_payload(dispatch_file(FIXTURES / "sample.eml"))

    assert payload is not None
    # html-часть письма: первая ссылка из body_html
    assert payload["source_url"] == "https://sber-secure-pay.ru/verify?id=993"
    assert payload["has_password_form"] is True


def test_pdf_result_takes_first_annotation() -> None:
    payload = scan_payload(dispatch_file(FIXTURES / "phishing_doc.pdf"))

    assert payload is not None
    assert payload["source_url"] == "https://evil.ru/steal"


def test_qr_result_takes_decoded_url() -> None:
    payload = scan_payload(dispatch_file(FIXTURES / "evil_qr.png"))

    assert payload is not None
    assert payload["source_url"] == "https://evil.ru/phish"


def test_zip_result_takes_qr_from_archive() -> None:
    payload = scan_payload(dispatch_file(FIXTURES / "evil.zip"))

    assert payload is not None
    assert payload["source_url"] == "https://evil.ru/phish"


def test_png_without_qr_is_skipped() -> None:
    # картинка без кода - в базу знаний грузить нечего
    payload = scan_payload(dispatch(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8, "blank.png"))

    assert payload is None


def test_check_request_body() -> None:
    assert to_check_request("https://x.ru") == {"url": "https://x.ru"}
