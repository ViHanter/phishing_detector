"""Regression tests for the combined verdict policy and brand matching."""
from pathlib import Path

from core.pipeline import analyze_object
from core.schemas import Reason
from core.verdict import compute_verdict

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_single_reason_is_never_phishing():
    assert compute_verdict([Reason("PDF_JS", "phishing")]) == "suspicious"
    assert compute_verdict([Reason("HTML_CROSS_DOMAIN_ACTION", "phishing")]) == "suspicious"
    assert compute_verdict([Reason("QR_EMBEDDED_URL", "suspicious")]) == "suspicious"
    assert compute_verdict([]) == "clean"


def test_independent_categories_can_reach_phishing():
    reasons = [
        Reason("HTML_CROSS_DOMAIN_ACTION", "phishing"),
        Reason("HTML_PASSWORD_CAPTURE", "suspicious"),
        Reason("HTML_META_REFRESH", "suspicious"),
    ]
    assert compute_verdict(reasons) == "phishing"


def test_brand_mismatch_plus_exfiltration_is_phishing():
    reasons = [
        Reason("BRAND_DOMAIN_MISMATCH", "phishing"),
        Reason("HTML_CROSS_DOMAIN_ACTION", "phishing"),
    ]
    assert compute_verdict(reasons) == "phishing"


def test_legit_external_sso_form_is_not_phishing():
    # A legitimate shop delegating authentication to an external SSO provider
    # must not be reported as phishing: there is no brand mismatch here.
    html = (
        "<!doctype html><html><head><title>Магазин</title></head><body>"
        '<form method="post" action="https://login.example-sso.com/auth">'
        '<input type="text" name="login">'
        '<input type="password" name="password">'
        "</form></body></html>"
    )
    result = analyze_object(
        html.encode("utf-8"), "shop.html", "https://shop.example.com/login"
    )
    assert result.verdict == "suspicious"
    assert "HTML_CROSS_DOMAIN_ACTION" in [r.code for r in result.reasons]
    assert "BRAND_DOMAIN_MISMATCH" not in [r.code for r in result.reasons]


def test_brand_mismatch_detected_on_phish_fixture():
    result = analyze_object(
        (FIXTURES / "phish_login.html").read_bytes(),
        "phish_login.html",
        "https://sberbank-clone.ru/login",
    )
    assert result.verdict == "phishing"
    assert "BRAND_DOMAIN_MISMATCH" in [r.code for r in result.reasons]
    assert result.features["brand"]["detected_brand"] == "Сбер"


def test_brand_keyword_on_legit_domain_is_not_mismatch():
    result = analyze_object(
        (FIXTURES / "phish_login.html").read_bytes(),
        "phish_login.html",
        "https://sberbank.ru/login",
    )
    assert "BRAND_DOMAIN_MISMATCH" not in [r.code for r in result.reasons]


def test_single_pdf_javascript_is_suspicious():
    result = analyze_object((FIXTURES / "js_doc.pdf").read_bytes(), "js_doc.pdf")
    assert result.verdict == "suspicious"
    assert "PDF_JS" in [r.code for r in result.reasons]


def _login_page(title: str, action: str) -> bytes:
    html = (
        "<!doctype html><html><head><title>{title}</title></head><body>"
        "<h1>{title}</h1>"
        '<form method="post" action="{action}">'
        '<input type="text" name="login">'
        '<input type="password" name="password">'
        "<button>Войти</button>"
        "</form></body></html>"
    ).format(title=title, action=action)
    return html.encode("utf-8")


def test_password_on_official_brand_domain_is_clean():
    # TZ 4.2.1/4.2.2: a login form on the brand's own curated domain is not a
    # phishing signal, even though it has a password field.
    cases = [
        (
            "Сбербанк Онлайн",
            "https://online.sberbank.ru/",
            "/online/login",
        ),
        (
            "Госуслуги",
            "https://esia.gosuslugi.ru/",
            "https://esia.gosuslugi.ru/login",
        ),
        (
            "Google",
            "https://accounts.google.com/",
            "/signin/v2/challenge",
        ),
        (
            "Т-Банк",
            "https://www.tbank.ru/",
            "/login",
        ),
    ]
    for title, base_url, action in cases:
        result = analyze_object(
            _login_page(title, action), "login.html", base_url
        )
        codes = [r.code for r in result.reasons]
        assert result.verdict == "clean", (base_url, result.verdict, codes)
        assert "HTML_PASSWORD_CAPTURE" not in codes


def test_brand_subdomain_form_to_apex_is_not_cross_domain():
    # A brand subdomain posting to its own apex is the same site (eTLD+1),
    # not exfiltration to a third party.
    result = analyze_object(
        _login_page("Сбербанк Онлайн", "https://sberbank.ru/online/login"),
        "login.html",
        "https://online.sberbank.ru/",
    )
    assert result.verdict == "clean"
    assert result.features["cross_domain_action"] is False
    assert "HTML_CROSS_DOMAIN_ACTION" not in [r.code for r in result.reasons]


def test_fake_brand_login_stays_phishing():
    cases = [
        ("Госуслуги", "https://gosuslugi-verify.example/", "https://collect.example.net/steal"),
        ("Ozon", "https://ozon-login.example/", "/login"),
    ]
    for title, base_url, action in cases:
        result = analyze_object(
            _login_page(title, action), "login.html", base_url
        )
        codes = [r.code for r in result.reasons]
        assert result.verdict == "phishing", (base_url, result.verdict, codes)
        assert "BRAND_DOMAIN_MISMATCH" in codes


def test_password_without_brand_stays_suspicious():
    # Generic login page with no known brand stays a conservative single
    # suspicious signal rather than a clean verdict.
    result = analyze_object(
        _login_page("Вход в личный кабинет", "/login"),
        "login.html",
        "https://portal.example.com/",
    )
    assert result.verdict == "suspicious"
    assert "HTML_PASSWORD_CAPTURE" in [r.code for r in result.reasons]
    assert "BRAND_DOMAIN_MISMATCH" not in [r.code for r in result.reasons]


def test_benign_qr_in_archive_is_not_phishing():
    import io
    import zipfile

    import zxingcpp

    barcode = zxingcpp.create_barcode(
        "https://example.com/help", zxingcpp.BarcodeFormat.QRCode
    )
    image = barcode.to_image()
    from PIL import Image
    import numpy as np

    buf = io.BytesIO()
    Image.fromarray(np.asarray(image)).save(buf, format="PNG")

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("readme.txt", "hello")
        zf.writestr("qr.png", buf.getvalue())

    result = analyze_object(archive.getvalue(), "benign.zip")
    assert result.verdict == "suspicious"
    assert "QR_EMBEDDED_URL" in [r.code for r in result.reasons]
