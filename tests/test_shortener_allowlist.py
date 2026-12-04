"""Official brand short domains must not be reported as suspicious shorteners."""
import pytest

from backend.url_rules import url_verdict
from core.brand_match import official_brand_for_domain
from core.pipeline import analyze_object

OFFICIAL_SHORT_DOMAINS = [
    "https://t.me/",
    "https://t.me/durov",
    "https://youtu.be/abc123",
    "https://wa.me/79990000000",
    "https://clck.ru/abc123",
    "https://vk.cc/abc123",
]


@pytest.mark.parametrize("url", OFFICIAL_SHORT_DOMAINS)
def test_official_brand_shorteners_are_clean(url):
    result = analyze_object(url.encode("utf-8"), "submitted-url.txt")

    assert result.verdict == "clean"
    assert "URL_SHORTENER" not in [reason.code for reason in result.reasons]
    assert url_verdict(url) is None


@pytest.mark.parametrize(
    "url, brand",
    [
        ("https://t.me/", "Telegram"),
        ("https://youtu.be/x", "YouTube"),
        ("https://wa.me/1", "WhatsApp"),
        ("https://clck.ru/x", "Яндекс"),
        ("https://vk.cc/x", "VK"),
    ],
)
def test_official_brand_for_domain(url, brand):
    assert official_brand_for_domain(url) == brand


def test_third_party_shortener_is_still_suspicious():
    url = "https://bit.ly/abc123"
    result = analyze_object(url.encode("utf-8"), "submitted-url.txt")

    assert result.verdict == "suspicious"
    assert "URL_SHORTENER" in [reason.code for reason in result.reasons]
    assert url_verdict(url) is not None
