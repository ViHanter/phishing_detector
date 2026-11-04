from pathlib import Path

from parsers.qr_parser import QrFeatures, parse_qr

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_decode_normal() -> None:
    f = parse_qr((FIXTURES / "evil_qr.png").read_bytes())

    assert isinstance(f, QrFeatures)
    assert f.errors == []
    assert f.codes == ["https://evil.ru/phish"]
    assert f.code_formats == ["QRCode"]
    assert f.code_count == 1
    assert f.sha256 != ""
    assert f.raw_size > 0


def test_decode_inverted() -> None:
    # признак: инвертированный код (белый на чёрном) читается как обычный
    f = parse_qr((FIXTURES / "evil_qr_inverted.png").read_bytes())

    assert f.errors == []
    assert f.codes == ["https://evil.ru/phish"]
    assert f.code_formats == ["QRCode"]


def test_not_image() -> None:
    f = parse_qr(b"this is not an image")

    assert f.errors != []
    assert f.codes == []


def test_empty_bytes() -> None:
    f = parse_qr(b"")

    assert f.errors == ["empty image"]
    assert f.codes == []
    assert f.sha256 == ""
    assert f.raw_size == 0
