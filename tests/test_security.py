import io
import zipfile
from pathlib import Path

from PIL import Image

from parsers.archive_parser import MAX_IMAGE_BYTES, parse_archive
from parsers.eml_parser import parse_eml
from parsers.office_parser import parse_office
from parsers.qr_parser import QrFeatures, parse_qr

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_zip_bomb_metadata_only() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.bin", b"\x00" * (50 * 1024 * 1024))

    f = parse_archive(buf.getvalue())

    assert f.errors == []
    assert f.format == "zip"
    assert f.total_uncompressed == 50 * 1024 * 1024
    assert f.compression_ratio > 1000
    assert f.has_nested_archives is False


def test_zip_many_names_truncated(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(300):
            zf.writestr(f"d{i:04}/file.txt", b"x")

    f = parse_archive(buf.getvalue())

    assert f.entry_count == 300
    assert len(f.file_names) == 200
    assert f.names_truncated is True


def test_rels_with_declared_entity_is_rejected_safely() -> None:
    docx = io.BytesIO()
    with zipfile.ZipFile(docx, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
            'package/2006/content-types"><Default Extension="rels" ContentType="'
            'application/vnd.openxmlformats-package.relationships+xml"/></Types>',
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "https://a.ru/query">'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/'
            'relationships"><Relationship Id="r" Type="t" Target="&e;"'
            ' TargetMode="External"/></Relationships>',
        )

    f = parse_office(docx.getvalue())

    assert any("rels parse error" in e for e in f.errors)
    assert f.links == []


def test_png_bomb_caught_by_pixel_limit() -> None:
    original_limit = Image.MAX_IMAGE_PIXELS
    try:
        buf = io.BytesIO()
        with Image.new("L", (300, 300), color=0) as img:
            img.save(buf, format="PNG")
        buf.seek(0)

        Image.MAX_IMAGE_PIXELS = 1000
        f = parse_qr(buf.read())
        assert f.errors != []
        assert f.codes == []
    finally:
        Image.MAX_IMAGE_PIXELS = original_limit


def test_deep_multipart_no_crash() -> None:
    def multipart(remaining: int) -> str:
        if remaining == 0:
            return "Content-Type: text/plain\n\nleaf\n"
        boundary = f"B{remaining}"
        return (
            f"Content-Type: multipart/mixed; boundary=\"{boundary}\"\n"
            f"--{boundary}\n{multipart(remaining - 1)}--{boundary}--\n"
        )

    raw = f"From: a@example.com\nSubject: b\nMIME-Version: 1.0\n{multipart(200)}"

    f = parse_eml(raw.encode())

    assert f.errors == []
    assert f.from_addr == "a@example.com"


def test_oversized_image_skipped_in_zip() -> None:
    tiny_qr_png = (FIXTURES / "evil_qr.png").read_bytes()
    assert isinstance(parse_qr(tiny_qr_png), QrFeatures)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("tiny.txt", b"ok")
        zf.writestr("qr.png", tiny_qr_png)
        zf.writestr("big.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * (MAX_IMAGE_BYTES + 1))

    f = parse_archive(buf.getvalue())

    assert f.qr_codes == ["https://evil.ru/phish"]
    assert "big.png" in f.file_names
