from pathlib import Path

from parsers.office_parser import OfficeFeatures, parse_office

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_evil_docx() -> None:
    f = parse_office((FIXTURES / "evil.docx").read_bytes())

    assert isinstance(f, OfficeFeatures)
    assert f.errors == []
    assert f.doc_type == "docx"
    assert f.entry_count == 7

    # группа: внешние ссылки из rels пакета
    assert sorted(f.links) == ["https://evil.ru/package", "https://evil.ru/steal"]

    # группа: макросы не запускаются, только факт наличия
    assert f.has_macros is True

    # группа: внедрённые файлы
    assert f.embedded_files == ["word/embeddings/link.xlsx"]

    # группа: qr из картинки документа
    assert f.qr_codes == ["https://evil.ru/phish"]


def test_not_zip() -> None:
    f = parse_office(b"just some text")

    assert f.errors == ["not a zip"]
    assert f.doc_type == ""


def test_zip_but_not_office() -> None:
    # это zip, но без манифеста ooxml
    import io
    from zipfile import ZipFile

    buf = io.BytesIO()
    with ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", b"hi")

    f = parse_office(buf.getvalue())

    assert f.errors == ["not an ooxml package"]


def test_broken_office() -> None:
    f = parse_office(b"PK\x03\x04 garbage")

    assert isinstance(f, OfficeFeatures)
    assert f.errors != []
    assert f.entry_count == 0
    assert f.sha256 != ""


def test_empty_bytes() -> None:
    f = parse_office(b"")

    assert f.errors == ["empty office"]
    assert f.sha256 == ""
    assert f.raw_size == 0
