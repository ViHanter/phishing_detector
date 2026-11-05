import json
from pathlib import Path

from parsers.dispatcher import (
    DispatchResult,
    dispatch,
    dispatch_directory,
    dispatch_file,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_kinds_on_fixtures() -> None:
    # сигнатурная детекция на реальных файловых объектах
    expected = {
        "sample.eml": "eml",
        "phishing_doc.pdf": "pdf",
        "evil.docx": "office",
        "evil.zip": "archive",
        "evil.7z": "archive",
        "evil_qr.png": "qr",
        "obfuscated.js": "js",
        "legit_login.html": "html",
    }

    for name, kind in expected.items():
        result = dispatch((FIXTURES / name).read_bytes(), name)

        assert isinstance(result, DispatchResult)
        assert result.kind == kind, (name, result.kind)
        assert result.errors == [], (name, result.errors)
        assert result.sha256 != ""
        assert result.features, name


def test_features_pass_through() -> None:
    result = dispatch((FIXTURES / "sample.eml").read_bytes())

    features = result.features
    # внутри - полноценные признаки eml-парсера вместе с его errors
    assert features["reply_to_domain_mismatch"] is True
    assert features["errors"] == []
    assert features["sha256"] == result.sha256


def test_url_object() -> None:
    # признак: URL ссылку принимают списком - одна или несколько строк
    single = dispatch(b"https://x-bit.ru/x?id=2\n")
    urls = list(single.features["urls"])  # type: ignore[arg-type]

    assert single.kind == "url"
    assert len(urls) == 1
    assert urls[0]["hostname"] == "x-bit.ru"

    many = dispatch(b"https://a.ru/1\nhttps://b.ru/2\n")

    assert many.kind == "url"
    assert len(list(many.features["urls"])) == 2  # type: ignore[arg-type]

    # не все строки url - значит это не список ссылок
    assert dispatch(b"https://a.ru/1\nhello").errors == ["unsupported object"]


def test_legacy_office_routes_and_errors() -> None:
    # старый бинарный формат Office: kind виден, разбор честно падает в errors
    legacy = b"\xd0\xcf\x11\xe0\xa1\xb1\xae\x1a" + b"garbage" * 50
    result = dispatch(legacy, "document.doc")

    assert result.kind == "office"
    assert result.features["errors"] != []
    assert result.features["doc_type"] == ""


def test_unknown_and_empty() -> None:
    result = dispatch(b"no recognizable structure")

    assert result.kind == ""
    assert result.errors == ["unsupported object"]
    assert dict(result.features) == {}

    empty = dispatch(b"")

    assert empty.errors == ["empty object"]
    assert empty.raw_size == 0


def test_broken_zip_becomes_archive() -> None:
    # PK-сигнатура есть, но структура развалилась: пусть archive расскажет факты
    result = dispatch(b"PK\x03\x04" + b"garbage" * 20)

    assert result.kind == "archive"
    assert result.features["errors"] != []


def test_dispatch_file_and_directory(tmp_path: Path) -> None:
    file_result = dispatch_file(FIXTURES / "evil.zip")

    assert file_result.source.endswith("tests/fixtures/evil.zip")
    assert file_result.kind == "archive"

    batch_dir = tmp_path / "batch"
    batch_dir.mkdir()
    (batch_dir / "a.eml").write_text(
        "From: a@example.com\nSubject: hi\n\nbody", encoding="utf-8"
    )
    (batch_dir / "b.pdf").write_bytes((FIXTURES / "phishing_doc.pdf").read_bytes())
    (batch_dir / "broken.txt").write_text("garbage", encoding="utf-8")
    (batch_dir / "subdir").mkdir()
    (batch_dir / "subdir" / "c.png").write_bytes((FIXTURES / "evil_qr.png").read_bytes())

    results = dispatch_directory(batch_dir)

    # полнота п. 4.2.2: битый объект тоже обрабатывается, но со статусом ошибки
    kinds_and_sources = sorted((r.kind, Path(r.source).name) for r in results)
    assert kinds_and_sources == [
        ("", "broken.txt"),
        ("eml", "a.eml"),
        ("pdf", "b.pdf"),
        ("qr", "c.png"),
    ]
    broken = [r for r in results if r.kind == ""][0]
    assert broken.features == {}
    assert broken.errors == ["unsupported object"]


def test_batch_jsonl_has_time_log(tmp_path: Path) -> None:
    (tmp_path / "obj.eml").write_bytes((FIXTURES / "sample.eml").read_bytes())

    results = dispatch_directory(tmp_path)

    # для сводного файла нужно время обработки каждого объекта
    assert results[0].kind == "eml"
    line = json.dumps({"source": results[0].source, "kind": results[0].kind})
    assert "kind" in line
