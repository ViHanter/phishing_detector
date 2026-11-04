from pathlib import Path

from parsers.archive_parser import ArchiveFeatures, parse_archive

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_zip_evil() -> None:
    f = parse_archive((FIXTURES / "evil.zip").read_bytes())

    assert isinstance(f, ArchiveFeatures)
    assert f.errors == []
    assert f.format == "zip"
    assert f.entry_count == 4
    assert f.qr_codes == ["https://evil.ru/phish"]

    # 2 слой: внутри вложенный архив
    assert f.has_nested_archives is True

    # 2 слой: имя ../ - распаковка вышла бы мимо папки
    assert f.has_path_traversal is True
    assert "docs/../../evil.sh" in f.file_names

    # распаковка содержимого больше архива - кофф сжатия посчитан
    assert f.compression_ratio >= 1.0
    assert f.total_uncompressed > 0
    assert f.total_compressed > 0


def test_sevenz_evil() -> None:
    f = parse_archive((FIXTURES / "evil.7z").read_bytes())

    assert f.errors == []
    assert f.format == "7z"
    assert f.entry_count == 2
    assert f.qr_codes == ["https://evil.ru/phish"]
    assert f.compression_ratio > 0
    assert f.names_truncated is False


def test_broken_rar() -> None:
    # сигнатура Rar! есть, но содержимое мусор: parser не падает
    f = parse_archive(b"Rar!" + b"garbage data here")

    assert f.errors != []
    assert f.format == ""  # формат ставится только после успешного чтения
    assert f.file_names == []


def test_unsupported_format() -> None:
    f = parse_archive(b"just some text here !")

    assert f.errors == ["unsupported archive format"]


def test_empty_bytes() -> None:
    f = parse_archive(b"")

    assert f.errors == ["empty archive"]
    assert f.sha256 == ""
    assert f.raw_size == 0
