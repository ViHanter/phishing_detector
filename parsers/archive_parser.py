import hashlib
import re
from dataclasses import dataclass, field
from io import BytesIO
from zipfile import ZipFile

import py7zr
from py7zr.io import BytesIOFactory

from .qr_parser import parse_qr

MAX_NAMES = 200  # признак: не храним тысячи путей, урезаем с флагом
MAX_IMAGES_FOR_QR = 10  # признак: qr ищем первые картинки, не всё подряд
MAX_IMAGE_BYTES = 5_000_000  # картинки крупнее не извлекаем
MAX_ARCHIVE_ENTRIES = 10_000
MAX_QR_TOTAL_BYTES = 20_000_000

IMAGE_NAMES_RE = re.compile(r"\.(png|jpe?g|gif|bmp|tiff?)$", re.IGNORECASE)
NESTED_ARCHIVE_RE = re.compile(r"\.(zip|7z|rar|tar|gz|tgz|bz2|xz)$", re.IGNORECASE)

ZIP_MAGIC = b"PK\x03\x04"
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR_MAGIC = b"Rar!"


@dataclass
class ArchiveFeatures:
    # 1 слой
    sha256: str = ""
    raw_size: int = 0
    format: str = ""
    entry_count: int = 0

    file_names: list[str] = field(default_factory=list)
    names_truncated: bool = False
    total_uncompressed: int = 0
    total_compressed: int = 0

    qr_codes: list[str] = field(default_factory=list)

    # 2 слой - признаки озорства архива
    compression_ratio: float = (
        0.0  # кофф сжатия: во сколько раз раздувается при распаковке
    )
    has_nested_archives: bool = False
    has_path_traversal: bool = False  # имя типа ../ - вылазит из папки распаковки

    # ошибки
    errors: list[str] = field(default_factory=list)


def _scan_names(f: ArchiveFeatures, names: list[str]) -> None:
    for name in names:
        if NESTED_ARCHIVE_RE.search(name):
            f.has_nested_archives = True
        # Normalize both POSIX and Windows separators before checking traversal.
        normalized = name.replace("\\", "/")
        parts = normalized.split("/")
        drive_prefix = len(parts[0]) >= 2 and parts[0][1] == ":"
        if normalized.startswith("/") or drive_prefix or ".." in parts:
            f.has_path_traversal = True

        if len(f.file_names) < MAX_NAMES:
            f.file_names.append(name)
        else:
            f.names_truncated = True


def _scan_zip(data: bytes, f: ArchiveFeatures) -> None:

    try:
        archive = ZipFile(BytesIO(data))
        infos = archive.infolist()
    except Exception as e:
        f.errors.append(f"zip read error {e}")
        return

    f.format = "zip"
    f.entry_count = len(infos)
    if f.entry_count > MAX_ARCHIVE_ENTRIES:
        f.errors.append(f"archive entry limit exceeded: {f.entry_count}")
        return

    for info in infos:
        if info.is_dir():
            continue
        f.total_uncompressed += info.file_size
        f.total_compressed += info.compress_size

    _scan_names(f, [info.filename for info in infos])

    # признак: qr-коды внутри картинок архива (реюз qr_parser)
    image_count = 0
    qr_bytes_total = 0
    for info in infos:
        if image_count >= MAX_IMAGES_FOR_QR or qr_bytes_total >= MAX_QR_TOTAL_BYTES:
            break
        if info.is_dir() or info.file_size > MAX_IMAGE_BYTES:
            continue
        if not IMAGE_NAMES_RE.search(info.filename):
            continue

        if qr_bytes_total + info.file_size > MAX_QR_TOTAL_BYTES:
            continue
        image_count += 1
        try:
            image_data = archive.read(info)
            if len(image_data) > MAX_IMAGE_BYTES:
                f.errors.append(f"archive image size limit exceeded: {info.filename}")
                continue
            qr_bytes_total += len(image_data)
            qr_features = parse_qr(image_data)
            f.qr_codes.extend(qr_features.codes)
        except Exception as e:
            f.errors.append(f"qr from entry error {info.filename}: {e}")


def _scan_sevenz(data: bytes, f: ArchiveFeatures) -> None:

    try:
        with py7zr.SevenZipFile(BytesIO(data)) as archive:
            entries = archive.list()
    except Exception as e:
        f.errors.append(f"7z read error {e}")
        return

    f.format = "7z"
    f.entry_count = len(entries)
    if f.entry_count > MAX_ARCHIVE_ENTRIES:
        f.errors.append(f"archive entry limit exceeded: {f.entry_count}")
        return

    image_targets: list[str] = []
    selected_image_bytes = 0
    for entry in entries:
        f.total_uncompressed += entry.uncompressed

        f.total_compressed = len(data)

        # признак: qr ищем в небольших картинках
        if (entry.uncompressed <= MAX_IMAGE_BYTES
                and IMAGE_NAMES_RE.search(entry.filename)
                and len(image_targets) < MAX_IMAGES_FOR_QR
                and selected_image_bytes + entry.uncompressed <= MAX_IMAGE_BYTES):
            image_targets.append(entry.filename)
            selected_image_bytes += entry.uncompressed

    _scan_names(f, [entry.filename for entry in entries])

    if not image_targets:
        return

    try:
        with py7zr.SevenZipFile(BytesIO(data)) as archive:
            # извлечение в память через writer factory, на диск не пишем
            factory = BytesIOFactory(limit=MAX_IMAGE_BYTES)
            archive.extract(
                path=None, targets=image_targets[:MAX_IMAGES_FOR_QR], factory=factory
            )
    except Exception as e:
        f.errors.append(f"7z extract error {e}")
        return

    for name, product in factory.products.items():
        try:
            product.seek(0)
            qr_features = parse_qr(product.read())
            f.qr_codes.extend(qr_features.codes)
        except Exception as e:
            f.errors.append(f"qr from entry error {name}: {e}")


def _scan_rar(data: bytes, f: ArchiveFeatures) -> None:

    try:
        import rarfile
    except ImportError:
        f.errors.append("rar support unavailable")
        return

    try:
        archive = rarfile.RarFile(BytesIO(data))
        infos = [info for info in archive.infolist() if not info.is_dir()]
    except Exception as e:
        f.errors.append(f"rar read error {e}")
        return

    f.format = "rar"
    f.entry_count = len(infos)
    if f.entry_count > MAX_ARCHIVE_ENTRIES:
        f.errors.append(f"archive entry limit exceeded: {f.entry_count}")
        return

    for info in infos:
        f.total_uncompressed += info.file_size
        f.total_compressed += info.compress_size

    _scan_names(f, [info.filename for info in infos])

    image_infos = []
    selected_image_bytes = 0
    for info in infos:
        if len(image_infos) >= MAX_IMAGES_FOR_QR:
            break
        if info.file_size > MAX_IMAGE_BYTES or not IMAGE_NAMES_RE.search(info.filename):
            continue
        if selected_image_bytes + info.file_size > MAX_IMAGE_BYTES:
            continue
        image_infos.append(info)
        selected_image_bytes += info.file_size

    for info in image_infos:
        try:
            image_data = archive.read(info)
            if len(image_data) > MAX_IMAGE_BYTES:
                f.errors.append(f"archive image size limit exceeded: {info.filename}")
                continue
            qr_features = parse_qr(image_data)
            f.qr_codes.extend(qr_features.codes)
        except Exception as e:
            f.errors.append(f"rar extract error {info.filename}: {e}")
            break


def parse_archive(data: bytes) -> ArchiveFeatures:

    # 1 слой - базовые характеристики
    f = ArchiveFeatures(raw_size=len(data))

    if not data:
        f.errors.append("empty archive")
        return f

    f.sha256 = hashlib.sha256(data).hexdigest()

    if data.startswith(ZIP_MAGIC):
        _scan_zip(data, f)
    elif data.startswith(SEVENZ_MAGIC):
        _scan_sevenz(data, f)
    elif data.startswith(RAR_MAGIC):
        _scan_rar(data, f)
    else:
        f.errors.append("unsupported archive format")
        return f

    # признак: во сколько раз содержимое больше самого архива
    if f.total_compressed > 0:
        f.compression_ratio = f.total_uncompressed / f.total_compressed

    return f


if __name__ == "__main__":
    import json
    import sys
    from dataclasses import asdict

    if len(sys.argv) != 2:
        print("usage: python -m parsers.archive_parser <FILE>", file=sys.stderr)
        sys.exit(2)

    with open(sys.argv[1], "rb") as fh:
        archive_bytes = fh.read()

    print(
        json.dumps(asdict(parse_archive(archive_bytes)), ensure_ascii=False, indent=2)
    )
