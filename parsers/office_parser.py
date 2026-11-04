import hashlib
import re
import zipfile
from dataclasses import dataclass, field
from io import BytesIO
from xml.etree import ElementTree as ET

from .qr_parser import parse_qr

MAX_IMAGES_FOR_QR = 20  # признак: ограничение, чтобы не декодировать весь документ
MAX_IMAGE_BYTES = 5_000_000  # признак: картинки крупнее не разбираем

IMAGE_NAMES_RE = re.compile(r"\.(png|jpe?g|gif|bmp|tiff?)$", re.IGNORECASE)

DOC_TYPES = {
    "wordprocessingml.document.main": "docx",
    "spreadsheetml.sheet.main": "xlsx",
    "presentationml.presentation.main": "pptx",
}


@dataclass
class OfficeFeatures:
    # 1 слой
    sha256: str = ""
    raw_size: int = 0
    entry_count: int = 0
    doc_type: str = ""

    links: list[str] = field(default_factory=list)
    has_macros: bool = False
    embedded_files: list[str] = field(default_factory=list)
    qr_codes: list[str] = field(default_factory=list)

    # 2 слой
    # (пока пусто - фишинг-признаки после сбора статы)

    # ошибки
    errors: list[str] = field(default_factory=list)


def parse_office(data: bytes) -> OfficeFeatures:

    # 1 слой - базовые характеристики
    f = OfficeFeatures(raw_size=len(data))

    if not data:
        f.errors.append("empty office")
        return f

    f.sha256 = hashlib.sha256(data).hexdigest()

    # ooxml это zip-пакет, проверяем сигнатуру PK
    if not data.startswith(b"PK"):
        f.errors.append("not a zip")
        return f

    try:
        package = zipfile.ZipFile(BytesIO(data))
        f.entry_count = len(package.infolist())
    except Exception as e:
        f.errors.append(f"office read error {e}")
        return f

    names = package.namelist()
    if "[Content_Types].xml" not in names:
        f.errors.append("not an ooxml package")
        return f

    # признак: тип документа из манифеста content types
    try:
        content_types = package.read("[Content_Types].xml")
        types_root = ET.fromstring(content_types)
        for content_type in types_root.iter():
            type_name = content_type.get("ContentType") or ""
            for part, doc_type in DOC_TYPES.items():
                if part in type_name:
                    f.doc_type = doc_type
                    break
    except Exception as e:
        f.errors.append(f"office manifest error {e}")

    # группа: связки rels - ссылки, ведущие наружу документа
    for name in names:
        if not name.endswith(".rels"):
            continue

        try:
            rels_root = ET.fromstring(package.read(name))
        except Exception as e:
            f.errors.append(f"rels parse error {name}: {e}")
            continue

        for relation in rels_root.iter():
            if relation.get("TargetMode") != "External":
                continue
            target = (relation.get("Target") or "").strip()
            # признак: внешняя ссылка (http, mailto, file и прочие схемы)
            if target:
                f.links.append(target)

    # группа: макросы, внедрённые объекты и картинки (с них снимаем qr)
    image_count = 0
    for name in names:
        # признак: макросы vba не запускаются, только факт наличия
        if name.endswith("vbaProject.bin"):
            f.has_macros = True

        # признак: внедрённые файлы (ole-объекты, вставленные документы)
        if "/embeddings/" in name:
            f.embedded_files.append(name)

        # признак: qr-коды внутри картинок документа (реюз qr_parser)
        if image_count >= MAX_IMAGES_FOR_QR:
            continue
        if not IMAGE_NAMES_RE.search(name):
            continue

        image_info = package.getinfo(name)
        if image_info.file_size > MAX_IMAGE_BYTES:
            continue

        image_count += 1
        try:
            qr_features = parse_qr(package.read(name))
            f.qr_codes.extend(qr_features.codes)
        except Exception as e:
            f.errors.append(f"qr from image error {name}: {e}")

    return f


if __name__ == "__main__":
    import json
    import sys
    from dataclasses import asdict

    if len(sys.argv) != 2:
        print("usage: python -m parsers.office_parser <FILE>", file=sys.stderr)
        sys.exit(2)

    with open(sys.argv[1], "rb") as fh:
        office_bytes = fh.read()

    print(json.dumps(asdict(parse_office(office_bytes)), ensure_ascii=False, indent=2))
