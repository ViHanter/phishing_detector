import hashlib
from dataclasses import dataclass, field
from io import BytesIO

import zxingcpp
from PIL import Image


@dataclass
class QrFeatures:
    # 1 слой
    sha256: str = ""
    raw_size: int = 0
    code_count: int = 0

    codes: list[str] = field(default_factory=list)
    code_formats: list[str] = field(default_factory=list)

    # ошибки
    errors: list[str] = field(default_factory=list)


def parse_qr(data: bytes) -> QrFeatures:

    # 1 слой - базовые характеристики
    f = QrFeatures(raw_size=len(data))

    if not data:
        f.errors.append("empty image")
        return f

    f.sha256 = hashlib.sha256(data).hexdigest()

    try:
        image = Image.open(BytesIO(data))
        image.load()
    except ValueError as e:
        f.errors.append(f"image load error {e}")
        return f

    try:
        results = zxingcpp.read_barcodes(image)
    except ValueError as e:
        f.errors.append(f"qr decode error {e}")
        return f

    for result in results:
        if result.valid:
            f.codes.append(result.text)
            f.code_formats.append(result.format.name)

    f.code_count = len(f.codes)

    return f


if __name__ == "__main__":
    import json
    import sys
    from dataclasses import asdict

    if len(sys.argv) != 2:
        print("usage: python -m parsers.qr_parser <FILE>", file=sys.stderr)
        sys.exit(2)

    with open(sys.argv[1], "rb") as fh:
        image_bytes = fh.read()

    print(json.dumps(asdict(parse_qr(image_bytes)), ensure_ascii=False, indent=2))
