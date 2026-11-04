import hashlib
from dataclasses import dataclass, field
from io import BytesIO

from pypdf import PdfReader

from .qr_parser import parse_qr

MAX_IMAGES_FOR_QR = 20  # признак: ограничение, чтобы не декодировать весь документ


@dataclass
class PdfFeatures:
    # 1 слой
    sha256: str = ""
    raw_size: int = 0
    page_count: int = 0
    is_encrypted: bool = False

    links: list[str] = field(default_factory=list)
    open_action_present: bool = False
    has_javascript: bool = False
    has_xfa: bool = False

    form_field_names: list[str] = field(default_factory=list)
    embedded_files: list[str] = field(default_factory=list)
    qr_codes: list[str] = field(default_factory=list)

    # 2 слой
    # (пока пусто - фишинг-признаки добавим после сбора статистики)

    # ошибки
    errors: list[str] = field(default_factory=list)


def _direct(value: object) -> object:
    # pypdf через get_object() разыменовывает IndirectObject, у остальных типов
    # просто возвращаем значение как есть
    get_object = getattr(value, "get_object", None)
    if get_object is None:
        return value
    return get_object()


def parse_pdf(data: bytes) -> PdfFeatures:

    # 1 слой - базовые характеристики
    f = PdfFeatures(raw_size=len(data))

    if not data:
        f.errors.append("empty pdf")
        return f

    f.sha256 = hashlib.sha256(data).hexdigest()

    if not data.startswith(b"%PDF-"):
        f.errors.append("not a pdf")
        return f

    try:
        reader = PdfReader(BytesIO(data))
        f.page_count = len(reader.pages)
    except Exception as e:
        f.errors.append(f"pdf read error {e}")
        return f

    # признак: документ зашифрован, пробуем пустой пароль
    try:
        reader_encrypted = reader.is_encrypted
    except Exception:
        reader_encrypted = False
    if reader_encrypted:
        f.is_encrypted = True
        try:
            reader.decrypt("")
        except Exception:
            f.errors.append("encrypted pdf")
            return f

    # группа: корень документа - OpenAction, имена javascript, форма XFA
    try:
        # признак: словарные поля корня доступны только если это словарь
        root = _direct(reader.trailer["/Root"])
        if isinstance(root, dict):
            open_action = _direct(root.get("/OpenAction"))
            f.open_action_present = open_action is not None
            if isinstance(open_action, dict) and open_action.get("/S") == "/JavaScript":
                f.has_javascript = True

            names = _direct(root.get("/Names"))
            if isinstance(names, dict):
                js_tree = _direct(names.get("/JavaScript"))
                if isinstance(js_tree, dict):
                    f.has_javascript = True

            acro_form = _direct(root.get("/AcroForm"))
            if isinstance(acro_form, dict):
                f.has_xfa = bool(_direct(acro_form.get("/XFA")))
    except Exception as e:
        f.errors.append(f"pdf root error {e}")

    # группа: страницы - ссылки-аннотации и картинки для qr
    try:
        image_count = 0
        for page in reader.pages:
            if image_count >= MAX_IMAGES_FOR_QR:
                break

            # признак: ссылки из аннотаций страниц
            annots = _direct(page.get("/Annots"))
            if isinstance(annots, list):
                for annot in annots:
                    annot_obj = _direct(annot)
                    if not isinstance(annot_obj, dict):
                        continue
                    action = _direct(annot_obj.get("/A"))
                    if isinstance(action, dict):
                        uri = action.get("/URI")
                        if isinstance(uri, str) and uri:
                            f.links.append(uri)

            # признак: qr-коды внутри картинок страницы (реюз qr_parser)
            try:
                page_images = page.images
            except Exception:
                page_images = []

            for pdf_image in page_images:
                if image_count >= MAX_IMAGES_FOR_QR:
                    break

                image_count += 1
                qr_features = parse_qr(pdf_image.data)
                f.qr_codes.extend(qr_features.codes)
    except Exception as e:
        f.errors.append(f"pdf pages error {e}")

    # группа: поля формы и вложения
    try:
        fields = reader.get_fields()
        if fields:
            f.form_field_names = list(fields.keys())
    except Exception as e:
        f.errors.append(f"pdf fields error {e}")

    try:
        f.embedded_files = list(reader.attachments.keys())
    except Exception as e:
        f.errors.append(f"pdf attachments error {e}")

    return f


if __name__ == "__main__":
    import json
    import sys
    from dataclasses import asdict

    if len(sys.argv) != 2:
        print("usage: python -m parsers.pdf_parser <FILE>", file=sys.stderr)
        sys.exit(2)

    with open(sys.argv[1], "rb") as fh:
        pdf_bytes = fh.read()

    print(json.dumps(asdict(parse_pdf(pdf_bytes)), ensure_ascii=False, indent=2))
