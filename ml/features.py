"""Извлечение и нормализация признаков для ML-классификатора фишинговых объектов.

Охватывает все функциональные слои согласно ТЗ п. 4.1.2:
- Признаки URL и домена (IP, IDN, сокращатели, учетные данные, нестандартный порт)
- Структура HTML/DOM (формы, отправка на чужой домен, перехват паролей, фреймы, редиректы)
- Сценарии JavaScript (обфускация, динамическая вставка, отложенная загрузка)
- Вложения (макросы Office, JS в PDF, обход путей в архивах, QR-коды)
- Визуальные признаки бренда (несоответствие «бренд — домен»)
"""

from typing import Any, Union
from dataclasses import asdict, is_dataclass


# Полный вектор признаков для обучения моделей и извлечения правил
FEATURE_NAMES: list[str] = [
    "is_ip_host",
    "is_idn",
    "shortener",
    "has_credentials",
    "cross_domain_action",
    "password_capture",
    "reply_to_mismatch",
    "has_macros",
    "has_javascript",
    "path_traversal",
    "brand_domain_mismatch",
    "qr_embedded_url",
    "looks_obfuscated",
    "defers_load",
    "has_hidden_elements",
    "non_standard_port",
]

# Человекочитаемые описания признаков на русском языке для XAI (ТЗ п. 4.1.5)
FEATURE_DESCRIPTIONS_RU: dict[str, str] = {
    "is_ip_host": "Прямое использование IP-адреса вместо доменного имени в ссылке",
    "is_idn": "Использование интернационализованных доменных имен (IDN/Punycode, визуальные двойники)",
    "shortener": "Использование сервиса сокращения ссылок для маскировки целевого адреса",
    "has_credentials": "Передача учетных данных (логин/пароль) прямо в структуре URL",
    "cross_domain_action": "Отправка введенных пользователем данных формы на сторонний (чужой) домен",
    "password_capture": "Наличие на странице полей перехвата паролей и чувствительных данных",
    "reply_to_mismatch": "Несоответствие адреса ответа (Reply-To) и адреса отправителя (From)",
    "has_macros": "Наличие исполняемых макросов (VBA) во вложенных офисных документах",
    "has_javascript": "Наличие активного исполняемого кода JavaScript в PDF-документе",
    "path_traversal": "Попытка выхода за пределы каталога (Path Traversal ../) в архиве",
    "brand_domain_mismatch": "Визуальная имитация известного бренда на нелегитимном стороннем домене",
    "qr_embedded_url": "Наличие ссылки на внешний ресурс, замаскированной в виде QR-кода",
    "looks_obfuscated": "Высокая энтропия и признаки обфускации JavaScript-сценария",
    "defers_load": "Отложенная загрузка и динамическая модификация структуры DOM скриптом",
    "has_hidden_elements": "Наличие скрытых фреймов (iframe), скрытых полей или редиректов",
    "non_standard_port": "Указание нестандартного сетевого порта в URL",
}

# Соответствие признаков кодам причин (Reason Codes) системы
FEATURE_REASON_MAP: dict[str, str] = {
    "is_ip_host": "URL_IP_HOST",
    "is_idn": "URL_IDN",
    "shortener": "URL_SHORTENER",
    "has_credentials": "URL_CREDENTIALS",
    "cross_domain_action": "HTML_CROSS_DOMAIN_ACTION",
    "password_capture": "HTML_PASSWORD_CAPTURE",
    "reply_to_mismatch": "EML_REPLY_TO_MISMATCH",
    "has_macros": "OFFICE_MACROS",
    "has_javascript": "PDF_JS",
    "path_traversal": "ARCHIVE_PATH_TRAVERSAL",
    "brand_domain_mismatch": "BRAND_DOMAIN_MISMATCH",
    "qr_embedded_url": "QR_EMBEDDED_URL",
    "looks_obfuscated": "SUSPICIOUS_JS",
    "defers_load": "SUSPICIOUS_JS",
    "has_hidden_elements": "HTML_HIDDEN_ELEMENTS",
    "non_standard_port": "URL_PORT",
}


def _get_val(source: dict[str, Any], key: str, default: Any = False) -> Any:
    """Безопасное извлечение значения из плоского или вложенного словаря."""
    if key in source:
        return source[key]
    # Поиск во вложенных 'features'
    if "features" in source and isinstance(source["features"], dict):
        if key in source["features"]:
            return source["features"][key]
    # Поиск во вложенных объектах (например, body_html, rendered, js)
    for sub in ("body_html", "rendered", "js"):
        if sub in source and isinstance(source[sub], dict) and key in source[sub]:
            return source[sub][key]
        if "features" in source and isinstance(source["features"], dict):
            if sub in source["features"] and isinstance(source["features"][sub], dict):
                if key in source["features"][sub]:
                    return source["features"][sub][key]
    return default


def extract_features_dict(data: Union[dict, Any]) -> dict[str, float]:
    """Извлекает словарь нормализованных числовых признаков из любого объекта или словаря."""
    if is_dataclass(data):
        d = asdict(data)
    elif isinstance(data, dict):
        d = data
    else:
        d = getattr(data, "__dict__", {})

    feat = d.get("features", d)
    if not isinstance(feat, dict):
        feat = {}

    # 1. URL признаки
    is_ip_host = float(bool(_get_val(feat, "is_ip_host", False)))
    is_idn = float(bool(_get_val(feat, "is_idn", False)))
    shortener = float(bool(_get_val(feat, "shortener", "")))
    has_credentials = float(bool(_get_val(feat, "has_credentials", False)))
    non_standard_port = float(bool(_get_val(feat, "non_standard_port", False)))

    # 2. HTML/DOM признаки
    cross_domain_action = float(bool(_get_val(feat, "cross_domain_action", False)))
    password_capture = float(bool(_get_val(feat, "password_capture", False)))

    iframes = _get_val(feat, "iframes", [])
    meta_refresh = bool(_get_val(feat, "meta_refresh_url", ""))
    has_hidden = float(bool(iframes or meta_refresh))

    # 3. EML признаки
    reply_to_mismatch = float(bool(
        _get_val(feat, "reply_to_domain_mismatch", False) or
        _get_val(feat, "reply_to_mismatch", False)
    ))

    # 4. Вложения (Office, PDF, Archive)
    has_macros = float(bool(_get_val(feat, "has_macros", False)))
    has_javascript = float(bool(_get_val(feat, "has_javascript", False)))
    path_traversal = float(bool(
        _get_val(feat, "has_path_traversal", False) or
        _get_val(feat, "path_traversal", False)
    ))

    # 5. QR-коды
    codes = _get_val(feat, "codes", []) or _get_val(feat, "qr_codes", [])
    qr_embedded_url = float(bool(codes))

    # 6. JavaScript признаки
    js_obj = _get_val(feat, "js", {})
    looks_obfuscated = float(bool(
        _get_val(feat, "looks_obfuscated", False) or
        (isinstance(js_obj, dict) and js_obj.get("looks_obfuscated", False))
    ))
    defers_load = float(bool(
        _get_val(feat, "defers_load", False) or
        (isinstance(js_obj, dict) and js_obj.get("defers_load", False))
    ))

    # 7. Бренд признаки
    brand_domain_mismatch = float(bool(
        _get_val(feat, "brand_domain_mismatch", False) or
        _get_val(feat, "is_mismatch", False)
    ))

    return {
        "is_ip_host": is_ip_host,
        "is_idn": is_idn,
        "shortener": shortener,
        "has_credentials": has_credentials,
        "cross_domain_action": cross_domain_action,
        "password_capture": password_capture,
        "reply_to_mismatch": reply_to_mismatch,
        "has_macros": has_macros,
        "has_javascript": has_javascript,
        "path_traversal": path_traversal,
        "brand_domain_mismatch": brand_domain_mismatch,
        "qr_embedded_url": qr_embedded_url,
        "looks_obfuscated": looks_obfuscated,
        "defers_load": defers_load,
        "has_hidden_elements": has_hidden,
        "non_standard_port": non_standard_port,
    }


def to_vector(result_dict: Union[dict, Any], feature_names: list[str] = None) -> list[float]:
    """Преобразует результат анализа в плоский числовой вектор float.
    
    Полностью совместим со старыми вызовами to_vector(result_dict).
    По умолчанию возвращает вектор по FEATURE_NAMES (16 признаков).
    """
    if feature_names is None:
        feature_names = FEATURE_NAMES
    f_dict = extract_features_dict(result_dict)
    return [float(f_dict.get(name, 0.0)) for name in feature_names]
