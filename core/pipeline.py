import hashlib
from dataclasses import asdict

from parsers.url_parser import parse_url
from .schemas import AnalysisResult, Reason
from .dispatcher import detect_and_parse

URL_SUSPICIOUS_FLAGS = ("is_ip_host", "shortener", "has_credentials", "is_idn")

def qr_reasons(obj_type: str, features) -> list[Reason]:
    reasons = []
    codes = list(getattr(features, "qr_codes", []) or []) + list(getattr(features, "codes", []) or [])
    for code in codes:
        url_features = parse_url(code)
        if any(getattr(url_features, flag) for flag in URL_SUSPICIOUS_FLAGS):
            reasons.append(Reason("QR_SUSPICIOUS_URL", "phishing"))
            break
        if url_features.scheme in ("http", "https"):
            level = "phishing" if obj_type in ("archive", "pdf", "office") else "suspicious"
            reasons.append(Reason("QR_EMBEDDED_URL", level))
            break
    return reasons


def evaluate_reasons(obj_type: str, f) -> list[Reason]:
    reasons = []
    
    # URL
    if obj_type in ("url", "html"):
        if getattr(f, "is_ip_host", False): reasons.append(Reason("URL_IP_HOST", "suspicious"))
        if getattr(f, "shortener", ""): reasons.append(Reason("URL_SHORTENER", "suspicious"))

    if obj_type == "js" and getattr(f, "looks_obfuscated", False):
        reasons.append(Reason("SUSPICIOUS_JS", "suspicious"))
    
    # HTML
    if obj_type == "html":
        if getattr(f, "cross_domain_action", False): reasons.append(Reason("HTML_CROSS_DOMAIN_ACTION", "phishing"))
        if getattr(f, "password_capture", False): reasons.append(Reason("HTML_PASSWORD_CAPTURE", "suspicious"))
        if getattr(f, "meta_refresh_url", ""): reasons.append(Reason("HTML_META_REFRESH", "suspicious"))
        js = getattr(f, "js", None)
        if js is not None and (
            js.looks_obfuscated or js.posts_input_data or (js.defers_load and js.urls)
        ):
            reasons.append(Reason("SUSPICIOUS_JS", "suspicious"))
        
    # EML
    if obj_type == "eml":
        if getattr(f, "reply_to_domain_mismatch", False): reasons.append(Reason("EML_REPLY_TO_MISMATCH", "suspicious"))
        if "fail" in getattr(f, "auth_results", "").lower(): reasons.append(Reason("EML_AUTH_FAIL", "suspicious"))
        
    # PDF
    if obj_type == "pdf":
        if getattr(f, "has_javascript", False): reasons.append(Reason("PDF_JS", "phishing"))
        if getattr(f, "links", []): reasons.append(Reason("PDF_EMBEDDED_LINKS", "suspicious"))
        if getattr(f, "embedded_files", []): reasons.append(Reason("PDF_EMBEDDED_FILES", "suspicious"))
        
    # Office
    if obj_type == "office":
        if getattr(f, "has_macros", False): reasons.append(Reason("OFFICE_MACROS", "phishing"))
        
    # Archive
    if obj_type == "archive":
        if getattr(f, "has_path_traversal", False): reasons.append(Reason("ARCHIVE_PATH_TRAVERSAL", "phishing"))

    # QR: содержимое кодов из qr напрямую, из pdf/office/archive — через общую ветку
    if obj_type in ("qr", "archive", "pdf", "office"):
        reasons.extend(qr_reasons(obj_type, f))

    return reasons

def analyze_object(data: bytes, filename: str = "", base_url: str = "") -> AnalysisResult:
    # 1. Пытаемся определить тип и распарсить
    try:
        obj_type, features, errors = detect_and_parse(data, filename, base_url)
    except Exception as e:
        # Если парсер упал — возвращаем ошибку, но не роняем программу
        return AnalysisResult(
            sha256=hashlib.sha256(data).hexdigest() if data else "",
            type="unknown",
            verdict="unknown",
            features={},
            errors=[f"critical_parse_error: {str(e)}"]
        )

    # 2. Считаем хеш
    sha256 = hashlib.sha256(data).hexdigest() if data else ""
    
    # 3. Оцениваем причины (тоже в try, чтобы правила не ломали пайплайн)
    try:
        reasons = evaluate_reasons(obj_type, features)
    except Exception as e:
        reasons = []
        errors.append(f"reason_evaluation_error: {str(e)}")
    
    # 4. Выносим вердикт
    verdict = "unknown"
    if any(r.level == "phishing" for r in reasons): 
        verdict = "phishing"
    elif any(r.level == "suspicious" for r in reasons): 
        verdict = "suspicious"
    elif not errors: 
        verdict = "clean"

    # 5. Возвращаем результат
    return AnalysisResult(
        sha256=sha256,
        type=obj_type,
        verdict=verdict,
        reasons=reasons,
        features=asdict(features) if hasattr(features, "__dataclass_fields__") else {},
        errors=errors
    )