import hashlib
from dataclasses import asdict
from .schemas import AnalysisResult, Reason
from .dispatcher import detect_and_parse

def evaluate_reasons(obj_type: str, f) -> list[Reason]:
    reasons = []
    
    # URL
    if obj_type in ("url", "html"):
        if getattr(f, "is_ip_host", False): reasons.append(Reason("URL_IP_HOST", "suspicious"))
        if getattr(f, "shortener", ""): reasons.append(Reason("URL_SHORTENER", "suspicious"))
    
    # HTML
    if obj_type == "html":
        if getattr(f, "cross_domain_action", False): reasons.append(Reason("HTML_CROSS_DOMAIN_ACTION", "phishing"))
        if getattr(f, "password_capture", False): reasons.append(Reason("HTML_PASSWORD_CAPTURE", "suspicious"))
        if getattr(f, "meta_refresh_url", ""): reasons.append(Reason("HTML_META_REFRESH", "suspicious"))
        
    # EML
    if obj_type == "eml":
        if getattr(f, "reply_to_domain_mismatch", False): reasons.append(Reason("EML_REPLY_TO_MISMATCH", "suspicious"))
        if "fail" in getattr(f, "auth_results", "").lower(): reasons.append(Reason("EML_AUTH_FAIL", "suspicious"))
        
    # PDF
    if obj_type == "pdf":
        if getattr(f, "has_javascript", False): reasons.append(Reason("PDF_JS", "phishing"))
        
    # Office
    if obj_type == "office":
        if getattr(f, "has_macros", False): reasons.append(Reason("OFFICE_MACROS", "phishing"))
        
    # Archive
    if obj_type == "archive":
        if getattr(f, "has_path_traversal", False): reasons.append(Reason("ARCHIVE_PATH_TRAVERSAL", "phishing"))

    return reasons

def analyze_object(data: bytes, filename: str = "", base_url: str = "") -> AnalysisResult:
    obj_type, features, errors = detect_and_parse(data, filename, base_url)
    
    sha256 = hashlib.sha256(data).hexdigest() if data else ""
    reasons = evaluate_reasons(obj_type, features)
    
    verdict = "unknown"
    if any(r.level == "phishing" for r in reasons): verdict = "phishing"
    elif any(r.level == "suspicious" for r in reasons): verdict = "suspicious"
    elif not errors: verdict = "clean"

    return AnalysisResult(
        sha256=sha256,
        type=obj_type,
        verdict=verdict,
        reasons=reasons,
        features=asdict(features) if hasattr(features, "__dataclass_fields__") else {},
        errors=errors
    )