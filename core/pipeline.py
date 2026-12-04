import base64
import hashlib
import os
from dataclasses import asdict
from urllib.parse import urlsplit

from parsers.url_parser import parse_url
from .schemas import AnalysisResult, Reason
from .dispatcher import detect_and_parse
from .logger import StageTimer, log_event, logger, mask_sensitive_url
from .config import (
    API_VERSION,
    ENABLE_EXPERIMENTAL_ML,
    RENDER_SERVICE_URL,
    RENDER_TIMEOUT_SECONDS,
)
from .verdict_fusion import fuse_verdicts
from .verdict import compute_verdict
from .brand_typo import detect_brand_typo
from .brand_match import (
    detect_brand,
    detect_brand_domain_mismatch,
    official_brand_for_domain,
)

URL_SUSPICIOUS_FLAGS = ("is_ip_host", "shortener", "has_credentials", "is_idn", "non_standard_port")

# Mapping of flags from recursively analysed email attachments to reason codes.
ATTACHMENT_FLAG_REASONS = {
    "PDF_JS": ("PDF_JS", "phishing"),
    "OFFICE_MACROS": ("OFFICE_MACROS", "phishing"),
    "ARCHIVE_PATH_TRAVERSAL": ("ARCHIVE_PATH_TRAVERSAL", "phishing"),
    "EML_REPLY_TO_MISMATCH": ("EML_REPLY_TO_MISMATCH", "suspicious"),
    "EML_AUTH_FAIL": ("EML_AUTH_FAIL", "suspicious"),
    "SUSPICIOUS_JS": ("SUSPICIOUS_JS", "suspicious"),
    "HTML_CROSS_DOMAIN_ACTION": ("HTML_CROSS_DOMAIN_ACTION", "phishing"),
    "QR_EMBEDDED_URL": ("QR_EMBEDDED_URL", "suspicious"),
}


def qr_reasons(obj_type: str, features) -> list[Reason]:
    """QR payload reasons: an embedded URL alone is never a phishing verdict."""
    reasons = []
    codes = list(getattr(features, "qr_codes", []) or []) + list(getattr(features, "codes", []) or [])
    for code in codes:
        url_features = parse_url(code)
        if any(getattr(url_features, flag) for flag in URL_SUSPICIOUS_FLAGS):
            reasons.append(Reason("QR_SUSPICIOUS_URL", "suspicious", str(code)[:200]))
            break
        if url_features.scheme in ("http", "https"):
            reasons.append(Reason("QR_EMBEDDED_URL", "suspicious", str(code)[:200]))
            break
    return reasons


def _brand_assessment(
    obj_type: str, f, screenshot_png: bytes = b""
) -> tuple[list[Reason], dict | None]:
    """Visual/text brand check against curated domains for HTML pages.

    A brand-domain mismatch is only asserted for a page that both shows a known
    brand and collects passwords on a domain outside the brand's curated set.
    This keeps ordinary pages that merely mention a brand from being flagged.
    """
    if obj_type != "html":
        return [], None

    domain = getattr(f, "page_origin", "") or getattr(f, "base_url", "")
    title = getattr(f, "title", "") or ""
    visible = getattr(f, "visible_text", "") or ""
    text = f"{title} {visible}"
    has_password = bool(getattr(f, "password_capture", False))

    info: dict = {
        "domain": domain,
        "password_capture": has_password,
    }

    brand = None
    confidence = 0.0
    matched_by = "none"

    if screenshot_png and os.getenv("BRAND_REFERENCE_FILE", "").strip():
        try:
            from ml.brand_detector import get_brand_detector

            detector = get_brand_detector()
            if detector.reference_hashes:
                vis = detector.evaluate(
                    image_bytes=screenshot_png,
                    text="",
                    domain_or_url=domain,
                )
                if vis.detected_brand and vis.matched_by == "phash":
                    brand = vis.detected_brand
                    confidence = vis.confidence
                    matched_by = "phash"
        except Exception as exc:
            logger.warning(f"Visual brand check skipped: {exc}")

    if not brand:
        brand, confidence = detect_brand(text)
        if brand:
            matched_by = "keyword"

    if brand:
        info["detected_brand"] = brand
        info["confidence"] = confidence
        info["matched_by"] = matched_by

    if not domain or not has_password:
        return [], info

    if matched_by == "phash" and brand and confidence >= 0.7:
        from .brand_match import is_legit_domain, normalize_domain

        norm_domain = normalize_domain(domain)
        if norm_domain and not is_legit_domain(brand, norm_domain):
            evidence = (
                f"brand={brand} domain={norm_domain} "
                f"confidence={confidence} matched_by=phash"
            )
            info["mismatch"] = True
            return [Reason("BRAND_DOMAIN_MISMATCH", "phishing", evidence)], info
        info["legit_domain"] = True
        return [], info

    mismatch = detect_brand_domain_mismatch(
        text, domain, has_credentials=True
    )
    if not mismatch:
        if brand:
            info["legit_domain"] = True
        return [], info

    info["mismatch"] = True
    evidence = (
        f"brand={mismatch['brand']} domain={mismatch['domain']} "
        f"confidence={mismatch['confidence']}"
    )
    return [Reason("BRAND_DOMAIN_MISMATCH", "phishing", evidence)], info


def _registrable_site(url_or_domain: str) -> str:
    """Return the registrable domain (eTLD+1) for a URL or bare host."""
    features = parse_url(url_or_domain or "")
    if features.domain and features.suffix:
        return f"{features.domain}.{features.suffix}".lower()
    return (features.hostname or "").lower()


def _official_cross_domain_actions(f) -> bool:
    """True when every off-site form action stays within the page brand.

    Legitimate brand pages may post to another host of the same brand
    (``online.sberbank.ru`` -> ``sberbank.ru``) or to a curated SSO domain.
    That is not exfiltration to a third party.
    """
    page = getattr(f, "page_origin", "") or getattr(f, "base_url", "")
    page_brand = official_brand_for_domain(page)
    if not page_brand:
        return False
    page_site = _registrable_site(page)
    external_actions = 0
    for form in getattr(f, "forms", []) or []:
        action = getattr(form, "action_resolved", "") or ""
        try:
            parsed = urlsplit(action)
        except ValueError:
            continue
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            continue
        if _registrable_site(action) == page_site:
            continue
        external_actions += 1
        if official_brand_for_domain(action) != page_brand:
            return False
    return external_actions > 0


def _attachment_reasons(f) -> list[Reason]:
    reasons: list[Reason] = []
    seen: set[str] = set()
    for attachment in getattr(f, "attachments", []) or []:
        name = getattr(attachment, "name", "") or "attachment"
        for flag in getattr(attachment, "nested_flags", []) or []:
            mapping = ATTACHMENT_FLAG_REASONS.get(flag)
            if not mapping or flag in seen:
                continue
            seen.add(flag)
            code, level = mapping
            reasons.append(Reason(code, level, f"nested:{name}"))
    return reasons


def evaluate_reasons(
    obj_type: str, f, screenshot_png: bytes = b""
) -> list[Reason]:
    reasons = []
    
    # URL
    if obj_type in ("url", "html"):
        if getattr(f, "is_ip_host", False): reasons.append(Reason("URL_IP_HOST", "suspicious"))
        shortener = getattr(f, "shortener", "")
        # Official brand domains that are also shorteners (t.me, wa.me,
        # youtu.be, clck.ru, vk.cc) are legitimate and must not be reported.
        if shortener and not official_brand_for_domain(shortener):
            reasons.append(Reason("URL_SHORTENER", "suspicious"))
        if getattr(f, "has_credentials", False): reasons.append(Reason("URL_CREDENTIALS", "suspicious"))
        if getattr(f, "is_idn", False): reasons.append(Reason("URL_IDN", "suspicious"))
        if getattr(f, "non_standard_port", False): reasons.append(Reason("URL_PORT", "suspicious"))
        checked_url = getattr(f, "base_url", "") or getattr(f, "raw", "")
        if checked_url:
            typo_target = detect_brand_typo(checked_url)
            if typo_target:
                reasons.append(
                    Reason("BRAND_TYPO_DOMAIN", "suspicious", f"imitates={typo_target}")
                )

    if obj_type == "js" and getattr(f, "looks_obfuscated", False):
        reasons.append(Reason("SUSPICIOUS_JS", "suspicious"))
    
    # HTML
    if obj_type == "html":
        brand_reasons, brand_info = _brand_assessment(
            obj_type, f, screenshot_png=screenshot_png
        )
        if getattr(f, "cross_domain_action", False) and not _official_cross_domain_actions(f):
            reasons.append(Reason("HTML_CROSS_DOMAIN_ACTION", "phishing"))
        # A password field is expected on the brand's own login page.  Only
        # treat it as a signal when the page is not hosted by a curated
        # legitimate domain for any brand.
        page = getattr(f, "page_origin", "") or getattr(f, "base_url", "")
        brand_legit = bool((brand_info or {}).get("legit_domain")) or bool(
            official_brand_for_domain(page)
        )
        if getattr(f, "password_capture", False) and not brand_legit:
            reasons.append(Reason("HTML_PASSWORD_CAPTURE", "suspicious"))
        if getattr(f, "meta_refresh_url", ""): reasons.append(Reason("HTML_META_REFRESH", "suspicious"))
        if getattr(f, "displayed_link_mismatch", False):
            examples = getattr(f, "displayed_link_mismatch_examples", []) or []
            reasons.append(
                Reason("HTML_LINK_MISMATCH", "suspicious", "; ".join(examples[:3]))
            )
        reasons.extend(brand_reasons)
        js = getattr(f, "js", None)
        if js is not None and (
            js.looks_obfuscated or js.posts_input_data or (js.defers_load and js.urls)
        ):
            reasons.append(Reason("SUSPICIOUS_JS", "suspicious"))
        
    # EML
    if obj_type == "eml":
        if getattr(f, "reply_to_domain_mismatch", False): reasons.append(Reason("EML_REPLY_TO_MISMATCH", "suspicious"))
        if "fail" in getattr(f, "auth_results", "").lower(): reasons.append(Reason("EML_AUTH_FAIL", "suspicious"))
        reasons.extend(_attachment_reasons(f))
        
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


def _deep_render(data: bytes, base_url: str) -> tuple[object | None, dict, bytes]:
    """Render an HTML page in an isolated browser and return post-JS features.

    Returns ``(features, meta, screenshot_png)``.  The render is optional: if
    Chromium is not available the caller keeps the static features and records
    the failure in the result metadata instead of failing the scan.  When
    ``RENDER_SERVICE_URL`` is configured, rendering happens in the isolated
    render-worker container.
    """
    html_text = data.decode("utf-8", errors="replace")
    want_screenshot = bool(os.getenv("BRAND_REFERENCE_FILE", "").strip())

    if RENDER_SERVICE_URL:
        try:
            import json
            import urllib.request

            from parsers.html_parser import parse_html

            request = urllib.request.Request(
                f"{RENDER_SERVICE_URL}/render",
                data=json.dumps(
                    {
                        "html": html_text,
                        "base_url": base_url,
                        "include_screenshot": want_screenshot,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=RENDER_TIMEOUT_SECONDS) as response:
                payload = json.loads(response.read().decode("utf-8"))
            meta = {
                "rendered": bool(payload.get("dom_html")),
                "mode": "service",
                "dom_length": payload.get("dom_length", 0),
                "screenshot_sha256": payload.get("screenshot_sha256", ""),
                "screenshot_size": payload.get("screenshot_size", 0),
                "request_count": payload.get("request_count", 0),
                "blocked_http_count": payload.get("blocked_http_count", 0),
            }
            if payload.get("errors"):
                meta["errors"] = payload["errors"]
            shot_bytes = b""
            if payload.get("screenshot_b64"):
                try:
                    shot_bytes = base64.b64decode(payload["screenshot_b64"])
                except Exception:
                    shot_bytes = b""
            if not payload.get("dom_html"):
                return None, meta, shot_bytes
            return parse_html(payload["dom_html"], base_url=base_url), meta, shot_bytes
        except Exception as exc:
            return None, {
                "rendered": False,
                "mode": "service",
                "errors": [f"render service error: {exc}"],
            }, b""

    try:
        from render.renderer import render_html
    except Exception as exc:  # pragma: no cover - import guard
        return None, {"rendered": False, "mode": "local", "errors": [f"render import error: {exc}"]}, b""

    try:
        rendered = render_html(html_text, base_url=base_url)
    except Exception as exc:
        return None, {"rendered": False, "mode": "local", "errors": [f"render error: {exc}"]}, b""

    meta = {
        "rendered": not rendered.errors or bool(rendered.dom_html),
        "mode": "local",
        "dom_length": rendered.dom_length,
        "screenshot_sha256": rendered.screenshot_sha256,
        "screenshot_size": rendered.screenshot_size,
        "request_count": len(rendered.requests),
        "blocked_http_count": len(rendered.blocked_http),
    }
    if rendered.errors:
        meta["errors"] = rendered.errors[:5]
    if not rendered.dom_html:
        return None, meta, rendered.screenshot_png
    return rendered.rendered, meta, rendered.screenshot_png


def analyze_object(
    data: bytes,
    filename: str = "",
    base_url: str = "",
    deep: bool = False,
) -> AnalysisResult:
    timings_ms: dict[str, float] = {}
    with StageTimer() as total_timer:
        # 1. Пытаемся определить тип и распарсить
        try:
            with StageTimer() as t_parse:
                obj_type, features, errors = detect_and_parse(data, filename, base_url)
            timings_ms["parse"] = t_parse.elapsed_ms
            if not isinstance(errors, list):
                errors = []
        except Exception as e:
            logger.error(f"Критическая ошибка парсинга файла {filename}: {str(e)}")
            return AnalysisResult(
                sha256=hashlib.sha256(data).hexdigest() if data else "",
                type="unknown",
                verdict="unknown",
                features={},
                errors=[f"critical_parse_error: {str(e)}"]
            )

        # 1b. Опциональный глубокий разбор HTML: выполнение JS в изолированном
        # браузере, DOM после JS и скриншот. По умолчанию выключен.
        render_meta: dict | None = None
        screenshot_png = b""
        if deep and obj_type == "html":
            with StageTimer() as t_render:
                rendered_features, render_meta, screenshot_png = _deep_render(data, base_url)
            timings_ms["render"] = t_render.elapsed_ms
            if render_meta and render_meta.get("errors"):
                logger.warning(f"Ошибки рендера {filename}: {render_meta['errors']}")
            if rendered_features is not None:
                if base_url:
                    rendered_features.base_url = base_url
                features = rendered_features

        # 2. Считаем хеш
        sha256 = hashlib.sha256(data).hexdigest() if data else ""

        # 3. Оцениваем причины (тоже в try, чтобы правила не ломали пайплайн)
        with StageTimer() as t_reasons:
            try:
                reasons = evaluate_reasons(obj_type, features, screenshot_png=screenshot_png)
            except Exception as e:
                reasons = []
                errors.append(f"reason_evaluation_error: {str(e)}")
                logger.error(f"Ошибка оценки правил для {filename}: {str(e)}")
        timings_ms["reasons"] = t_reasons.elapsed_ms

        # 4. Вердикт по комбинированной политике: один признак не даёт phishing.
        rule_verdict = compute_verdict(reasons)

        # 5. Дополнительный URL-only ML. Правила остаются авторитетными; ML может только повысить подозрительность.
        ml_verdict = None
        ml_payload = None
        if ENABLE_EXPERIMENTAL_ML and obj_type == "url" and not errors:
            with StageTimer() as t_ml:
                try:
                    from ml.model_registry import predict_url_features
                    from ml.url_v2 import extract_url_v2_features, has_actionable_ml_risk
                    ml_payload = predict_url_features(asdict(features))
                    if ml_payload is not None:
                        raw_url = getattr(features, "raw", "") or getattr(features, "base_url", "")
                        if not has_actionable_ml_risk(extract_url_v2_features(raw_url), raw_url):
                            ml_payload = dict(ml_payload)
                            ml_payload.update({
                                "verdict": "clean",
                                "probability": min(
                                    float(ml_payload.get("probability") or 0.0), 0.49
                                ),
                                "reason_codes": [],
                                "top_features": [],
                                "top_ngrams": [],
                                "structural_risk": False,
                                "gate_reason": "no_structural_risk",
                            })
                        ml_verdict = ml_payload["verdict"]
                        if ml_verdict != "clean" and rule_verdict == "clean":
                            code = (
                                "ML_URL_V2_SIGNAL"
                                if ml_payload.get("model_family") == "url_v2_classical"
                                else "ML_URL_SIGNAL"
                            )
                            evidence = ml_payload.get("explanation_ru") or (
                                f"url_model_probability={ml_payload['probability']:.4f}"
                            )
                            reasons.append(Reason(code, "suspicious", evidence))
                except Exception as e:
                    errors.append(f"url_ml_error: {e}")
                    logger.warning(f"Ошибка URL ML для {filename}: {e}")
            timings_ms["ml"] = t_ml.elapsed_ms

        verdict = fuse_verdicts(rule_verdict, ml_verdict, ENABLE_EXPERIMENTAL_ML)
        if errors and verdict == "clean":
            verdict = "unknown"

        # 6. Собираем признаки; для HTML добавляем сведения о бренде и рендере.
        features_dict = asdict(features) if hasattr(features, "__dataclass_fields__") else {}
        brand_info = None
        if obj_type == "html":
            _, brand_info = _brand_assessment(obj_type, features, screenshot_png=screenshot_png)
            if brand_info:
                features_dict["brand"] = brand_info
        if render_meta is not None:
            features_dict["render"] = render_meta

    timings_ms["total"] = total_timer.elapsed_ms

    try:
        from rules.export import GENERATOR_VERSION as rules_version
    except Exception:
        rules_version = "unknown"

    features_dict["audit"] = {
        "timings_ms": timings_ms,
        "versions": {
            "pipeline": API_VERSION,
            "rules": rules_version,
            "ml_model": ml_payload.get("model_version") if isinstance(ml_payload, dict) else None,
        },
    }

    # 7. Логируем результат (с маскированием чувствительных query-параметров).
    log_event(
        "analysis_complete",
        filename=filename or "unknown",
        sha256=sha256[:12],
        type=obj_type,
        deep=deep,
        verdict=verdict,
        reasons=[r.code for r in reasons],
        brand=(brand_info or {}).get("detected_brand"),
        ml_model=(ml_payload or {}).get("model_version") if isinstance(ml_payload, dict) else None,
        base_url=mask_sensitive_url(base_url) if base_url else None,
        duration_ms=timings_ms["total"],
        errors_count=len(errors),
    )
    if errors:
        logger.warning(f"Ошибки при обработке {filename}: {errors}")

    # 8. Возвращаем результат
    return AnalysisResult(
        sha256=sha256,
        type=obj_type,
        verdict=verdict,
        reasons=reasons,
        features=features_dict,
        errors=errors,
        ml=ml_payload,
    )
