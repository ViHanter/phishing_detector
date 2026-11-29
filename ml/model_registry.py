"""Load URL classifiers: classical v2 first, legacy 8-feature model as fallback."""
from __future__ import annotations

from functools import lru_cache

from .dataset import URL_FEATURE_NAMES
from .save_model import load_json_artifact, load_model
from .url_v2 import (
    URL_V2_FEATURE_NAMES,
    explain_url_v2,
    extract_url_v2_features,
    feature_vector,
    has_actionable_contextual_ml_risk,
    has_actionable_ml_risk,
    normalize_char_input,
    trusted_host_source,
)

V2_MODEL = "url_v2_model.pkl"
V2_METADATA = "url_v2_metadata.json"
LEGACY_MODEL = "url_model_real.pkl"
LEGACY_METADATA = "url_model_real_metadata.json"


@lru_cache(maxsize=1)
def load_url_v2_model():
    metadata = load_json_artifact(V2_METADATA) or {}
    if metadata.get("feature_schema") != "url_v2":
        return None, metadata
    bundle = load_model(V2_MODEL)
    if not isinstance(bundle, dict) or bundle.get("model_family") != "url_v2_classical":
        return None, metadata
    if bundle.get("feature_names") != URL_V2_FEATURE_NAMES:
        return None, metadata
    return bundle, metadata


@lru_cache(maxsize=1)
def load_legacy_url_model():
    metadata = load_json_artifact(LEGACY_METADATA) or {}
    if metadata.get("feature_names") != URL_FEATURE_NAMES:
        return None, metadata
    return load_model(LEGACY_MODEL), metadata


def load_url_model():
    """Return the preferred classical model, or the legacy model if absent."""
    bundle, metadata = load_url_v2_model()
    if bundle is not None:
        return bundle, metadata
    return load_legacy_url_model()


def _predict_v2(bundle: dict, metadata: dict, url: str) -> dict:
    char_model = bundle["char_model"]
    struct_model = bundle["struct_model"]
    weight = float(metadata.get("blend_weight_char", bundle.get("blend_weight_char", 0.5)))
    threshold = float(metadata.get("threshold_suspicious", 0.5))
    char_view = str(metadata.get("char_view", bundle.get("char_view", "host_path")))

    features = extract_url_v2_features(url)
    raw_probability = (
        weight * float(char_model.predict_proba([normalize_char_input(url, char_view)])[0][1])
        + (1.0 - weight) * float(struct_model.predict_proba([feature_vector(url)])[0][1])
    )
    probability = raw_probability

    source = trusted_host_source(url)
    trusted = bool(source)
    risky = has_actionable_ml_risk(features, url)
    gated = not risky

    # Static KB cap: known brands/sites and apex/www domains from the local
    # Tranco/Majestic top-1M list never raise the verdict on their own.
    capped = trusted and raw_probability >= threshold
    if gated or capped:
        probability = min(probability, min(0.49, threshold - 0.05))

    # A bare login/account token on an unknown host is still suspicious even
    # when the calibrated score is low after hard-negative training.
    contextual_only = has_actionable_contextual_ml_risk(features, url)
    context_boosted = contextual_only and probability < threshold
    if context_boosted:
        probability = float(threshold)

    explanation = explain_url_v2(
        url, features, probability, None if (trusted or gated) else char_model, threshold,
        char_view=char_view,
    )
    if capped:
        kb_name = (
            "известных брендов" if source == "brand"
            else "популярных доменов Tranco/Majestic"
        )
        explanation["explanation_ru"] += (
            f" Домен входит в базу {kb_name}, поэтому сигнал не повышает вердикт."
        )
    if gated:
        explanation["explanation_ru"] += (
            " Структурных признаков риска не найдено, поэтому ML не повышает вердикт."
        )
        explanation["reason_codes"] = []
        explanation["top_features"] = []
        explanation["top_ngrams"] = []
    if context_boosted:
        explanation["explanation_ru"] += (
            " Контекстный токен на недоверенном хосте сохраняет подозрительный вердикт."
        )

    return {
        "model_family": "url_v2_classical",
        "model_version": metadata.get("model_version", "url-v2"),
        "candidate": metadata.get("selected_candidate"),
        "verdict": "suspicious" if probability >= threshold else "clean",
        "probability": round(probability, 6),
        "raw_probability": round(raw_probability, 6) if (capped or gated or context_boosted) else None,
        "threshold_suspicious": threshold,
        "threshold_phishing": float(metadata.get("threshold_phishing", 1.0)),
        "explanation_ru": explanation["explanation_ru"],
        "reason_codes": explanation["reason_codes"],
        "top_features": explanation["top_features"],
        "top_ngrams": explanation["top_ngrams"],
        "trusted_brand_host": trusted,
        "trusted_host_source": source or None,
        "structural_risk": risky,
        "gate_reason": "no_structural_risk" if gated else None,
    }


def _predict_legacy(model, metadata: dict, features: dict) -> dict:
    boolean_features = {"is_ip_host", "is_idn", "shortener", "has_credentials", "non_standard_port"}
    vector = [[
        float(bool(features.get(name, 0))) if name in boolean_features
        else float(features.get(name, 0) or 0)
        for name in URL_FEATURE_NAMES
    ]]
    raw_probability = float(model.predict_proba(vector)[0][1])
    probability = raw_probability
    raw_url = str(features.get("raw") or "")
    risky = has_actionable_ml_risk(extract_url_v2_features(raw_url), raw_url) if raw_url else False
    gated = not risky
    if gated:
        probability = min(probability, 0.49)
    threshold = float(metadata.get("threshold_phishing", 0.7))
    suspicious = float(metadata.get("threshold_suspicious", threshold))
    verdict = "clean" if gated else (
        "phishing" if probability >= threshold else "suspicious" if probability >= suspicious else "clean"
    )
    return {
        "model_family": "url_legacy_8_features",
        "model_version": metadata.get("model_version", "url-legacy"),
        "verdict": verdict,
        "probability": round(probability, 6),
        "raw_probability": round(raw_probability, 6) if gated else None,
        "explanation_ru": f"8-признаковая модель: вероятность фишинга {probability:.0%}.",
        "reason_codes": [],
        "trusted_brand_host": False,
        "structural_risk": risky,
        "gate_reason": "no_structural_risk" if gated else None,
    }


def predict_url_features(features: dict):
    """Return ML signal for a URL, or None when no compatible model is installed."""
    model, metadata = load_url_model()
    if model is None:
        return None
    if metadata.get("feature_schema") == "url_v2" or metadata.get("model_family") == "url_v2_classical":
        url = str(features.get("raw") or "").strip()
        if not url:
            return None
        return _predict_v2(model, metadata, url)
    return _predict_legacy(model, metadata, features)
