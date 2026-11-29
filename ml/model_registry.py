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
    is_known_legitimate_host,
    normalize_char_input,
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

    raw_probability = (
        weight * float(char_model.predict_proba([normalize_char_input(url, char_view)])[0][1])
        + (1.0 - weight) * float(struct_model.predict_proba([feature_vector(url)])[0][1])
    )
    probability = raw_probability
    trusted = is_known_legitimate_host(url)

    # Static brand KB: a known brand on its own registrable domain is allowed,
    # even when the path contains video ids, hyphens or login-like tokens.
    capped = trusted and raw_probability >= threshold
    if capped:
        probability = min(probability, min(0.49, threshold - 0.05))

    features = extract_url_v2_features(url)
    explanation = explain_url_v2(
        url, features, probability, None if trusted else char_model, threshold,
        char_view=char_view,
    )
    if capped:
        explanation["explanation_ru"] += (
            " Домен входит в базу известных брендов, поэтому сигнал не повышает вердикт."
        )

    return {
        "model_family": "url_v2_classical",
        "model_version": metadata.get("model_version", "url-v2"),
        "candidate": metadata.get("selected_candidate"),
        "verdict": "suspicious" if probability >= threshold else "clean",
        "probability": round(probability, 6),
        "raw_probability": round(raw_probability, 6) if capped else None,
        "threshold_suspicious": threshold,
        "threshold_phishing": float(metadata.get("threshold_phishing", 1.0)),
        "explanation_ru": explanation["explanation_ru"],
        "reason_codes": explanation["reason_codes"],
        "top_features": explanation["top_features"],
        "top_ngrams": explanation["top_ngrams"],
        "trusted_brand_host": trusted,
    }


def _predict_legacy(model, metadata: dict, features: dict) -> dict:
    boolean_features = {"is_ip_host", "is_idn", "shortener", "has_credentials", "non_standard_port"}
    vector = [[
        float(bool(features.get(name, 0))) if name in boolean_features
        else float(features.get(name, 0) or 0)
        for name in URL_FEATURE_NAMES
    ]]
    probability = float(model.predict_proba(vector)[0][1])
    threshold = float(metadata.get("threshold_phishing", 0.7))
    suspicious = float(metadata.get("threshold_suspicious", threshold))
    verdict = "phishing" if probability >= threshold else "suspicious" if probability >= suspicious else "clean"
    return {
        "model_family": "url_legacy_8_features",
        "model_version": metadata.get("model_version", "url-legacy"),
        "verdict": verdict,
        "probability": round(probability, 6),
        "explanation_ru": f"8-признаковая модель: вероятность фишинга {probability:.0%}.",
        "reason_codes": [],
        "trusted_brand_host": False,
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
