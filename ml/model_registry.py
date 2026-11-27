"""Loads the separately trained URL-only model and enforces feature-schema compatibility."""
from .save_model import load_model, load_json_artifact
from .dataset import URL_FEATURE_NAMES


def load_url_model():
    metadata = load_json_artifact("url_model_real_metadata.json") or {}
    if metadata.get("feature_names") != URL_FEATURE_NAMES:
        return None, metadata
    return load_model("url_model_real.pkl"), metadata


def predict_url_features(features: dict):
    """Return None when no compatible real-data model has been trained."""
    model, metadata = load_url_model()
    if model is None:
        return None
    boolean_features = {"is_ip_host", "is_idn", "shortener", "has_credentials", "non_standard_port"}
    vector = [[
        float(bool(features.get(name, 0))) if name in boolean_features
        else float(features.get(name, 0) or 0)
        for name in URL_FEATURE_NAMES
    ]]
    probability = float(model.predict_proba(vector)[0][1])
    threshold = float(metadata.get("threshold_phishing", 0.7))
    return {"verdict": "phishing" if probability >= threshold else "clean",
            "probability": round(probability, 4), "threshold": threshold}
