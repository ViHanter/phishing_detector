"""ML subsystem public API with lazy imports.

Heavy optional components (notably perceptual image hashing) are imported only
when their public symbols are requested. This keeps URL-only dataset tooling
usable without visual-analysis extras.
"""
from importlib import import_module

_EXPORTS = {
    "FEATURE_NAMES": ("features", "FEATURE_NAMES"),
    "FEATURE_DESCRIPTIONS_RU": ("features", "FEATURE_DESCRIPTIONS_RU"),
    "FEATURE_REASON_MAP": ("features", "FEATURE_REASON_MAP"),
    "extract_features_dict": ("features", "extract_features_dict"),
    "to_vector": ("features", "to_vector"),
    "get_phash": ("phash", "get_phash"),
    "get_dhash": ("phash", "get_dhash"),
    "hamming_distance": ("phash", "hamming_distance"),
    "hash_similarity": ("phash", "hash_similarity"),
    "VisualBrandDetector": ("brand_detector", "VisualBrandDetector"),
    "BrandMatchResult": ("brand_detector", "BrandMatchResult"),
    "get_brand_detector": ("brand_detector", "get_brand_detector"),
    "train_baseline": ("baseline", "train_baseline"),
    "train_tree": ("baseline", "train_tree"),
    "train_random_forest": ("baseline", "train_random_forest"),
    "calibrate_threshold": ("baseline", "calibrate_threshold"),
    "extract_rules_from_tree": ("rule_extractor", "extract_rules_from_tree"),
    "filter_rules_against_legit": ("rule_extractor", "filter_rules_against_legit"),
    "export_compact_rules_json": ("rule_extractor", "export_compact_rules_json"),
    "explain_prediction": ("explain", "explain_prediction"),
    "explain_global_importance": ("explain", "explain_global_importance"),
    "save_model": ("save_model", "save_model"),
    "load_model": ("save_model", "load_model"),
    "save_json_artifact": ("save_model", "save_json_artifact"),
    "load_json_artifact": ("save_model", "load_json_artifact"),
    "predict": ("predict", "predict"),
    "predict_probability": ("predict", "predict_probability"),
    "MLPredictionResult": ("predict", "MLPredictionResult"),
}

__all__ = list(_EXPORTS)


def __getattr__(name):
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attribute_name = _EXPORTS[name]
    value = getattr(import_module(f".{module_name}", __name__), attribute_name)
    globals()[name] = value
    return value
