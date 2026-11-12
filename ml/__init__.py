"""ML-подсистема Phishing Intelligence Pipeline.

Модули:
- features: Извлечение признаков из всех типов объектов (URL, HTML, JS, вложения, бренд)
- baseline: Интерпретируемые классификаторы (Logistic Regression, Decision Tree) и калибровка
- predict: Инференс вероятности, вердикта и XAI-объяснений
- brand_detector: Визуальное определение бренда и проверка несоответствия «бренд — домен»
- phash: Перцептивное хеширование (pHash, dHash, сходство)
- rule_extractor: Извлечение компактных правил для антиспам-движка
- explain: Локальная и глобальная интерпретация решений модели
- save_model: Сериализация и версионирование моделей и артефактов
"""

from .features import (
    FEATURE_NAMES,
    FEATURE_DESCRIPTIONS_RU,
    FEATURE_REASON_MAP,
    extract_features_dict,
    to_vector,
)
from .phash import (
    get_phash,
    get_dhash,
    hamming_distance,
    hash_similarity,
)
from .brand_detector import (
    VisualBrandDetector,
    BrandMatchResult,
    get_brand_detector,
)
from .baseline import (
    train_baseline,
    train_tree,
    train_random_forest,
    calibrate_threshold,
)
from .rule_extractor import (
    extract_rules_from_tree,
    filter_rules_against_legit,
    export_compact_rules_json,
)
from .explain import (
    explain_prediction,
    explain_global_importance,
)
from .save_model import (
    save_model,
    load_model,
    save_json_artifact,
    load_json_artifact,
)
from .predict import (
    predict,
    predict_probability,
    MLPredictionResult,
)

__all__ = [
    "FEATURE_NAMES",
    "FEATURE_DESCRIPTIONS_RU",
    "FEATURE_REASON_MAP",
    "extract_features_dict",
    "to_vector",
    "get_phash",
    "get_dhash",
    "hamming_distance",
    "hash_similarity",
    "VisualBrandDetector",
    "BrandMatchResult",
    "get_brand_detector",
    "train_baseline",
    "train_tree",
    "train_random_forest",
    "calibrate_threshold",
    "extract_rules_from_tree",
    "filter_rules_against_legit",
    "export_compact_rules_json",
    "explain_prediction",
    "explain_global_importance",
    "save_model",
    "load_model",
    "save_json_artifact",
    "load_json_artifact",
    "predict",
    "predict_probability",
    "MLPredictionResult",
]
