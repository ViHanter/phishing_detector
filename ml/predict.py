"""Модуль инференса (предсказания) ML-модели.

Заменяет начальную заглушку на полноценный конвейер вывода:
- Оценка вероятности фишинга реальной ML-моделью по вектору признаков.
- Учет результатов визуального анализа бренда и домена (Visual Brand Matcher).
- Применение калиброванных порогов (с защитой от FP на легитимных данных).
- Формирование объяснения (XAI) на русском языке и списка кодов причин.
- Сохранение полной обратной совместимости со старыми вызовами predict_probability(verdict).
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union
import numpy as np

from .features import FEATURE_NAMES, extract_features_dict, to_vector
from .brand_detector import get_brand_detector, BrandMatchResult
from .explain import explain_prediction
from .save_model import load_model, load_json_artifact


@dataclass
class MLPredictionResult:
    """Полный результат работы ML-модуля над объектом."""
    verdict: str  # "clean", "suspicious", "phishing"
    probability: float  # Вероятность принадлежности к фишингу [0.0 ... 1.0]
    confidence: float
    threshold_phishing: float
    threshold_suspicious: float
    features: dict[str, float] = field(default_factory=dict)
    brand_match: Optional[BrandMatchResult] = None
    reason_codes: list[str] = field(default_factory=list)
    top_contributing_features: list[dict[str, Any]] = field(default_factory=list)
    explanation_ru: str = ""


# Кэш загруженных моделей
_CACHED_MODEL = None
_CACHED_COEFS = None
_CACHED_METADATA = None


def _get_active_model():
    global _CACHED_MODEL, _CACHED_COEFS, _CACHED_METADATA
    if _CACHED_MODEL is None:
        _CACHED_MODEL = load_model("baseline_v1.pkl")
    if _CACHED_COEFS is None:
        _CACHED_COEFS = load_json_artifact("coefficients.json") or {}
    if _CACHED_METADATA is None:
        _CACHED_METADATA = load_json_artifact("training_metadata.json") or {}
    return _CACHED_MODEL, _CACHED_COEFS, _CACHED_METADATA


def predict_probability(input_data: Union[str, dict, list, Any]) -> float:
    """Оценивает вероятность фишинга.
    
    Сохраняет 100% обратную совместимость со старыми вызовами predict_probability(verdict: str).
    При передаче словаря или вектора признаков вычисляет реальную вероятность моделью.
    """
    # 1. Обратная совместимость со строковым вердиктом
    if isinstance(input_data, str):
        verdict = input_data.strip().lower()
        if verdict == "phishing":
            return 0.98
        elif verdict == "suspicious":
            return 0.65
        return 0.01

    # 2. Вычисление по признакам
    model, _, _ = _get_active_model()
    if model is None:
        # Эвристический фолбэк, если файл модели ещё не создан
        f_dict = extract_features_dict(input_data)
        critical_count = sum([
            f_dict.get("cross_domain_action", 0),
            f_dict.get("has_macros", 0),
            f_dict.get("path_traversal", 0),
            f_dict.get("brand_domain_mismatch", 0)
        ])
        if critical_count > 0:
            return 0.95
        if sum(f_dict.values()) > 0:
            return 0.60
        return 0.02

    vector = to_vector(input_data)
    X = np.array([vector])
    if hasattr(model, "predict_proba"):
        prob = float(model.predict_proba(X)[0][1])
    else:
        prob = float(model.predict(X)[0])
    return round(prob, 4)


def predict(
    data_or_features: Union[dict, list, Any],
    domain: str = "",
    image_bytes: Optional[bytes] = None,
    text: str = ""
) -> MLPredictionResult:
    """Основной метод инференса ML-подсистемы.
    
    Принимает извлеченные признаки, проверяет бренд и домен, запускает
    классификатор, применяет калиброванные пороги и генерирует объяснение.
    """
    model, coef_dict, metadata = _get_active_model()
    features_dict = extract_features_dict(data_or_features)

    # 1. Визуальное определение бренда и проверка несоответствия «бренд — домен»
    brand_detector = get_brand_detector()
    brand_match = brand_detector.evaluate(
        image_bytes=image_bytes,
        text=text,
        domain_or_url=domain
    )

    if brand_match.is_mismatch:
        features_dict["brand_domain_mismatch"] = 1.0

    # 2. Оценка вероятности моделью
    vector = [features_dict.get(name, 0.0) for name in FEATURE_NAMES]
    if model is not None:
        X = np.array([vector])
        if hasattr(model, "predict_proba"):
            probability = float(model.predict_proba(X)[0][1])
        else:
            probability = float(model.predict(X)[0])
    else:
        # Запасной расчет по взвешенной сумме признаков
        critical = (
            features_dict.get("cross_domain_action", 0) +
            features_dict.get("has_macros", 0) +
            features_dict.get("path_traversal", 0) +
            features_dict.get("brand_domain_mismatch", 0)
        )
        if critical >= 1.0:
            probability = 0.95
        elif sum(features_dict.values()) >= 1.0:
            probability = 0.60
        else:
            probability = 0.02

    # Коррекция вероятности при подтвержденном несоответствии бренда
    if brand_match.is_mismatch:
        probability = max(probability, 0.96)

    # 3. Пороги классификации из метаданных обучения
    phish_thresh = metadata.get("threshold_phishing", 0.70)
    susp_thresh = metadata.get("threshold_suspicious", 0.40)

    # 4. Вынесение вердикта
    if probability >= phish_thresh or brand_match.is_mismatch:
        verdict = "phishing"
    elif probability >= susp_thresh:
        verdict = "suspicious"
    else:
        verdict = "clean"

    confidence = round(probability if verdict != "clean" else (1.0 - probability), 3)

    # 5. Генерация XAI-объяснения
    explanation_info = explain_prediction(
        features_dict=features_dict,
        coef_dict=coef_dict,
        probability=probability,
        verdict=verdict,
        brand_match=brand_match
    )

    reason_codes = explanation_info.get("reason_codes", [])
    if brand_match.is_mismatch and "BRAND_DOMAIN_MISMATCH" not in reason_codes:
        reason_codes.insert(0, "BRAND_DOMAIN_MISMATCH")

    return MLPredictionResult(
        verdict=verdict,
        probability=round(probability, 4),
        confidence=confidence,
        threshold_phishing=phish_thresh,
        threshold_suspicious=susp_thresh,
        features=features_dict,
        brand_match=brand_match,
        reason_codes=reason_codes,
        top_contributing_features=explanation_info.get("top_contributing_features", []),
        explanation_ru=explanation_info.get("explanation_ru", "")
    )
