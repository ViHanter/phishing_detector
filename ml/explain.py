"""Объяснимый ИИ (Explainable AI / XAI) для интерпретации решений ML-моделей.

Реализует требования ТЗ п. 4.1.5:
- Локальная объяснимость: расчет вклада каждого признака в решение по объекту.
- Глобальная объяснимость: ранжирование значимости признаков модели (Log-Odds / Feature Importances).
- Автоматическая генерация понятного текстового пояснения вердикта на русском языке.
"""

from typing import Any, Optional
from .features import FEATURE_DESCRIPTIONS_RU, FEATURE_REASON_MAP


def explain_prediction(
    features_dict: dict[str, float],
    coef_dict: dict[str, float],
    probability: float,
    verdict: str,
    brand_match: Optional[Any] = None,
    top_k: int = 5
) -> dict[str, Any]:
    """Формирует детальное локальное объяснение вердикта ML-модели."""
    contributions = []

    for name, val in features_dict.items():
        if val > 0:
            weight = coef_dict.get(name, 1.0)
            score = round(weight * val, 3)
            contributions.append({
                "feature": name,
                "description": FEATURE_DESCRIPTIONS_RU.get(name, name),
                "reason_code": FEATURE_REASON_MAP.get(name, "SUSPICIOUS_FEATURE"),
                "value": val,
                "weight": weight,
                "contribution": score
            })

    # Сортируем по убыванию положительного вклада в фишинг
    contributions.sort(key=lambda x: x["contribution"], reverse=True)
    top_factors = contributions[:top_k]

    # Генерация человекочитаемого связного текста на русском языке
    explanation_text = _generate_russian_text(
        verdict=verdict,
        probability=probability,
        top_factors=top_factors,
        brand_match=brand_match
    )

    # Формируем перечень кодов причин для всех активированных признаков объекта
    active_reasons = []
    for name, val in features_dict.items():
        if val > 0 and name in FEATURE_REASON_MAP:
            code = FEATURE_REASON_MAP[name]
            if code not in active_reasons:
                active_reasons.append(code)

    return {
        "verdict": verdict,
        "probability": round(probability, 4),
        "explanation_ru": explanation_text,
        "top_contributing_features": top_factors,
        "reason_codes": active_reasons
    }


def _generate_russian_text(
    verdict: str,
    probability: float,
    top_factors: list[dict[str, Any]],
    brand_match: Optional[Any] = None
) -> str:
    """Генерирует связный текст на русском языке с обоснованием вердикта."""
    prob_pct = int(round(probability * 100))

    if verdict == "clean":
        return (
            f"Вердикт: ПРИЗНАКОВ ФИШИНГА НЕ ОБНАРУЖЕНО (вероятность фишинга {prob_pct}%). "
            f"Объект прошел проверку: опасные скрипты, скрытые перенаправления, формы перехвата "
            f"и несоответствия домена не зафиксированы."
        )

    status_ru = "ФИШИНГ" if verdict == "phishing" else "ПОДОЗРИТЕЛЬНО"
    lines = [f"Вердикт: {status_ru} (оценка вероятности угрозы: {prob_pct}%)."]

    if brand_match and getattr(brand_match, "is_mismatch", False):
        brand_name = getattr(brand_match, "detected_brand", "Известный бренд")
        conf = int(round(getattr(brand_match, "confidence", 0.0) * 100))
        lines.append(
            f"Критический фактор: обнаружена визуальная имитация бренда «{brand_name}» "
            f"(уверенность {conf}%), однако страница размещена на стороннем нелегитимном домене."
        )

    if top_factors:
        lines.append("Ключевые подтверждающие признаки:")
        for idx, factor in enumerate(top_factors, start=1):
            name_ru = factor["description"]
            code = factor["reason_code"]
            weight = factor["contribution"]
            lines.append(f"  {idx}. {name_ru} [{code}] (вклад: +{weight})")
    else:
        lines.append("Угроза определена по совокупности низкоуровневых признаков.")

    return "\n".join(lines)


def explain_global_importance(coef_dict: dict[str, float]) -> list[dict[str, Any]]:
    """Возвращает глобальный рейтинг значимости признаков (ТЗ п. 4.1.5)."""
    sorted_items = sorted(coef_dict.items(), key=lambda x: abs(x[1]), reverse=True)
    return [
        {
            "rank": rank + 1,
            "feature": name,
            "description": FEATURE_DESCRIPTIONS_RU.get(name, name),
            "reason_code": FEATURE_REASON_MAP.get(name, ""),
            "log_odds_weight": weight,
            "impact": "phishing" if weight > 0 else "benign"
        }
        for rank, (name, weight) in enumerate(sorted_items)
    ]
