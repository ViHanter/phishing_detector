"""Извлечение компактных решающих правил из ML-моделей (Rule Extraction).

Реализует требования ТЗ п. 4.1.3 и 4.1.7:
- Автоматическое извлечение правил вида «набор условий → вердикт» из дерева решений.
- Обязательная проверка каждого правила на заведомо легитимных данных до включения в пакет (FP = 0).
- Присвоение весов и кодов причин (Reason Codes).
- Экспорт пакета компактных правил в формате JSON для легкого антиспам-движка.
"""

from typing import Any
import numpy as np
from sklearn.tree import DecisionTreeClassifier, _tree

from .features import FEATURE_NAMES, FEATURE_DESCRIPTIONS_RU, FEATURE_REASON_MAP


def extract_rules_from_tree(
    tree_model: DecisionTreeClassifier,
    feature_names: list[str] = FEATURE_NAMES,
    min_samples: int = 1,
    min_confidence: float = 0.80
) -> list[dict[str, Any]]:
    """Извлекает решающие правила из обученного дерева решений."""
    tree_ = tree_model.tree_
    feature_name = [
        feature_names[i] if i != _tree.TREE_UNDEFINED else "undefined!"
        for i in tree_.feature
    ]

    extracted_rules = []

    def recurse(node, conditions):
        if tree_.feature[node] != _tree.TREE_UNDEFINED:
            name = feature_name[node]
            threshold = tree_.threshold[node]

            # Ветка влево: feature <= threshold (для бинарных: 0)
            recurse(tree_.children_left[node], conditions + [(name, "<=", threshold)])
            # Ветка вправо: feature > threshold (для бинарных: 1)
            recurse(tree_.children_right[node], conditions + [(name, ">", threshold)])
        else:
            # Листовая вершина
            value = tree_.value[node][0]
            total_samples = int(np.sum(value))
            if total_samples < min_samples:
                return

            # Класс 0 = clean, класс 1 = phishing
            clean_count = int(value[0])
            phish_count = int(value[1]) if len(value) > 1 else 0
            phish_prob = phish_count / total_samples

            # Извлекаем только фишинговые и подозрительные ветви
            if phish_prob >= min_confidence or (phish_prob >= 0.5 and total_samples >= 2):
                active_conditions = {}
                active_reasons = []

                for feat, op, th in conditions:
                    if op == ">" and th >= 0.0:  # Признак активирован (значение 1)
                        active_conditions[feat] = True
                        if feat in FEATURE_REASON_MAP:
                            active_reasons.append(FEATURE_REASON_MAP[feat])

                if not active_conditions:
                    return

                verdict = "phishing" if phish_prob >= 0.85 else "suspicious"
                weight = round(float(phish_prob), 2)
                rule_id = "ml_rule_" + "_".join(active_conditions.keys())

                desc_parts = [
                    FEATURE_DESCRIPTIONS_RU.get(k, k) for k in active_conditions.keys()
                ]
                desc = " & ".join(desc_parts)

                extracted_rules.append({
                    "id": rule_id,
                    "description": desc,
                    "conditions": active_conditions,
                    "verdict": verdict,
                    "weight": weight,
                    "reasons": sorted(list(set(active_reasons))),
                    "samples_support": total_samples,
                    "phish_probability": round(float(phish_prob), 3)
                })

    recurse(0, [])
    return extracted_rules


def filter_rules_against_legit(
    rules: list[dict[str, Any]],
    X_clean: list[list[float]],
    feature_names: list[str] = FEATURE_NAMES
) -> list[dict[str, Any]]:
    """Проверяет каждое правило на наборе заведомо легитимных объектов (ТЗ п. 4.1.7).
    
    Если правило срабатывает хотя бы на одном чистом объекте, оно ОТКЛОНЯЕТСЯ
    для гарантии строго нулевого уровня ложных срабатываний (FP = 0).
    """
    if not X_clean:
        return rules

    feat_idx_map = {name: idx for idx, name in enumerate(feature_names)}
    approved_rules = []

    for rule in rules:
        conds = rule["conditions"]
        has_fp = False

        for clean_sample in X_clean:
            match = True
            for feat_name, expected_val in conds.items():
                if feat_name in feat_idx_map:
                    val = bool(clean_sample[feat_idx_map[feat_name]])
                    if val != expected_val:
                        match = False
                        break
            if match:
                has_fp = True
                break

        if not has_fp:
            approved_rules.append(rule)

    return approved_rules


def export_compact_rules_json(
    rules: list[dict[str, Any]],
    version: str = "2.0-ml"
) -> dict[str, Any]:
    """Форматирует пакет артефактов в стандартный JSON-формат антиспам-движка."""
    formatted_rules = []
    for r in rules:
        cond_str = " && ".join(f"{k} == true" for k in r["conditions"].keys())
        formatted_rules.append({
            "id": r["id"],
            "description": r["description"],
            "condition": cond_str,
            "verdict": "phishing" if r["verdict"] == "phishing" else "suspect",
            "reason": r["reasons"][0] if r["reasons"] else "ml_suspicious",
            "weight": r["weight"],
            "source": "ml_decision_tree_extractor"
        })

    return {
        "version": version,
        "generated_by": "Phishing Intelligence Pipeline ML Rule Extractor",
        "total_rules": len(formatted_rules),
        "rules": formatted_rules
    }
