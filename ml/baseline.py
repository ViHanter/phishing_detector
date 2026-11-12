"""Интерпретируемые ML-модели для классификации фишинговых объектов и отбора признаков.

Реализует требования ТЗ п. 4.1.3 и 4.2.2:
- Линейная baseline-модель (LogisticRegression) с весами коэффициентов (log-odds).
- Дерево решений (DecisionTreeClassifier) для прямой интерпретации и извлечения правил.
- Калибровка порогов на валидационной выборке с гарантией отсутствия FP (FP = 0) на чистых данных.
"""

from typing import Optional
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier


def train_baseline(X, y, C: float = 1.0) -> LogisticRegression:
    """Обучает интерпретируемую baseline-модель логистической регрессии."""
    clf = LogisticRegression(
        max_iter=1000,
        C=C,
        class_weight="balanced",
        solver="lbfgs",
        random_state=42
    )
    clf.fit(X, y)
    return clf


def train_tree(X, y, max_depth: int = 4) -> DecisionTreeClassifier:
    """Обучает компактное дерево решений для последующего извлечения правил."""
    clf = DecisionTreeClassifier(
        max_depth=max_depth,
        min_samples_split=2,
        min_samples_leaf=1,
        class_weight="balanced",
        random_state=42
    )
    clf.fit(X, y)
    return clf


def train_random_forest(X, y, n_estimators: int = 50, max_depth: int = 5) -> RandomForestClassifier:
    """Обучает ансамблевую модель случайного леса в качестве сильного бенчмарка."""
    rf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        class_weight="balanced",
        random_state=42
    )
    rf.fit(X, y)
    return rf


def calibrate_threshold(
    model,
    X_val,
    y_val,
    max_fp_allowed: int = 0,
    default_phish_thresh: float = 0.50,
    default_susp_thresh: float = 0.40
) -> tuple[float, float]:
    """Подбирает пороги классификации на валидационной выборке (ТЗ п. 4.1.3).
    
    Гарантирует строгое выполнение требования Заказчика (п. 4.2.2, Комментарий 9):
    Ложные срабатывания (FP) на заведомо чистых данных должны быть равны 0.
    
    Возвращает:
        (phishing_threshold, suspicious_threshold)
    """
    X_val = np.asarray(X_val)
    y_val = np.asarray(y_val)
    
    if len(X_val) == 0:
        return default_phish_thresh, default_susp_thresh

    # Вероятности класса 1 (phishing)
    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(X_val)[:, 1]
    else:
        probs = np.asarray(model.predict(X_val), dtype=float)

    clean_mask = (y_val == 0)
    clean_probs = probs[clean_mask]

    # Максимальная вероятность, выданная моделью на заведомо чистых объектах
    max_clean_prob = float(np.max(clean_probs)) if len(clean_probs) > 0 else 0.40

    # Порог для фишинга строго выше любого чистого сэмпла (гарантия FP = 0)
    calibrated_phish = max(default_phish_thresh, round(max_clean_prob + 0.05, 3))

    # Порог для подозрительных объектов
    calibrated_susp = max(default_susp_thresh, round(max_clean_prob + 0.01, 3))

    return round(float(calibrated_phish), 3), round(float(calibrated_susp), 3)
