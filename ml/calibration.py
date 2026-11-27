"""Threshold selection helpers. Validation performance is not a future guarantee."""
import numpy as np


def select_threshold_for_max_fpr(y_true, probabilities, max_fpr: float = 0.01) -> float:
    """Choose the lowest threshold meeting the requested validation FPR.

    If the requested FPR cannot be reached at any threshold in [0, 1], return
    a value strictly above the largest validation score. This explicitly
    produces zero positive predictions rather than falsely reporting 1.0 as
    a threshold that meets the constraint.
    """
    y = np.asarray(y_true)
    p = np.asarray(probabilities, dtype=float)
    if y.ndim != 1 or p.ndim != 1 or len(y) != len(p) or len(y) == 0:
        raise ValueError("y_true и probabilities должны быть непустыми одномерными массивами одинаковой длины")
    if not np.isfinite(p).all() or np.any((p < 0.0) | (p > 1.0)):
        raise ValueError("Вероятности должны быть конечными числами в диапазоне [0, 1]")
    if not 0.0 <= max_fpr <= 1.0:
        raise ValueError("max_fpr должен быть в диапазоне [0, 1]")
    if not np.isin(y, [0, 1]).all():
        raise ValueError("y_true должен содержать только метки 0 и 1")

    clean = p[y == 0]
    if len(clean) == 0:
        raise ValueError("В validation должны быть легитимные примеры")

    candidates = sorted(set([0.0, 1.0, *p.tolist()]))
    feasible = [threshold for threshold in candidates
                if float(np.mean(clean >= threshold)) <= max_fpr]
    if feasible:
        return float(min(feasible))

    # Even threshold=1.0 still exceeds the target (e.g. clean score == 1).
    # A threshold just above the maximum score yields zero predictions.
    return float(np.nextafter(float(np.max(p)), np.inf))
