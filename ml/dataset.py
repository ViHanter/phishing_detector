"""Validated CSV ingestion for URL features available at runtime."""
from pathlib import Path
import numpy as np
import pandas as pd

URL_FEATURE_NAMES = [
    "is_ip_host", "is_idn", "shortener", "has_credentials",
    "non_standard_port", "url_length", "subdomain_count", "path_depth",
]


def load_feature_csv(path: str | Path, label_column: str = "label"):
    frame = pd.read_csv(path)
    missing = [name for name in URL_FEATURE_NAMES if name not in frame.columns]
    if missing:
        raise ValueError(f"В CSV отсутствуют признаки: {', '.join(missing)}")
    if label_column not in frame.columns:
        raise ValueError(f"Не найдена колонка метки: {label_column}")

    frame = frame[URL_FEATURE_NAMES + [label_column]].dropna().copy()
    try:
        labels_numeric = pd.to_numeric(frame[label_column], errors="raise")
        features_numeric = frame[URL_FEATURE_NAMES].apply(pd.to_numeric, errors="raise")
    except (TypeError, ValueError) as exc:
        raise ValueError("Признаки и метки должны быть числовыми") from exc

    if not np.isfinite(features_numeric.to_numpy(dtype=float)).all():
        raise ValueError("Признаки должны содержать только конечные числа")
    if not labels_numeric.isin([0, 1]).all():
        raise ValueError("Метки должны быть бинарными: 0=benign, 1=phishing")
    if set(labels_numeric.astype(int).unique().tolist()) != {0, 1}:
        raise ValueError("Для обучения нужны оба класса: 0 и 1")

    return features_numeric.astype(float), labels_numeric.astype(int)
