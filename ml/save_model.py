"""Модуль сохранения и загрузки обученных ML-моделей и артефактов."""

import json
import pickle
from pathlib import Path
from typing import Any, Optional

MODELS_DIR = Path(__file__).parent / "models"
MODELS_DIR.mkdir(parents=True, exist_ok=True)


def save_model(model: Any, name: str = "baseline_v1.pkl") -> Path:
    """Сохраняет обученную модель в pickle (обратная совместимость)."""
    path = MODELS_DIR / name
    with open(path, "wb") as f:
        pickle.dump(model, f)
    print(f"Модель сохранена в {path}")
    return path


def load_model(name: str = "baseline_v1.pkl") -> Optional[Any]:
    """Загружает модель из pickle (обратная совместимость)."""
    path = MODELS_DIR / name
    if not path.exists():
        return None
    with open(path, "rb") as f:
        return pickle.load(f)


def save_json_artifact(data: Any, filename: str) -> Path:
    """Сохраняет артефакт в формате JSON."""
    path = MODELS_DIR / filename
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return path


def load_json_artifact(filename: str) -> Optional[Any]:
    """Загружает артефакт из JSON-файла."""
    path = MODELS_DIR / filename
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
