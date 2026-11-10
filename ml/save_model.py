import pickle
from pathlib import Path
from sklearn.linear_model import LogisticRegression

MODELS_DIR = Path(__file__).parent / "models"
MODELS_DIR.mkdir(exist_ok=True)

def save_model(model, name: str = "baseline_v1.pkl"):
    path = MODELS_DIR / name
    with open(path, "wb") as f:
        pickle.dump(model, f)
    print(f"Модель сохранена в {path}")

def load_model(name: str = "baseline_v1.pkl"):
    path = MODELS_DIR / name
    if not path.exists():
        return None
    with open(path, "rb") as f:
        return pickle.load(f)