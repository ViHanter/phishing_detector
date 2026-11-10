import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pickle
import json
from pathlib import Path
from sklearn.linear_model import LogisticRegression
from ml.features import to_vector, FEATURE_NAMES

MODELS_DIR = Path(__file__).parent / "models"
MODELS_DIR.mkdir(exist_ok=True)

def train_and_save():
    # Заглушка: в реальности здесь будет загрузка train.json и парсинг фикстур
    # Для демо создадим синтетические данные
    print("Подготовка данных для обучения...")
    
    # 0 = clean, 1 = phishing
    # Вектор: [is_ip_host, is_idn, shortener, has_credentials, cross_domain_action, password_capture, reply_to_mismatch, has_macros, has_javascript, path_traversal]
    X = [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0], # clean (легит)
        [0, 0, 0, 0, 1, 1, 0, 0, 0, 0], # phishing (html)
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0], # suspicious (ip host)
        [0, 0, 0, 0, 0, 0, 1, 0, 0, 0], # phishing (eml)
        [0, 0, 0, 0, 0, 0, 0, 1, 0, 0], # phishing (office macros)
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 1], # phishing (archive traversal)
    ]
    y = [0, 1, 0, 1, 1, 1]

    print("Обучение LogisticRegression...")
    clf = LogisticRegression(max_iter=1000, class_weight="balanced")
    clf.fit(X, y)

    # Сохраняем модель
    model_path = MODELS_DIR / "baseline_v1.pkl"
    with open(model_path, "wb") as f:
        pickle.dump(clf, f)
    print(f"[+] Модель сохранена: {model_path}")

    # Экспортируем коэффициенты (для роли Backend/правил)
    coef_dict = {name: round(float(coef), 3) for name, coef in zip(FEATURE_NAMES, clf.coef_[0])}
    coef_path = MODELS_DIR / "coefficients.json"
    with open(coef_path, "w", encoding="utf-8") as f:
        json.dump(coef_dict, f, indent=2, ensure_ascii=False)
    print(f"[+] Коэффициенты признаков сохранены: {coef_path}")

    print("\nТоп-3 самых важных признака:")
    sorted_coef = sorted(coef_dict.items(), key=lambda x: abs(x[1]), reverse=True)
    for name, coef in sorted_coef[:3]:
        print(f"  {name}: {coef}")

if __name__ == "__main__":
    train_and_save()