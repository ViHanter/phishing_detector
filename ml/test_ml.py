"""Unit-тесты для ML-подсистемы (ml/)."""

import io
from PIL import Image
import numpy as np
import pytest

from ml.features import FEATURE_NAMES, extract_features_dict, to_vector
from ml.phash import get_phash, get_dhash, hamming_distance, hash_similarity
from ml.brand_detector import VisualBrandDetector, BrandMatchResult
from ml.baseline import train_baseline, train_tree, calibrate_threshold
from ml.rule_extractor import extract_rules_from_tree, filter_rules_against_legit, export_compact_rules_json
from ml.explain import explain_prediction, explain_global_importance
from ml.predict import predict, predict_probability, MLPredictionResult
from ml.train import train_and_save


def _create_test_image(color=(255, 0, 0), size=(64, 64)) -> bytes:
    """Создает простое тестовое изображение в памяти."""
    img = Image.new("RGB", size, color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_feature_extraction():
    sample = {
        "features": {
            "is_ip_host": True,
            "shortener": "bit.ly",
            "cross_domain_action": True,
            "password_capture": True,
            "has_macros": False,
        }
    }
    f_dict = extract_features_dict(sample)
    assert f_dict["is_ip_host"] == 1.0
    assert f_dict["shortener"] == 1.0
    assert f_dict["cross_domain_action"] == 1.0
    assert f_dict["password_capture"] == 1.0
    assert f_dict["has_macros"] == 0.0

    vec = to_vector(sample)
    assert len(vec) == len(FEATURE_NAMES)
    assert isinstance(vec[0], float)


def test_phash_and_similarity():
    img1_bytes = _create_test_image(color=(255, 0, 0))
    img2_bytes = _create_test_image(color=(255, 0, 0))
    img3_bytes = _create_test_image(color=(0, 255, 0))

    h1 = get_phash(img1_bytes)
    h2 = get_phash(img2_bytes)
    h3 = get_phash(img3_bytes)

    assert not h1.startswith("error")
    # Одинаковые изображения имеют расстояние Хэмминга 0
    assert hamming_distance(h1, h2) == 0
    assert hash_similarity(h1, h2) == 1.0


def test_brand_detector():
    detector = VisualBrandDetector()

    # 1. Проверка легитимного домена
    assert detector.check_domain_legitimacy("Сбер", "sberbank.ru") is True
    assert detector.check_domain_legitimacy("Сбер", "online.sberbank.ru") is True
    assert detector.check_domain_legitimacy("Сбер", "evil-sber-bonus.ru") is False

    # 2. Детекция по ключевым словам и проверка mismatch
    res_legit = detector.evaluate(text="Добро пожаловать в Сбербанк Онлайн", domain_or_url="sberbank.ru")
    assert res_legit.detected_brand == "Сбер"
    assert res_legit.is_legit_domain is True
    assert res_legit.is_mismatch is False

    res_phish = detector.evaluate(text="Войдите в личный кабинет СберБанк", domain_or_url="http://sber-bonus-login.xyz/auth")
    assert res_phish.detected_brand == "Сбер"
    assert res_phish.is_legit_domain is False
    assert res_phish.is_mismatch is True
    assert res_phish.reason_code == "BRAND_DOMAIN_MISMATCH"


def test_model_training_and_zero_fp_calibration():
    # 0 = clean, 1 = phishing
    X_train = [
        [0.0] * len(FEATURE_NAMES),
        [0.0, 0.0, 0.0, 0.0, 1.0, 1.0] + [0.0] * (len(FEATURE_NAMES) - 6),
        [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0] + [0.0] * (len(FEATURE_NAMES) - 8),
    ]
    y_train = [0, 1, 1]

    model = train_baseline(X_train, y_train)
    assert hasattr(model, "predict_proba")

    # Валидация с чистыми и фишинговыми примерами
    X_val = [
        [0.0] * len(FEATURE_NAMES),
        [0.0, 0.0, 0.0, 0.0, 1.0, 1.0] + [0.0] * (len(FEATURE_NAMES) - 6),
    ]
    y_val = [0, 1]

    th_phish, th_susp = calibrate_threshold(model, X_val, y_val, max_fp_allowed=0)
    clean_prob = model.predict_proba([X_val[0]])[0][1]

    # Строгое требование Заказчика: порог фишинга выше вероятности любого чистого сэмпла
    assert th_phish > clean_prob


def test_rule_extraction():
    X_train = [
        [0.0] * len(FEATURE_NAMES),
        [0.0, 0.0, 0.0, 0.0, 1.0, 1.0] + [0.0] * (len(FEATURE_NAMES) - 6),
        [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0] + [0.0] * (len(FEATURE_NAMES) - 8),
    ]
    y_train = [0, 1, 1]

    tree = train_tree(X_train, y_train, max_depth=3)
    rules = extract_rules_from_tree(tree, FEATURE_NAMES)
    assert len(rules) >= 1

    clean_samples = [[0.0] * len(FEATURE_NAMES)]
    approved = filter_rules_against_legit(rules, clean_samples, FEATURE_NAMES)
    assert len(approved) >= 1

    bundle = export_compact_rules_json(approved)
    assert bundle["total_rules"] == len(approved)
    assert "rules" in bundle


def test_predict_backward_compatibility():
    # Проверка совместимости со старыми вызовами
    assert predict_probability("phishing") == 0.98
    assert predict_probability("suspicious") == 0.65
    assert predict_probability("clean") == 0.01


def test_predict_full_inference():
    # Запускаем полный цикл обучения для создания свежих весов и метаданных
    train_and_save()

    # 1. Чистый объект
    clean_sample = {"features": {}}
    res_clean = predict(clean_sample, domain="example.com")
    assert isinstance(res_clean, MLPredictionResult)
    assert res_clean.verdict == "clean"
    assert "ПРИЗНАКОВ ФИШИНГА НЕ ОБНАРУЖЕНО" in res_clean.explanation_ru

    # 2. Фишинговый объект с кражей паролей
    phish_sample = {
        "features": {
            "cross_domain_action": True,
            "password_capture": True
        }
    }
    res_phish = predict(phish_sample, domain="steal-data.com")
    assert res_phish.verdict == "phishing"
    assert res_phish.probability >= res_phish.threshold_phishing
    assert "HTML_CROSS_DOMAIN_ACTION" in res_phish.reason_codes
    assert "HTML_PASSWORD_CAPTURE" in res_phish.reason_codes
    assert "ФИШИНГ" in res_phish.explanation_ru

    # 3. Фишинг с имитацией бренда (Brand mismatch)
    brand_phish_sample = {
        "features": {
            "password_capture": True
        }
    }
    res_brand = predict(
        brand_phish_sample,
        domain="sberbank-verify-account.ru",
        text="Авторизация в Сбербанк Онлайн"
    )
    assert res_brand.verdict == "phishing"
    assert res_brand.brand_match.is_mismatch is True
    assert "BRAND_DOMAIN_MISMATCH" in res_brand.reason_codes
