def predict_probability(verdict: str) -> float:
    """Заглушка ML-модели: выдает вероятность фишинга на основе вердикта."""
    if verdict == "phishing":
        return 0.98
    elif verdict == "suspicious":
        return 0.65
    return 0.01