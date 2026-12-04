# Методика оценки качества

## Что считается

Скрипт `scripts/evaluate_corpus.py` принимает JSONL-манифест:

```json
{"path": "corpus/phishing/001.html", "label": "phishing", "base_url": "https://example.test/login"}
{"path": "corpus/legit/001.eml", "label": "clean"}
```

Метки: `phishing`, `suspicious`, `clean`. Для HTML можно указать `base_url`,
иначе origin страницы неизвестен и cross-domain формы не учитывается.

## Команды

```powershell
# Метрики на корпусе Заказчика
python cli.py metrics --manifest corpus.jsonl --json-out metrics.json

# Импорт корпуса и построение сплитов без утечек по DOM-хэшу
python cli.py import-corpus corpus --split-out data/splits
```

## Отчёт

Скрипт выдаёт:

- `total`, `accuracy`;
- `recall_phishing`, `false_positives_on_benign`, `false_positive_rate`;
- матрицу `confusion` в формате `expected->actual`;
- список отсутствующих файлов.

## Требования ТЗ 4.2.2

Целевые значения (accuracy ≥ 0.99, recall ≥ 0.90, FP = 0 на легитимных,
brand top-1 ≥ 0.85, переносимость ≥ 0.90, устойчивость к замене домена/URL)
проверяются на корпусе Заказчика. Репозиторий не содержит синтетических
значений вместо реальных измерений. Для переносимости и устойчивости
используйте отдельные манифесты (например, `corpus_ood.jsonl`,
`corpus_rewritten.jsonl`) и сравнивайте отчёты.

## Внутренние метрики URL-модели

`ml/models/url_v2_metrics.json` содержит метрики обученной URL-модели
`url-v2-classical-1.0` на открытом датасете PhiUSIIL. Это отдельный источник
и он не заменяет оценку на корпусе Заказчика.
