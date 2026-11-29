# Отчет о проверке доработанной копии

Дата проверки: 2026-11-29.

## Проверки, выполненные в текущей среде

- `python -m compileall -q api core parsers ml rules scripts storage frontend kb tests` — успешно.
- `python -m pytest -q tests/unit/test_url_v2_guardrails.py` — **16 passed** (защиты URL v2 от first-party false positives).
- `python -m pytest -q` в Docker-образе `phishing-detector-mvp-phishing-api:latest` — **138 passed, 3 failed**. Три падения (`tests/test_render.py::test_dynamic_dom_and_blocked_network`, `tests/test_render.py::test_screenshot_saving`, `tests/test_renderer_wrapper.py::test_her_renderer_wrapper_matches_ours`) вызваны отсутствием Chromium для Playwright в образе и не относятся к логике детектора.
- `docker-compose.yml` разобран PyYAML; проверены localhost-bind портов, read-only filesystem, resource limits и `cap_drop: ALL`. Сеть оставлена `bridge`: запрет исходящего трафика при необходимости задаётся фаерволом хоста.
- P0 #2: 118 и 102 эталонных URL first-party auth — 0 срабатываний; регрессионная выборка 300 URL — 0/300 flagged (до правки было 4/300).
- P0 #3: `git status --porcelain` пустой; `git ls-files` не содержит `*.pkl` и `*.safetensors`; `git count-objects -vH` — меньше 1 МиБ. Промежуточные чекпоинты (~1,16 ГБ) вынесены в `C:\Users\Victo\ml-weights\qwen-checkpoints`.

## Что дополнительно исправлено при аудите

- Docker API и frontend работают от отдельных непривилегированных UID, с read-only root filesystem, tmpfs для временных файлов, `cap_drop: ALL`, `no-new-privileges`, лимитами CPU/RAM/PID и внутренней сетью.
- Порты API и Streamlit опубликованы только на `127.0.0.1`; базы хранятся в именованных volumes.
- Добавлен ASGI-лимит всего тела загрузочного HTTP-запроса, включая chunked-запросы.
- Архивный парсер ограничивает число элементов и суммарное извлечение картинок для QR; traversal проверяется с учётом Windows-разделителей.
- Логирование переведено на stdout, чтобы приложение работало с read-only root filesystem.
- ML-порог при недостижимом целевом FPR возвращается строго выше максимального validation score, вместо некорректного значения `1.0`.
- Проверяются размерность, диапазон и конечность вероятностей при калибровке.
- `MAX_UPLOAD_BYTES` должен быть положительным числом; некорректная конфигурация останавливает запуск.
- CSV-датасет проверяется на числовые и конечные признаки, бинарные метки и наличие обоих классов.
- Экспорт публичных символов пакета `ml` переведён на ленивые импорты: URL-only инструменты не требуют необязательного `imagehash` при импорте `ml.dataset`.
- Добавлены unit-тесты калибровки, загрузки датасета, правил, истории и конфигурации лимита.
- Загрузка HTML-файла с `base_url` теперь корректно определяет cross-domain action по хосту страницы, а не по имени файла.
- URL v2 различает точные first-party auth-хосты и контекстные токены на чужих хостах; ML может поднять URL только до `suspicious` и не объявляет `phishing` самостоятельно.

## Что не удалось проверить здесь

- Загрузку PhiUSIIL через UCI `ucimlrepo` и фактическую генерацию полного CSV: сетевой доступ к источнику данных недоступен.
- Обучение и оценку Qwen-модели на полном датасете после вынесения чекпоинтов.
- Три render-теста, которым нужен Chromium для Playwright.
- Фактическая проверка прав пользователей, read-only root filesystem, сетевой изоляции и resource limits должна выполняться на машине с Docker Desktop.

## Полная проверка в локальном окружении

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m scripts.download_phiusiil
python -m scripts.train_real_model data/processed/phiusiil_url_features.csv --max-fpr 0.01
uvicorn api.main:app --reload
```

После успешного обучения проверьте `/health`: `ml_model_loaded` должен быть `true`. Метрики test и порог сохраняются в `ml/models/url_model_real_metadata.json`. Не переносите в отчёт заранее предполагаемые значения метрик — используйте только фактический вывод обучения.
