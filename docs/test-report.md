# Отчет о проверке доработанной копии

Дата проверки: 2026-11-26.

## Проверки, выполненные в текущей среде

- `python -m compileall -q api core features ml rules scripts storage frontend` — успешно.
- `python -m pytest -q tests/unit` — **16 passed** (включая тесты ASGI-лимита размера тела запроса).
- `python -m compileall -q api core features ml rules scripts storage frontend parsers` — успешно после Docker/security-доработок.
- `docker-compose.yml` разобран PyYAML; проверены localhost-bind портов и internal-сеть.
- `python -m pytest -q` — сбор полного набора остановился на этапе импорта: отсутствуют зависимости `imagehash`, `py7zr`, `tldextract`, `zxingcpp`. 15 тестовых модулей не были запущены; это не является результатом их выполнения.
- Установка отсутствующих пакетов из PyPI в среде проверки не удалась из-за недоступности DNS/сети.

## Что дополнительно исправлено при аудите

- Docker API и frontend теперь работают от отдельных непривилегированных UID, с read-only root filesystem, tmpfs для временных файлов, `cap_drop: ALL`, `no-new-privileges`, лимитами CPU/RAM/PID и внутренней сетью.
- Порты API и Streamlit опубликованы только на `127.0.0.1`; базы хранятся в именованных volumes.
- Добавлен ASGI-лимит всего тела загрузочного HTTP-запроса, включая chunked-запросы.
- Архивный парсер ограничивает число элементов и суммарное извлечение картинок для QR; traversal проверяется с учётом Windows-разделителей.
- Логирование переведено на stdout, чтобы приложение работало с read-only root filesystem.

- ML-порог при недостижимом целевом FPR теперь возвращается строго выше максимального validation score, вместо некорректного значения `1.0`.
- Проверяются размерность, диапазон и конечность вероятностей при калибровке.
- `MAX_UPLOAD_BYTES` теперь должен быть положительным числом; некорректная конфигурация останавливает запуск.
- CSV-датасет проверяется на числовые и конечные признаки, бинарные метки и наличие обоих классов.
- Экспорт публичных символов пакета `ml` переведен на ленивые импорты: URL-only инструменты не требуют необязательного `imagehash` при импорте `ml.dataset`.
- Добавлены unit-тесты калибровки, загрузки датасета, правил, истории и конфигурации лимита.

## Что не удалось проверить здесь

- Загрузку PhiUSIIL через UCI `ucimlrepo` и фактическую генерацию полного CSV: сетевой доступ к источнику данных недоступен.
- Обучение и оценку URL-модели на полном датасете.
- Полный набор интеграционных тестов, запуск API/Streamlit и Docker Compose. В среде проверки нет Docker CLI/daemon; также отсутствуют `imagehash`, `py7zr`, `tldextract` и `zxingcpp`, поэтому 15 тестовых модулей не прошли даже этап collection.
- Фактическая проверка прав пользователей, read-only root filesystem, сетевой изоляции и resource limits должна быть выполнена на машине с Docker Desktop.

## Полная проверка в локальном окружении

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m scripts.download_phiusiil
python -m scripts.train_real_model data/processed/phiusiil_url_features.csv --max-fpr 0.01
uvicorn api.main:app --reload
```

После успешного обучения проверьте `/health`: `ml_model_loaded` должен быть `true`. Метрики test и порог сохраняются в `ml/models/url_model_real_metadata.json`. Не переносите в отчёт заранее предполагаемые значения метрик — используйте только фактический вывод обучения.
