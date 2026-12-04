# Отчет о проверке доработанной копии

Дата проверки: 2026-12-04 (дополнено проверкой Docker и оценкой на сложных кейсах).

## Итог текущего прогона

- `python -m compileall -q api core parsers ml rules scripts storage frontend kb tests cli.py` — успешно.
- `python -m pytest -q` — **177 passed, 3 warnings** (24 c). Предупреждения: deprecation
  `httpx`/`starlette.testclient` и `on_event` FastAPI; на логику не влияют.
- `docker-compose.yml` разобран PyYAML: сервисы `phishing-api`, `render-worker`,
  `phishing-frontend`; сети `app_net` (bridge) и `render_net`
  (bridge, `internal: true`, доступна только API и render-worker).
- Тесты изолированы от отслеживаемых БД: `tests/conftest.py` перенаправляет
  `kb.db.DB_PATH` и `storage.database.DB_PATH` во временный каталог, поэтому
  прогон не меняет `kb/phishing.db` и `storage/scans.sqlite3`.

## Что проверено по существу

### Вердикт и ложные срабатывания

- Одиночный признак больше не даёт `phishing`: `core/verdict.py` требует двух
  phishing-категорий, трёх независимых техник или сильной пары
  (бренд+отправка данных, исполняемое+QR). Покрыто `tests/test_verdict_policy.py`.
- Легитимная внешняя SSO-форма (магазин → провайдер аутентификации) остаётся
  `suspicious`, без `BRAND_DOMAIN_MISMATCH`: `test_legit_external_sso_form_is_not_phishing`.
- QR в PDF/ZIP/PNG (`QR_EMBEDDED_URL`) даёт только `suspicious`; одиночный QR
  не объявляет фишинг: `tests/test_integration_fixes.py`,
  `test_benign_qr_in_archive_is_not_phishing`.
- `PDF_JS` без подтверждающих признаков — `suspicious` (`test_single_pdf_javascript_is_suspicious`).
- Официальные короткие домены брендов (`t.me`, `youtu.be`, `wa.me`, `clck.ru`,
  `vk.cc`) не считаются подозрительными сокращателями и дают `clean`;
  сторонние сокращатели (`bit.ly` и т.п.) по-прежнему `suspicious`
  (`tests/test_shortener_allowlist.py`).
- Легитимные страницы входа на официальных доменах брендов (Сбер, Госуслуги,
  Google, Т-Банк) дают `clean`: `HTML_PASSWORD_CAPTURE` подавляется на
  курируемых доменах бренда.
- Форма с поддомена бренда на его apex (`online.sberbank.ru` → `sberbank.ru`)
  не считается cross-domain: сравнение идёт по registrable domain (eTLD+1).
- Поддельные страницы брендов (Госуслуги, Ozon) остаются `phishing`;
  generic login без известного бренда — `suspicious`.
  Регрессии: `tests/test_verdict_policy.py`.

### Бренд — домен

- Текстовое сопоставление бренда с доменом (`core/brand_match.py`) срабатывает
  только при наличии формы пароля; на легитимном домене бренда mismatch нет.
- `phish_login.html` на `sberbank-clone.ru` → `BRAND_DOMAIN_MISMATCH` и
  `phishing`; на `sberbank.ru` — без mismatch.
- Синтетические pHash-эталоны удалены из `ml/brand_detector.py`; реальные
  шаблоны подключаются через `BRAND_REFERENCE_FILE`.

### Формы, ссылки, HTML

- `base href` и `base_url` корректно определяют origin страницы.
- Отображаемый текст ссылки сравнивается с фактическим `href`
  (`HTML_LINK_MISMATCH`, `displayed_link_mismatch`).
- Загрузка HTML без `base_url` даёт `page_origin_source = unknown` и не
  подставляет фиктивный адрес.

### Вложения и EML

- `parsers/eml_parser.py` рекурсивно разбирает вложения (`message/rfc822`,
  PDF, Office, ZIP/7z/RAR) с ограничением `MAX_EML_DEPTH = 3` и лимитом размера;
  вложенные флаги попадают в причины верхнего уровня.

### API и доступ

- При пустом `API_KEY` сервис работает в локальном режиме без аутентификации
  (все существующие тесты проходят без ключа).
- При заданном `API_KEY` защищённые эндпоинты требуют `X-API-Key`;
  `RATE_LIMIT_PER_MINUTE` включает ограничение частоты.
- Новые эндпоинты: `GET /api/v1/scans/{id}` (полный результат),
  `GET /api/v1/kb/stats`, `GET /api/v1/kb/campaigns`,
  `GET /api/v1/export/rules`, `GET /api/v1/export/yara`.
  Покрыто `tests/test_api_and_export.py`: полный результат по id, 404,
  форма статистики KB, обязательность `X-API-Key`, версия/провенанс правил и
  наличие YARA-сигнатур.

### Артефакты и база знаний

- `rules/export.py` формирует `rules/rules.json` (версия 1.1, провенанс) и
  `rules/rules.yar` (Office-макросы, PDF JS, path traversal, обфусцированный JS);
  `--from-kb` добавляет правила кампаний.
- Схема KB расширена (`objects`, `campaigns`, `indicators`, `brand_domains`) с
  миграцией старых SQLite-баз; история сканов хранит полный `result_json`.
- `kb/batch.py` поддерживает `resume` (пропуск уже обработанных SHA-256) и не
  подставляет фиктивный URL для HTML.

### Глубокий разбор

- `deep=true` / `cli.py analyze --deep`: локальный Playwright либо отдельный
  `render-worker` по `RENDER_SERVICE_URL`; в compose worker подключён только к
  внутренней сети `render_net` без выхода в интернет. При отсутствии рендера
  сохраняются статические признаки, сбой пишется в `features.render`.

## Собственные сценарии сомнительных сайтов

Статический пайплайн (`core.pipeline.analyze_object`) прогнан на наборе
подозрительных и легитимных объектов без перехода по внешним URL (система по
ТЗ не должна обращаться к сайтам).

| Сценарий | Вердикт | Причины |
|---|---|---|
| `paypa1.com` (опечатка) | suspicious | `ML_URL_V2_SIGNAL` |
| IP-хост `185.220.101.47` | suspicious | `URL_IP_HOST` |
| `bit.ly` | suspicious | `URL_SHORTENER` |
| Учётные данные в URL | suspicious | `URL_CREDENTIALS` |
| IDN-домен | suspicious | `URL_IDN` |
| Нестандартный порт 8080 | suspicious | `URL_PORT` |
| `sberbank.ru`, `accounts.google.com`, `clck.ru` | clean | — |
| Фишинговая страница с брендом | phishing | cross-domain, пароль, meta refresh, link mismatch, brand mismatch, JS |
| Пароль без бренда | suspicious | `HTML_PASSWORD_CAPTURE` |
| Cross-domain форма без бренда | suspicious | `HTML_CROSS_DOMAIN_ACTION` |
| Обычная статья | clean | — |
| Несовпадение текста ссылки и href | suspicious | `HTML_LINK_MISMATCH` |
| Поддельное письмо (SPF/DKIM/DMARC fail, Reply-To) | suspicious | `EML_REPLY_TO_MISMATCH`, `EML_AUTH_FAIL` |
| Обычное письмо | clean | — |
| Легитимные login-страницы Сбера/Госуслуг/Google/Т-Банка | clean | — |
| Поддельные Госуслуги/Ozon | phishing | brand mismatch + пароль/exfiltration |

Одиночный признак никогда не даёт `phishing` (см. `core/verdict.py`);
подтверждённый фишинг требует совокупности независимых техник.

## Проверка Docker-развёртывания и оценка на сложных кейсах (2026-12-04)

- `docker compose up --build -d` поднимает три сервиса; `docker compose ps`
  показывает `phishing-api`, `render-worker`, `phishing-frontend` в статусе
  `Up (healthy)`.
- `GET /health` → `ml_enabled: true`, `ml_model_loaded: true`,
  `ml_model_version: url-v2-classical-1.0`.
- `GET http://localhost:8501/_stcore/health` → `ok`; UI открывается с заголовком
  `Phishing Detector`, отображает `API доступен` и версию URL-модели.
- `POST /api/v1/scan/url` работает без ключа (пустой `API_KEY`); поля/эндпоинты
  Qwen отсутствуют (`GET /api/v1/qwen/status` → 404).

Оценка на собственном наборе из **72** вручную собранных сложных кейсов
(46 URL, 21 HTML, 5 EML), прогнанных через работающий API. Это не корпус
Заказчика, поэтому значения ниже — ориентир, а не приёмочные метрики.

| Метрика | Значение |
|---|---|
| Accuracy | 0.9583 |
| Precision | 1.0000 |
| Recall | 0.9118 |
| Specificity | 1.0000 |
| F1 | 0.9538 |

Confusion matrix: TP 31, FN 3, FP 0, TN 38. По группам: URL — 0.9348
(TP 19/FN 3/TN 24), HTML — 1.0, EML — 1.0. Ложных срабатываний на легитимных
кейсах нет.

Пропуски (FN), все — URL без HTML-контекста:

- `drive-google.com` — опечатка короче порога `BRAND_TYPO_DOMAIN`.
- `instagramm-verify.com` — SLD `instagramm-verify` отличается от бренда более
  чем на один edit.
- длинный случайный URL на `.example` — нет статического признака.

## Что не удалось проверить в текущей среде

- Фактическую работу `render-worker` и Chromium: глубокий рендер требует
  Docker Desktop с установленным Chromium; в локальном окружении без браузера
  тесты рендера пропускаются/не входят в общий прогон.
- Метрики на корпусе Заказчика (≥4000 писем, ≥1000 страниц, 175 брендов,
  логотипы): данные не предоставлены, синтетические значения не подставляются.
  Механизм — `cli.py import-corpus` и `cli.py metrics --manifest`.
- Загрузку PhiUSIIL через UCI `ucimlrepo` и полное переобучение URL-модели:
  требуется сетевой доступ и подготовленные сплиты.
- Проверку прав пользователей, read-only root filesystem, сетевой изоляции и
  resource limits — на машине с Docker Desktop.

## Полная проверка в локальном окружении

```powershell
python -m pip install -r requirements-dev.txt
python -m compileall -q api core parsers ml rules scripts storage frontend kb
python -m pytest -q
python cli.py export-rules
python cli.py kb-stats
python cli.py metrics --manifest corpus.jsonl --json-out metrics.json
```

После успешного обучения URL-модели проверьте `/health`: `ml_model_loaded`
должен быть `true`. Не переносите в отчёт заранее предполагаемые значения
метрик — используйте только фактический вывод.
