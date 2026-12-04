# Phishing Intelligence Pipeline — MVP

## Быстрый запуск (API + веб-интерфейс)

### Вариант 1. Docker Compose

В репозитории уже лежат обученная URL-модель `ml/models/url_v2_model.pkl` и база популярных доменов `kb/top_domains.txt`. После `git pull` дополнительно скачивать датасет или переобучать модель не нужно — сразу запускайте контейнеры.

```powershell
# git pull   (или git clone <репозиторий> на новом устройстве)
docker compose up --build -d
docker compose ps
docker compose logs -f
```

Остановка без удаления данных: `docker compose down`. SQLite-базы хранятся в именованных volumes `kb_data` и `scan_data`; `docker compose down -v` удалит их вместе с историей.

Основные контейнеры запускаются не от root, с read-only файловой системой, ограничениями ресурсов и без Linux capabilities. Порты публикуются только на `127.0.0.1`. Docker-сеть не является internal: если нужен запрет исходящего трафика, задайте его фаерволом хоста.

- Веб-интерфейс: http://localhost:8501
- API Swagger: http://localhost:8000/docs
- Проверка состояния: http://localhost:8000/health

### Вариант 2. Локально (Windows PowerShell)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
uvicorn api.main:app --reload
```

Во втором терминале:

```powershell
python -m pip install -r frontend/requirements.txt
$env:API_BASE_URL = "http://localhost:8000"
streamlit run frontend/app.py
```

### API

- `POST /api/v1/scan/url` — JSON `{"url":"https://example.com"}`; URL не открывается и не загружается по сети.
- `POST /api/v1/scan/file` — multipart upload.
- `GET /api/v1/history` — последние результаты.
- `GET /health` — состояние API.
- `POST /analyze` — прежний endpoint для файлов, оставлен для совместимости.

Основной ML-сигнал — классическая модель `url-v2-classical-1.0` (поле `ml`, код `ML_URL_V2_SIGNAL`); правила остаются главными и ML не объявляет `phishing` самостоятельно.

Максимальный размер файла по умолчанию — 10 MiB (`MAX_UPLOAD_BYTES`). История хранится отдельно в `storage/scans.sqlite3`; база знаний проекта остается в `kb/`.

## Датасет и ML

Добавлен воспроизводимый загрузчик открытого **PhiUSIIL Phishing URL (Website)** из UCI Machine Learning Repository (235 795 размеченных URL в исходной версии, CC BY 4.0). Сырые URL используются для пересчёта признаков, которые приложение умеет вычислять локально. Готовые признаки из HTML/страниц UCI намеренно не используются: приложение не загружает проверяемые сайты.

Основной ML-сигнал — классическая модель `url-v2-classical-1.0` (char TF-IDF по path/query с весом `0.10` + логистическая регрессия и градиентный бустинг по структурным признакам). Она обучается на подготовленных доменно-сгруппированных сплитах (`GroupKFold`) плюс OOD hard negatives:

```powershell
python -m pip install -r requirements-dev.txt
python -m scripts.train_url_v2
```

Старый 8-признаковый путь сохраняется как fallback:

```powershell
python -m scripts.download_phiusiil
python -m scripts.train_real_model data/processed/phiusiil_url_features.csv --max-fpr 0.01
```

Загрузчик сохраняет CSV и provenance-файл с лицензией, цитированием, количеством классов и SHA-256. Оригинальный датасет не включён в git-архив: он загружается из UCI по команде. Метки нормализуются в проектный формат: `0` — легитимный URL, `1` — фишинговый URL. Обучение использует разбиение по регистрируемому домену (домены не пересекаются между train/validation/test); для выбора кандидата `train+val` объединяются и переразбиваются `GroupKFold`, порог подбирается только на out-of-fold предсказаниях, а test и unseen-domain probe остаются отложенными отчётами.

Обученный артефакт `ml/models/url_v2_model.pkl` и `kb/top_domains.txt` **включены в репозиторий**: после `git pull` и `docker compose up --build -d` API сразу подхватывает v2. Переобучение нужно только при желании изменить модель/порог; команды выше воспроизводят его с нуля. При отсутствии v2 используется `url_model_real.pkl`, а если нет и его — приложение работает на детерминированных правилах без ошибки. ML может повысить чистый URL до «подозрительного», но не может самостоятельно объявить объект фишингом или снять срабатывание правила. Статус модели виден в боковой панели интерфейса и `/health`.

Подробности, происхождение данных и ограничения: [docs/dataset-and-model.md](docs/dataset-and-model.md). Архитектура: [docs/architecture.md](docs/architecture.md). Меры безопасности Docker: [docs/security.md](docs/security.md). Локальные артефакты и env-переменные: [docs/dev-setup.md](docs/dev-setup.md). Статус тестирования: [docs/test-report.md](docs/test-report.md).

---

# Phishing Intelligence Pipeline — parsers

Парсеры-экстракторы признаков фишинговых объектов (роль: веб-контент и вложения).

## Быстрый старт
    pip install -r requirements-dev.txt
    pytest -v

## Экстракторы
### url_parser (`parsers/url_parser.py`)
parse_url(raw: str) -> UrlFeatures. Никогда не бросает исключений: ошибки разбора — в поле errors.

CLI: python -m parsers.url_parser "<URL>" — JSON со всеми полями.

## Схема результата (UrlFeatures)
Слой 1 (факты, tldextract + stdlib): raw, scheme, netloc, hostname, port, path,
path_segments, query, query_params, fragment, domain, suffix, subdomain_labels
Слой 2 (интерпретации фишинга): is_ip_host, is_idn, idn_labels, shortener,
has_credentials, non_standard_port, числовые: url_length, subdomain_count, path_depth
Служебные: errors (список кодов разбора: "empty url", "urlsplit error ...",
"bad port: ...", "no host")

### html_parser (`parsers/html_parser.py`)
parse_html(html: str, base_url: str = "") -> HtmlFeatures. Статический разбор без рендера
и без обращений к сети (ТЗ п. 4.1.4); ошибки разбора — в поле errors.

CLI: python -m parsers.html_parser <FILE> [BASE_URL] — JSON со всеми полями.

## Схема результата (HtmlFeatures)
Слой 1 (факты, BeautifulSoup "html.parser"):
  формы: forms (action, action_resolved, method, field_types, hidden_fields, is_javascript_action)
  iframes (src после резолвинга), iframes_with_srcdoc
  scripts_inline_count, scripts_external (текст инлайн-скриптов не сохраняется)
  links (href после резолвинга), meta_refresh_delay, meta_refresh_url
  external_hosts (отсортированные уникальные домены всех внешних ресурсов)
  служебные: title, base_href, tag_count, doc_length, raw, base_url
  резолвинг относительных URL: base href (если есть), иначе base_url
Слой 2 (интерпретации фишинга): cross_domain_action (action формы на чужой домен),
password_capture (на странице есть поле ввода пароля)
Служебные: errors (список кодов разбора: "empty html")

### qr_parser (`parsers/qr_parser.py`)
parse_qr(data: bytes) -> QrFeatures. Декодирование QR-кодов из файлов изображений
(Pillow) через zxing-cpp 3.x (локальные wheel'ы, сеть не нужна, ТЗ п. 4.1.4).
Содержимое битых входов — не падать: ошибки в поле errors.

CLI: python -m parsers.qr_parser <FILE> — JSON со всеми полями.

## Схема результата (QrFeatures)
Слой 1 (факты): sha256 (для непустых данных), raw_size, code_count,
codes (тексты всех найденных кодов), code_formats (QRCode и т.п.)
Служебные: errors ("empty image", "image load error ...", "qr decode error ...")
Примечание: zxing-cpp сам пытается читать инвертированные коды (белое на чёрном).

### pdf_parser (`parsers/pdf_parser.py`)
parse_pdf(data: bytes) -> PdfFeatures. Разбор структуры PDF локально через pypdf,
QR из картинок страниц — реюзом qr_parser (лимит MAX_IMAGES_FOR_QR = 20).

CLI: python -m parsers.pdf_parser <FILE> — JSON со всеми полями.

## Схема результата (PdfFeatures)
Слой 1 (факты): sha256, raw_size, page_count, is_encrypted (пробуется пустой пароль),
links (URI из аннотаций страниц), open_action_present, has_javascript
(/S = /JavaScript в OpenAction или /Names), has_xfa, form_field_names,
embedded_files, qr_codes (тексты декодированных QR из картинок страниц)
Служебные: errors ("empty pdf", "not a pdf", "pdf read error ...",
"encrypted pdf", "pdf root error ...", "pdf pages error ...")

### eml_parser (`parsers/eml_parser.py`)
parse_eml(raw: bytes) -> EmlFeatures. Разбор писем RFC 5322. Важно: письмо
парсится из байтов (BytesParser) — при разборе из str Python превращает 8-битные
не-ASCII текстовые части в \uXXXX-эскейпы и теряет содержимое. HTML-часть письма
разбирается реюзом html_parser, ссылки текстовой части — регэкспом.

CLI: python -m parsers.eml_parser <FILE> — JSON со всеми полями.

## Схема результата (EmlFeatures)
Слой 1 (факты): sha256, raw_size, заголовки from_addr, reply_to, return_path,
subject, message_id, date, received_count, auth_results; содержимое text_plain,
text_urls, body_html (вложенный HtmlFeatures), attachments (name, content_type, size)
Слой 2 (интерпретации фишинга): reply_to_domain_mismatch (Reply-To ведёт на домен,
чужой для From — классика фишинга, подделать легко)
Служебные: errors ("empty eml", "eml parse error ...", "text decode error ...")

### js_parser (`parsers/js_parser.py`)
parse_js(source: str) -> JsFeatures. Статический разбор текста JavaScript-сценария,
код не запускается (ТЗ п. 4.2.4). Признаки по ТЗ: обфускация (энтропия Шеннона,
длинные base64/hex-блобы), исполнение строк (eval, new Function, atob),
динамическая вставка в DOM, сетевые вызовы, хранилища, таймеры, обработчики
событий, url-литералы в коде (для графа сценариев и ресурсов).

CLI: python -m parsers.js_parser <FILE> — JSON со всеми полями.

## Схема результата (JsFeatures)
Слой 1 (факты): sha256, raw_size, entropy, blob_count (блобы >= 200 символов),
счётчики eval/dom_write/dom_build/network/storage/timer, event_handlers,
urls (литералы http(s) в коде)
Слой 2 (интерпретации фишинга, эвристики): looks_obfuscated (entropy >= 5.2,
либо блоб в связке с исполнением строк), writes_dom (динамическая вставка —
факт, сам по себе не вердикт), defers_load (таймеры или события загрузки),
posts_input_data (обработчики ввода/submit + сетевой вызов или FormData),
checks_antibot (webdriver/phantomjs/selenium/headless)
Служебные: errors ("empty script")
Примечание: сравнение обфускация по энтропии — порог опытный, короткие
скрипты имеют несколько завышенную энтропию; решающий сигнал — блоб + eval.

### office_parser (`parsers/office_parser.py`)
parse_office(data: bytes) -> OfficeFeatures. Разбор OOXML-пакетов (ECMA-376:
docx, xlsx, pptx) как zip-архива без запуска их содержимого. Ссылки тянутся из
всех .rels с TargetMode="External", макросы (/vbaProject.bin) только фиксируются,
QR декодируется из картинок пакета реюзом qr_parser (лимит 20 картинок по 5 МБ).

CLI: python -m parsers.office_parser <FILE> — JSON со всеми полями.

## Схема результата (OfficeFeatures)
Слой 1 (факты): sha256, raw_size, entry_count, doc_type (docx/xlsx/pptx по
[Content_Types].xml), links (внешние ссылки всех rels), has_macros,
embedded_files (word/embeddings/...), qr_codes
Служебные: errors ("empty office", "not a zip", "not an ooxml package",
"office read error ...", "rels parse error ...")
Примечание: старые OLE-форматы (.doc, .xls, .ppt) не разбираются — попадают в
"errors": "not a zip".

### archive_parser (`parsers/archive_parser.py`)
parse_archive(data: bytes) -> ArchiveFeatures. Разбор ZIP (zipfile), 7z (py7zr,
извлечение в память через BytesIOFactory) и RAR (rarfile — работает только если
на машине есть unrar/unar/bsdtar, иначе ошибки are "rar read error ...").
Содержимое не извлекается, кроме маленьких картинок для QR (лимит 10 по 5 МБ);
файлы читаются по metadata, поэтому zip-бомба не вредит (но коэффициент сжатия
остаётся в результате и отдаётся в слой анализа, ТЗ: ограничения по числу файлов,
размеру и коэффициенту сжатия).

CLI: python -m parsers.archive_parser <FILE> — JSON со всеми полями.

## Схема результата (ArchiveFeatures)
Слой 1 (факты): sha256, raw_size, format ("zip"/"7z"/"rar"), entry_count,
file_names (урезано до 200 с names_truncated), total_uncompressed,
total_compressed, qr_codes
Слой 2 (признаки озорства): compression_ratio (во сколько раз раздувается),
has_nested_archives, has_path_traversal (имена ../, /..., с \ —
распаковка вывалит файлы мимо папки)
Служебные: errors ("empty archive", "unsupported archive format",
"zip read error ...", "7z read error ...", "rar read error ...")

## Данные
parsers/data/url_shorteners.txt — 1454 домена сокращателей
Источник: https://github.com/PeterDaveHello/url-shorteners (list, master)

## База знаний и API (backend/, работа Человека 3)
Файлы Ксении (перенесены в backend/ без изменений):
  main.py — REST API (FastAPI): POST /scan сохраняет результат разбора в
  PostgreSQL, POST /check — лёгкий модуль применения правил: сначала
  детерминированные url-фичи layer 2 (is_ip_host, shortener, has_credentials,
  is_idn, non_standard_port → verdict "suspect" с reason-кодом
  ip_instead_of_domain / url_shortener / credentials_in_url / idn_characters /
  non_standard_port), затем пакет правил из Redis; отдаёт
  verdict/reason/confidence
  compiler.py — компилятор правил: берёт scan'ы из PostgreSQL, собирает
  правила (brand-domain mismatch), складывает пакет в Redis под ключом
  compiled_rules
  docker-compose.yml — postgres:16 (порт 5436, schema.sql монтируется в
  /docker-entrypoint-initdb.d) + redis:7 + сервис api (backend/Dockerfile)
  requirements.txt — быстродейственные зависимости backend (fastapi, asyncpg,
  redis и т.д.; не нужны парсерам и обычным тестам)
  schema.sql — DDL таблицы scans (id BIGSERIAL, source_url, final_url,
  dom_hash, visual_logo_hash, detected_brand, brand_confidence REAL,
  has_password_form, created_at TIMESTAMPTZ) + индексы

Запуск:
    docker compose -f backend/docker-compose.yml up -d --build
    python -m backend.compiler   # собрать правила из базы в Redis
    curl -X POST localhost:8000/check -d '{"url": "http://192.168.1.5/login"}' \
         -H 'Content-Type: application/json'

Креды задаются переменными окружения POSTGRES_USER/POSTGRES_PASSWORD/
POSTGRES_DB (compose подставляет их в postgres и в сервис api), POSTGRES_HOST/
POSTGRES_PORT и REDIS_URL — по ТЗ (п. 4.2.4) через .env вне репозитория /
Docker secrets; дефолты совместимы с локальным запуском из compose.
«Нелегальные» параметры запроса url маскируются перед выдачей в логи/вывод:
функция masked_url в main.py заменяет значения query-параметров на ***

## Рендер (render/renderer.py, ТЗ п. 5.5 / 3)
render_html(html, defer_ms, timeout_ms) → RenderFeatures:
  скриншот страницы (PNG, bytes + sha256 + size), итоговый DOM (dom_html с
  динамически вставленными узлами — в тесте link появляется только после JS),
  requests — все сетевые запросы страницы, blocked_http — какие именно
  отбиты: рендер идёт в оффлайне, все http(s)-запросы route.abort, только
  file:// проходит; console/page errors собраны; rendered — полный HtmlFeatures
  итогового DOM (формы, password_capture, links — всё из после-JS состояния)
  errors — "empty html", "playwright не установлен" (ImportError),
  "render error ..." (launch/timeout)

CLI: python -m render.renderer <HTML FILE> [--png OUT.png] — JSON в stdout
(байты скрина в JSON заменяются метаданными sha256/size ф-цией render_payload)
Зависимость: pip install playwright && playwright install chromium

## Стык dispatcher → база знаний (backend/adapters.py)
scan_payload(result, page_url="") — превращает DispatchResult в тело POST /scan:
  html: source_url = page_url (или base_url.features), has_password_form
  eml: source_url = первая ссылка html-части (или text_urls)
  url: source_url = raw первой url
  pdf/office: links → qr_codes (первая внешняя ссылка)
  qr/archive: первый декодированный код
  нет url — вернёт None (грузить нечего); dom_hash/visual_logo_hash и поля
  бренда заполняются позже визуальным пайплайном Человека 1
check_url_via_api(url) / scan_via_api(payload) — вызовы лёгкого движка
(только на локальный API, сеть никуда больше не убегает).
CLI: python -m backend.adapters <FILE> — печатает тело /scan для объекта.

### dispatcher (`parsers/dispatcher.py`)
Единый программный интерфейс экстракторов (ТЗ п. 5 «модульность»). Определяет
тип объекта по сигнатуре содержимого (двоичные форматы: PDF PK zip/ooxml/olé,
7z/rar, магия картинок), затем по расширению, затем по эвристикам контента
(EML-заголовки, список URL, HTML/JS-сниппеты), и вызывает профильный экстрактор.

Контроль качества распознавания фикстурами: eml/pdf/office/archive/qr/js/html/url.

## Схема результата (DispatchResult)
source (путь, если известен), kind (pdf/office/archive/qr/eml/html/js/url/""),
sha256, raw_size, features (полный asdict профильного экстрактора, включая его
errors), errors (сверху: "empty object", "unsupported object", "file read error ...")
kind "url": features["urls"] — список UrlFeatures построчно (URL в том числе списком).

CLI:
    python -m parsers.dispatcher <FILE>              # один объект, JSON в stdout
    python -m parsers.dispatcher <DIR> --out <JSONL> # каталог: по строке JSON на объект
Пакетный режим пишет журнал хода анализа в stderr (файл, kind, time_ms) — задел
под метрику полноты обработки >= 99% (п. 4.2.2) и повторный запуск с места
остановки (п. 4.2.3). Битые объекты в батче не прерывают обработку.

## Тесты
pytest -v

Фикстуры в tests/fixtures/ — только рукодельные (легит/фишинг собраны вручную,
безопасны для git; реальные фиш-образцы не скачиваются):
  legit_login.html, phish_login.html, broken.html — для html/url
  obfuscated.js, benign.js — обфусцированный и обычный сценарии для js_parser
  sample.eml — письмо с mismatch Reply-To, html-формой и вложением
  phishing_doc.pdf — PDF со ссылкой-аннотацией и вложением
  js_doc.pdf — PDF с /OpenAction = /JavaScript
  qr_doc.pdf — две страницы с QR-картинками (обычный и инвертированный)
  evil_qr.png, evil_qr_inverted.png — contents https://evil.ru/phish
  evil.docx — docx с внешними ссылками, макросом, embedding и QR-картинкой
  evil.zip, evil.7z — архивы с QR-картинкой; в zip ещё вложенный архив и имя ../

Фикстуры evil_qr*.png, qr_doc.pdf генерированы zxing-cpp + reportlab, pdf-фикстуры
без qr — pypdf; при необходимости перегенерации временно ставьте reportlab
(рантайм-зависимости парсеров от него нет).

## Полный пайплайн (после слияния частей)
```
   объект (url / html / eml / pdf / docx / zip / png / js)
        │
   parsers = экстракторы (слои 1+2, всегда не падают)
        │
   parsers.dispatcher ─ OR ─ core.dispatcher (Маша: office vs archive по PK)
        │
   core.pipeline.evaluate_reasons → Reason(code, level)
        │
   verdict phishing / suspicious / clean / unknown
        ├──────────► kb db (SQLite, кампании по DOM-skeleton-хэшу)
        │
   rules.export → rules/rules.json + rules/rules.yar (14 правил)
        │
   backend.url_rules → POST /check (сначала статические, потом Redis compiled_rules)
        └──────────► backend POST /scan (Postgres, DDL schema.sql)
```
Единый CLI: python3 cli.py {analyze [--deep], render, process-dir [--deep],
import-corpus, cluster, metrics [--manifest], kb-stats, js, phash,
export-rules [--from-kb], export-artifacts, train-ml, gen-docs}.
Метрики на фикстурах: python3 scripts/metrics.py; на корпусе Заказчика:
python3 cli.py metrics --manifest corpus.jsonl.

## Дубли-компоненты после слияния (осознанно оставлены)
- core/dispatcher.py — тонкий роутер над parsers.*; parsers/dispatcher.py —
  расширенный (DispatchResult, sha256, батч-журнал, JSONL). Для
  отчет/базы знаний используется core.
- renderer/ — async-обёртка над render/renderer.py (единственный реализация).
- docker-compose.yml (корень, api Маши :8000) и backend/docker-compose.yml
  (db + redis + api, тоже :8000) — одновременно запускать не на один порт.
- ТЗ разрешает это до демонстрации: один «фронт» на CLI cli.py, другой на
  backend/:8000.

## LLM-трек (llm/, опциональный слой над конвейером)

Модель Qwen 3.5-4B для классификации URL **полностью удалена** из проекта: нет ни сервиса, ни образа, ни весов, ни роутов, ни UI-полей; вердикт по URL формируют правила и классическая модель `url-v2-classical-1.0`. LLM ниже — только опциональный «слой объяснений» на базе **Qwen2.5-3B-Instruct** через Ollama; на verdict он не влияет, а при недоступности сервиса работает статический фолбэк.

Конфигурация через env: LLM_BASE_URL (по умолчанию Ollama
http://localhost:11434/v1 — какой угодно OpenAI-совместимый сервер), LLM_MODEL
(по умолчанию qwen2.5:3b-instruct), LLM_API_KEY, LLM_TIMEOUT. Любой сбой сети —
не крах, а фолбэк: пояснение собирается статикой из docs/reason-codes.yaml.

  generate_rules — ТЕКСТОВОЕ описание угрозы → JSON-правила с валидацией кодов
  (condition мапится только на реальные reason-коды из reason-codes.yaml),
  merge по id в rules/llm_rules.json. Этот файл backend.url_rules грузит ВМЕСТЕ
  с rules.json — LLM-правила летят прямо в /check без перенастроек.
      python3 -m llm.generate_rules описание-кампании.md

  explain — вердикт + reason-коды → человеческое пояснение (cli: analyze --explain).
  Оффлайн-режим (никогда не нужен сети): env LLM_OFFLINE=1.

  finetune/ — дообучение пояснителя на своей машине (GPU):
      pip install torch transformers peft trl accelerate
      python3 -m llm.finetune.export_dataset explain   # kb/phishing.db → datasets/explain.jsonl
      python3 -m llm.finetune.train_lora --base Qwen/Qwen2.5-3B-Instruct
  Результат — LoRA-адаптер в llm/finetune/out_lora (vLLM/ollama можно подключить
  как модель и к generate_rules и к explain через LLM_BASE_URL/LLM_MODEL).
  Экспорт обучающих примеров для генерации правил не включён: для него нет
  независимой проверенной целевой разметки; правила генерируются отдельным
  валидируемым workflow `llm.generate_rules`, а не из автоматически созданных
  псевдоответов.

## Лицензии
Список сокращателей — PeterDaveHello/url-shorteners, CC-BY-SA-4.0 (аттрибуция
обязательна при использовании). Библиотеки: pytest, tldextract, beautifulsoup4,
pypdf (BSD), zxing-cpp (Apache-2.0), Pillow (MIT-CMU), py7zr (LGPL-2.1),
rarfile (ISC).

## Обновления MVP (соответствие ТЗ)

- **Комбинированный вердикт.** Один признак больше не даёт `phishing`:
  одиночные сигналы → `suspicious`, `phishing` требует нескольких независимых
  категорий или связки «бренд–домен + отправка данных». См. `core/verdict.py`.
- **Бренд–домен.** Текстовое сопоставление бренда с доменом для HTML при
  наличии формы пароля (`core/brand_match.py`). Синтетические pHash-эталоны
  удалены; реальные шаблоны логотипов задаются через `BRAND_REFERENCE_FILE`.
- **Глубокий разбор HTML.** `POST /api/v1/scan/file?...&deep=true` и
  `cli.py analyze --deep` выполняют JS в изолированном Chromium и используют
  DOM после JS. В Docker рендер вынесен в отдельный контейнер `render-worker`
  на внутренней сети `render_net` (без доступа в интернет).
- **API-ключ.** Если задан `API_KEY`, защищённые эндпоинты требуют заголовок
  `X-API-Key`; `RATE_LIMIT_PER_MINUTE` включает ограничение частоты. Пустой
  `API_KEY` — локальный режим без аутентификации.
- **Артефакты и YARA.** `cli.py export-rules` пишет `rules/rules.json` и
  `rules/rules.yar` с версией и провенансом; `--from-kb` добавляет правила
  кампаний из базы знаний.
- **API базы знаний.** `GET /api/v1/scans/{id}`, `GET /api/v1/kb/stats`,
  `GET /api/v1/kb/campaigns`, `GET /api/v1/export/rules`,
  `GET /api/v1/export/yara`.
- **Рекурсивные вложения EML.** PDF/Office/архивы и вложенные письма
  разбираются с ограничением глубины (`MAX_EML_DEPTH = 3`).
- **Корпус и метрики.** `cli.py import-corpus <root> --split-out data/splits`
  импортирует корпус Заказчика и строит сплиты без утечек по DOM-хэшу;
  `cli.py metrics --manifest corpus.jsonl` считает accuracy/recall/FP.

Полное сопоставление с пунктами ТЗ и перечень внешних данных, которые должен
предоставить Заказчик: [docs/tz-compliance.md](docs/tz-compliance.md).
