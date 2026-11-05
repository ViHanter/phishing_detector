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

## Лицензии
Список сокращателей — PeterDaveHello/url-shorteners, CC-BY-SA-4.0 (аттрибуция
обязательна при использовании). Библиотеки: pytest, tldextract, beautifulsoup4,
pypdf (BSD), zxing-cpp (Apache-2.0), Pillow (MIT-CMU), py7zr (LGPL-2.1),
rarfile (ISC).
