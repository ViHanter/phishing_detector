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
Служебные: errors (список кодов разбора: empty_url, urlsplit error, bad_port, no_host)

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
  резолвинг относительных URL: base href (если есть) не иначе base_url
Слой 2 (интерпретации фишинга): cross_domain_action (action формы на чужой домен),
password_capture (на странице есть поле ввода пароля)
Служебные: errors (список кодов разбора: empty html)

## Данные
parsers/data/url_shorteners.txt — 1454 домена сокращателей
Источник: https://github.com/PeterDaveHello/url-shorteners (list, master)
