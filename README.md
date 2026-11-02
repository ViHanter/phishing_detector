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

## Данные
parsers/data/url_shorteners.txt — 1454 домена сокращателей
Источник: https://github.com/PeterDaveHello/url-shorteners (list, master)
