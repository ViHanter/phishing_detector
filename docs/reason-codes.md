# Справочник кодов причин

| Код | Описание | Уровень |
|---|---|---|
| `URL_IP_HOST` | Хост — IP-адрес | suspicious |
| `HTML_CROSS_DOMAIN_ACTION` | Форма отправляет данные на чужой домен | phishing |
| `HTML_PASSWORD_CAPTURE` | На странице есть поле пароля | suspicious |
| `PDF_JS` | JavaScript в PDF | phishing |
| `OFFICE_MACROS` | Макросы в Office | phishing |
| `ARCHIVE_PATH_TRAVERSAL` | Path traversal в архиве | phishing |
| `URL_SHORTENER` | URL — домен сокращателя ссылок | suspicious |
| `HTML_META_REFRESH` | Мета-редирект страницы | suspicious |
| `EML_REPLY_TO_MISMATCH` | Reply-to не совпадает с From | suspicious |
| `EML_AUTH_FAIL` | Провал SPF/DKIM/DMARC | suspicious |
| `PDF_EMBEDDED_LINKS` | Ссылки внутри PDF | suspicious |
| `PDF_EMBEDDED_FILES` | Вложения внутри PDF | suspicious |
| `QR_EMBEDDED_URL` | QR-код содержит URL | suspicious |
| `QR_SUSPICIOUS_URL` | QR-код ведёт на подозрительный URL (IP, сокращатель, креды, IDN) | suspicious |
| `SUSPICIOUS_JS` | Подозрительный JS: обфускация, отдача ввода, отложенная логика | suspicious |
| `BRAND_DOMAIN_MISMATCH` | На странице представлен бренд, но домен не принадлежит этому бренду | phishing |
| `HTML_LINK_MISMATCH` | Отображаемый текст ссылки не совпадает с фактическим адресом | suspicious |

## Подавление на официальных доменах брендов

Чтобы не давать ложных срабатываний на легитимных страницах входа
(ТЗ 4.2.1/4.2.2, FP на легитимных), два признака не добавляются:

- `HTML_PASSWORD_CAPTURE` — если страница размещена на официальном домене
  известного бренда (`is_legit_domain` / `official_brand_for_domain`);
- `HTML_CROSS_DOMAIN_ACTION` — если все внешние действия форм ведут на
  официальные домены того же бренда (например, `online.sberbank.ru` →
  `sberbank.ru`). Сравнение идёт по registrable domain (eTLD+1), поэтому
  поддомены одного бренда не считаются чужими.

Для страниц без известного бренда оба признака сохраняются: generic-логин
остаётся `suspicious`, а форма на сторонний домен — сигналом exfiltration.

## Дополнительные коды URL и ML

- `URL_CREDENTIALS` — учетные данные встроены в URL.
- `URL_IDN` — домен содержит IDN/Punycode-метки.
- `URL_PORT` — используется нестандартный порт.
- `BRAND_TYPO_DOMAIN` — регистрируемый домен отличается от длинного известного бренда на одну ошибку ввода; подозрение, не подтверждённый фишинг.
- `ML_URL_V2_SIGNAL` — сигнал классического URL-классификатора (char TF-IDF + градиентный бустинг) при наличии структурного risk-признака; повышает подозрение, но не подтверждает фишинг.
- `ML_URL_SIGNAL` — сигнал legacy 8-признаковой модели; сам по себе он не означает подтвержденный фишинг.
