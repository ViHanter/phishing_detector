# Схема базы знаний и форматы артефактов

## SQLite `kb/phishing.db`

### `objects`

| Колонка | Назначение |
|---|---|
| `sha256` | Первичный ключ объекта. |
| `type` | `url`, `html`, `eml`, `pdf`, `office`, `archive`, `qr`, `js`. |
| `verdict` | `phishing`, `suspicious`, `clean`, `unknown`. |
| `campaign_id` | Ссылка на `campaigns.id`. |
| `features` | Полный JSON признаков парсера. |
| `parent_sha256` | Родительский объект (вложение/вложенный архив). |
| `source` | URL страницы, имя файла или иной источник. |
| `brand` | Распознанный бренд. |
| `dom_hash` | Хэш остова DOM для кластеризации. |
| `reasons` | JSON-массив кодов причин. |
| `model_version` | Версия ML-модели, если применялась. |
| `mime` | Тип объекта. |
| `created_at`, `updated_at` | Временные метки. |

### `campaigns`

`id`, `brand_name`, `dom_hash`, `object_count`, `first_seen`, `last_seen`,
`created_at`. Кампании пересчитываются командой `cli.py cluster`.

### `indicators`

`id`, `sha256`, `kind` (`url`, `qr`, `filename`, `sha256`), `value`,
`created_at`. Уникальность по `(sha256, kind, value)`.

### `brand_domains`

`brand`, `domain`, `source`. Может наполняться реестром Заказчика.

## История проверок `storage/scans.sqlite3`

`scans(id, created_at, object_type, verdict, sha256, filename, result_json)`.
`GET /api/v1/scans/{id}` возвращает полный сохранённый результат.

## Артефакты правил

### `rules/rules.json`

```json
{
  "version": "1.1",
  "generated_by": "Phishing Intelligence Pipeline",
  "generated_at": "2026-12-01T00:00:00+00:00",
  "source": "rules/export.py",
  "provenance": {
    "generator_version": "1.1",
    "reason_codes": "docs/reason-codes.yaml",
    "knowledge_base": null,
    "from_kb": false
  },
  "rules": [
    {
      "id": "rule_html_steal",
      "condition": "HTML_CROSS_DOMAIN_ACTION == true",
      "verdict": "phishing",
      "reason": "cross_domain_form_action",
      "weight": 1.0
    }
  ]
}
```

### `rules/rules.yar`

YARA-сигнатуры для вложений:

- `Office_Macros_MVP` — `vbaProject.bin` внутри ZIP-контейнера Office.
- `Pdf_JavaScript_MVP` — `%PDF-` и `/JavaScript` или `/JS`.
- `Archive_Path_Traversal_MVP` — ZIP с `../` или `..\`.
- `Obfuscated_JavaScript_MVP` — `eval(` вместе с `atob(`/`fromCharCode`.

Экспорт: `cli.py export-rules` или `GET /api/v1/export/rules`,
`GET /api/v1/export/yara`.

## Пакет артефактов

`cli.py export-artifacts --out data/artifacts` создаёт:

- `rules/rules.json`, `rules/rules.yar`;
- `data/artifacts/kb_stats.json` — статистика KB (объекты, кампании,
  индикаторы, распределение вердиктов и брендов).
