# Локальная настройка: артефакты и переменные окружения

Репозиторий: <https://github.com/ViHanter/phishing_detector>.

В git хранятся только исходники, конфиги, документация, тесты и текстовые
метрики. Бинарные веса, базы SQLite, сырые данные и сгенерированный KB не
коммитятся.

## Что где лежит

| Путь | Размер | Назначение | В git |
| --- | ---: | --- | --- |
| `ml/models/*.pkl` | несколько МБ | обученные локальные модели | нет, игнорируются |
| `kb/top_domains.txt` | ~0,02 ГБ | сгенерированный список доменов | нет, игнорируется |
| `storage/scans.sqlite3` | растёт | история проверок | нет, игнорируется |
| `kb/phishing.db` | растёт | база знаний | нет, игнорируется |

Бинарные артефакты создаются локально (например, `python -m scripts.train_url_v2`)
и не попадают в репозиторий. Если нужен минимальный размер рабочей копии,
удаляйте `ml/models/*.pkl` и `kb/top_domains.txt` — сервис продолжит работать
на детерминированных правилах.

## Переменные окружения

Все лимиты и пути задаются в `core/config.py`; там же описаны значения по
умолчанию.

| Переменная | По умолчанию | Комментарий |
| --- | --- | --- |
| `API_KEY` | пусто | если задан — защищённые эндпоинты требуют `X-API-Key`; пусто = локальный режим без аутентификации |
| `RATE_LIMIT_PER_MINUTE` | `0` | лимит запросов на клиента; `0` отключает ограничение |
| `RENDER_SERVICE_URL` | пусто | адрес изолированного `render-worker` для `deep=true`; пусто = локальный Playwright |
| `RENDER_TIMEOUT_SECONDS` | `30` | таймаут запроса к render-сервису |
| `BRAND_REFERENCE_FILE` | пусто | JSON `{brand: [phash, ...]}` с реальными эталонами логотипов |
| `SCAN_HISTORY_DB` | `storage/scans.sqlite3` | путь к истории проверок |
| `MAX_UPLOAD_BYTES` | `10485760` | максимальный размер загружаемого файла |
| `ENABLE_EXPERIMENTAL_ML` | `1` | включает локальную URL-модель при наличии артефактов |

Полный список переменных с комментариями — в `.env.example`. Docker Compose
передаёт `API_KEY`, `RATE_LIMIT_PER_MINUTE` и `RENDER_SERVICE_URL` в контейнер
API; при использовании `deep=true` в compose переменная уже указывает на
`http://render-worker:8020`.

Опциональные LLM-пояснения настраиваются отдельно через `LLM_BASE_URL`,
`LLM_MODEL` (по умолчанию `qwen2.5:3b-instruct`), `LLM_API_KEY`, `LLM_TIMEOUT` и
`LLM_OFFLINE`. Это отдельная функция объяснений, которая не влияет на вердикт.

## Обслуживание Docker-диска

Docker Desktop на Windows хранит образы, контейнеры и кэш сборки в
`%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx`. Этот файл только растёт:
`docker system prune` освобождает место внутри него, но не возвращает его
Windows. После нескольких пересборок кэш может занимать десятки гигабайт.

Безопасная очистка без остановки контейнеров:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/docker-disk-cleanup.ps1
```

Скрипт удаляет неиспользуемые (dangling) образы, кэш сборки старше 7 дней и
выполняет `fstrim` внутри Docker VM. Полное сжатие VHDX с возвратом места на
диск требует прав администратора и кратко останавливает Docker:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/docker-disk-cleanup.ps1 -Compact
```

Запускайте `-Compact` из PowerShell, открытого от имени администратора. Скрипт
сам остановит и затем поднимет контейнеры. После очистки первая пересборка
образов будет дольше обычного.

## Проверка репозитория

```powershell
git status --porcelain
git ls-files | Select-String -Pattern '\.(pkl|safetensors)$'
git count-objects -vH
git check-ignore -v ml/models/baseline_v1.pkl kb/top_domains.txt
```

Ожидаемо: `git status --porcelain` пустой, `git ls-files` не содержит
`*.pkl` / `*.safetensors`, размер objects/pack исчисляется МБ (в текущем
состоянии меньше 1 МиБ). Старые коммиты всё ещё могут содержать два небольших
`.pkl` — полная переписка истории требует force-push и отдельного согласования.
