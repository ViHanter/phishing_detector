# Локальная настройка: веса, адаптеры и переменные окружения

Репозиторий: <https://github.com/ViHanter/phishing_detector>.

В git хранятся только исходники, конфиги, документация, тесты и текстовые
метрики. Бинарные веса, базы SQLite, сырые данные и сгенерированный KB не
коммитятся.

## Что где лежит

| Путь | Размер | Назначение | В OneDrive |
| --- | ---: | --- | --- |
| `models/Qwen3.5-4B/` | ~8,70 ГБ | базовые веса Qwen3.5-4B | да, оставлены по решению пользователя |
| `llm/url_classifier/artifacts/qwen35-4b-url-lora/` | ~0,17 ГБ | финальный LoRA-адаптер (выбранный `checkpoint-800`) | да, `adapter_model.safetensors` игнорируется git |
| `llm/url_classifier/artifacts/qwen35-4b-url-lora-ood/` | ~0,17 ГБ | финальный адаптер OOD-продолжения | да, игнорируется git |
| `C:\Users\Victo\ml-weights\qwen-checkpoints\<adapter>\checkpoint-*` | ~1,16 ГБ | промежуточные чекпоинты | нет, вынесены из проекта |
| `kb/top_domains.txt` | ~0,02 ГБ | сгенерированный список доменов | да, игнорируется git |

Итого в папке проекта после перемещения чекпоинтов остаётся ~9,0 ГБ в основном за счёт
`models/Qwen3.5-4B`. Если нужно довести проект до 10–100 МБ, дополнительно
вынесите базовые веса и оба финальных адаптера во внешнюю папку и задайте env
переменные ниже.

## Как скачать веса

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pip install huggingface_hub
huggingface-cli download Qwen/Qwen3.5-4B --local-dir models/Qwen3.5-4B
```

Если на Windows загрузчик зависает на крупных шардах, файлы можно докачать
напрямую с `<https://huggingface.co/Qwen/Qwen3.5-4B/resolve/main/<file>>`
через `curl.exe -L -C -` в ту же папку.

Финальные адаптеры уже лежат в проекте. Если вы переносите их во внешнюю папку,
скопируйте целиком каталоги `qwen35-4b-url-lora` и `qwen35-4b-url-lora-ood`
вместе с `adapter_model.safetensors`, `adapter_config.json` и токенайзером.

## Переменные окружения

Все пути задаются в `core/config.py`; там же описаны значения по умолчанию.

| Переменная | По умолчанию | Комментарий |
| --- | --- | --- |
| `QWEN_MODEL_PATH` | `<корень>/models/Qwen3.5-4B` | каталог базовых весов; приоритетнее старого `QWEN_MODEL` |
| `URL_CLASSIFIER_ARTIFACTS_DIR` | `<корень>/llm/url_classifier/artifacts` | корень артефактов классификатора |
| `QWEN_ADAPTER_PATH` | `<artifacts>/qwen35-4b-url-lora` | конкретный адаптер; приоритетнее старого `QWEN_ADAPTER` |

Порядок разрешения: явная новая переменная → старый псевдоним → значение по
умолчанию. Пустая строка считается «не задано». `QWEN_ADAPTER_PATH` можно не
задавать, если адаптер лежит в стандартном подкаталоге `qwen35-4b-url-lora`
внутри `URL_CLASSIFIER_ARTIFACTS_DIR`.

Примеры для PowerShell:

```powershell
# Стандартный режим: переменные можно не задавать.
uvicorn llm.url_classifier.service:app --port 8001

# Если базовые веса вынесены из OneDrive:
$env:QWEN_MODEL_PATH = 'C:\Users\Victo\ml-weights\Qwen3.5-4B'

# Если вынесен весь каталог артефактов:
$env:URL_CLASSIFIER_ARTIFACTS_DIR = 'C:\Users\Victo\ml-weights\qwen-artifacts'
$env:QWEN_ADAPTER_PATH = "$env:URL_CLASSIFIER_ARTIFACTS_DIR\qwen35-4b-url-lora"
```

Сервис проверяет наличие `config.json` в каталоге модели и
`adapter_model.safetensors` в каталоге адаптера. Если файлов нет,
`GET /health` возвращает `available: false`, а `/classify` — HTTP 503;
основной API продолжает работать на детерминированных правилах.

## Docker Compose

`docker-compose.yml` передаёт в контейнер `qwen-api` **внутренние** пути:

```yaml
QWEN_MODEL_PATH: /app/models/Qwen3.5-4B
URL_CLASSIFIER_ARTIFACTS_DIR: /app/llm/url_classifier/artifacts
QWEN_ADAPTER_PATH: /app/llm/url_classifier/artifacts/qwen35-4b-url-lora
```

Источники монтируются только для чтения через `volumes`. Если веса переносятся
во внешнюю папку, меняется левая часть монтирования, например:

```yaml
- C:\Users\Victo\ml-weights\Qwen3.5-4B:/app/models/Qwen3.5-4B:ro
```

Промежуточные `checkpoint-*` в контейнер не монтируются — для инференса они не
нужны. Чтобы продолжить обучение, верните нужный `checkpoint-*` на место или
явно передайте `--init-adapter <путь>`.

## Проверка репозитория

```powershell
git status --porcelain
git ls-files | Select-String -Pattern '\.(pkl|safetensors)$'
git count-objects -vH
git check-ignore -v models/Qwen3.5-4B/config.json `
  llm/url_classifier/artifacts/qwen35-4b-url-lora/adapter_model.safetensors `
  ml/models/baseline_v1.pkl kb/top_domains.txt
```

Ожидаемо: `git status --porcelain` пустой, `git ls-files` не содержит
`*.pkl` / `*.safetensors`, размер objects/pack исчисляется МБ (в current-состоянии
меньше 1 МиБ). Старые коммиты всё ещё могут содержать два небольших `.pkl` —
полная переписка истории требует force-push и отдельного согласования.
