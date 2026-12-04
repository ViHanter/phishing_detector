from dataclasses import asdict
from pathlib import Path

from core.pipeline import analyze_object
from core.logger import StageTimer, log_event, logger
from kb.db import init_db, object_exists, save_result
from kb.cluster import get_dom_hash


def process_directory(directory: str, base_url: str = "", resume: bool = True, deep: bool = False):
    """Analyse every file in a directory and store results in the KB.

    With ``resume=True`` objects whose SHA-256 is already present are skipped,
    so an interrupted batch can be restarted without redoing work.  No synthetic
    page URL is fabricated: relative HTML forms stay ``origin unknown`` unless
    the caller passes ``base_url``.
    """
    init_db()

    path = Path(directory)
    if not path.exists():
        logger.error(f"Папка {directory} не найдена.")
        print(f"Папка {directory} не найдена.")
        return

    files = [f for f in path.rglob("*") if f.is_file()]
    log_event("batch_start", directory=directory, file_count=len(files), resume=resume, deep=deep)
    print(f"Найдено файлов: {len(files)}. Начинаем пакетную обработку...\n")

    stats = {"phishing": 0, "suspicious": 0, "clean": 0, "unknown": 0, "skipped": 0, "errors": 0}
    with StageTimer() as batch_timer:
        for file in files:
            try:
                with open(file, "rb") as f:
                    data = f.read()

                result = analyze_object(data, file.name, base_url, deep=deep)

                if resume and object_exists(result.sha256):
                    stats["skipped"] += 1
                    print(f"[SKIP] {file.name}")
                    continue

                stats[result.verdict] = stats.get(result.verdict, 0) + 1

                # Сохраняем в базу
                dom_hash = ""
                if result.type == "html":
                    try:
                        text = data.decode("utf-8")
                        dom_hash = get_dom_hash(text)
                    except Exception as e:
                        logger.warning(f"Не удалось посчитать DOM-хеш для {file.name}: {e}")

                save_result(asdict(result), dom_hash)

                # Красивый вывод в консоль
                verdict_str = f"[{result.verdict.upper()}]"
                if result.verdict == "phishing": verdict_str = f"\033[91m{verdict_str:12}\033[0m"
                elif result.verdict == "suspicious": verdict_str = f"\033[93m{verdict_str:12}\033[0m"
                elif result.verdict == "clean": verdict_str = f"\033[92m{verdict_str:12}\033[0m"
                else: verdict_str = f"{verdict_str:12}"

                print(f"{verdict_str} {file.name}")

            except Exception as e:
                stats["errors"] += 1
                logger.error(f"Ошибка при обработке файла {file.name}: {e}")
                print(f"[ERROR] {file.name}: {e}")

    # Логируем и печатаем итоги
    log_event("batch_complete", duration_ms=batch_timer.elapsed_ms, **stats)
    print("\n=== ИТОГИ ===")
    for k, v in stats.items():
        print(f"{k.capitalize()}: {v}")
