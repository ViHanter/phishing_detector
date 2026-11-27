from pathlib import Path
from dataclasses import asdict

from core.pipeline import analyze_object
from core.logger import logger
from kb.db import save_result, init_db
from kb.cluster import get_dom_hash

def process_directory(directory: str):
    # Инициализируем базу перед началом работы
    init_db() 
    
    path = Path(directory)
    if not path.exists():
        logger.error(f"Папка {directory} не найдена.")
        print(f"Папка {directory} не найдена.")
        return

    files = [f for f in path.rglob("*") if f.is_file()]
    logger.info(f"Начинаем пакетную обработку папки {directory}. Найдено файлов: {len(files)}")
    print(f"Найдено файлов: {len(files)}. Начинаем пакетную обработку...\n")

    stats = {"phishing": 0, "suspicious": 0, "clean": 0, "unknown": 0}
    
    for file in files:
        try:
            with open(file, "rb") as f:
                data = f.read()
            
            # Для HTML-файлов подставляем фейковый URL, чтобы работал cross_domain_action
            base_url = "http://test-local-site.com/" if file.suffix in (".html", ".htm") else ""
            
            result = analyze_object(data, file.name, base_url)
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
            logger.error(f"Ошибка при обработке файла {file.name}: {e}")
            print(f"[ERROR] {file.name}: {e}")

    # Логируем и печатаем итоги
    logger.info(f"Пакетная обработка завершена. Итоги: {stats}")
    print("\n=== ИТОГИ ===")
    for k, v in stats.items():
        print(f"{k.capitalize()}: {v}")