import argparse
import json
import sys
import os
from dataclasses import asdict
from pathlib import Path

# Добавляем корень проекта в пути поиска Python
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

try:
    import yaml
    from core.pipeline import analyze_object
    from kb.db import save_result
    from kb.cluster import get_dom_hash
except ImportError as e:
    print(f"Ошибка: {e}")
    sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description="Phishing Intelligence Pipeline CLI")
    subparsers = parser.add_subparsers(dest="command", help="Доступные команды")

    # Анализ
    analyze_parser = subparsers.add_parser("analyze", help="Анализ одного файла")
    analyze_parser.add_argument("file", type=str)
    analyze_parser.add_argument("--base-url", type=str, default="")
    analyze_parser.add_argument("--save", action="store_true")
    analyze_parser.add_argument(
        "--explain", action="store_true", help="Пояснение вердикта простым языком (LLM)"
    )

    # Рендер
    render_parser = subparsers.add_parser("render", help="Рендеринг HTML в картинку")
    render_parser.add_argument("file", type=str)
    render_parser.add_argument("out", type=str)

    # Пакетная обработка
    dir_parser = subparsers.add_parser("process-dir", help="Пакетный анализ папки")
    dir_parser.add_argument("dir", type=str)

    # Генерация доков
    subparsers.add_parser("gen-docs", help="Генерация Markdown из YAML")
    
    # JS-анализ
    js_parser = subparsers.add_parser("js", help="Анализ JavaScript в HTML")
    js_parser.add_argument("file", type=str)

    # pHash
    phash_parser = subparsers.add_parser("phash", help="Перцептивный хеш картинки")
    phash_parser.add_argument("file", type=str)

    # Экспорт правил
    subparsers.add_parser("export-rules", help="Экспорт правил в JSON")

    # Обучение ML
    subparsers.add_parser("train-ml", help="Обучение baseline ML-модели")

    args = parser.parse_args()

    if args.command == "analyze":
        path = Path(args.file)
        if not path.exists(): return print(f"Файл {path} не найден.")
        with open(path, "rb") as f: data = f.read()
        
        result = analyze_object(data, path.name, args.base_url)
        
        if args.save:
            dom_hash = ""
            if result.type == "html":
                try: dom_hash = get_dom_hash(data.decode("utf-8"))
                except: pass
            save_result(asdict(result), dom_hash)
            print(f"[+] Сохранено в БД (Кампания: {dom_hash[:8] if dom_hash else 'нет'})")
        
        print(json.dumps(asdict(result), ensure_ascii=False, indent=2))

        if args.explain:
            try:
                from llm.explain import explain

                wording = explain(
                    result.verdict, [r.code for r in result.reasons]
                )
                print(f"\nПояснение: {wording.text}")
            except Exception as e:
                print(f"Не удалось получить пояснение: {e}")

    elif args.command == "render":
        try:
            import asyncio
            from renderer.renderer import render_page
            print(f"Рендеринг {args.file}...")
            asyncio.run(render_page(args.file, args.out))
            print(f"[+] Скриншот сохранен в {args.out}")
        except ImportError:
            print("Установи: pip install playwright && python -m playwright install chromium")
        except Exception as e:
            print(f"Ошибка: {e}")

    elif args.command == "process-dir":
        try:
            from kb.batch import process_directory
            process_directory(args.dir)
        except ImportError:
            print("Модуль kb/batch.py не найден.")

    elif args.command == "gen-docs":
        import subprocess
        subprocess.run([sys.executable, "docs/generate.py"])

    elif args.command == "js":
        try:
            from renderer.js_extractor import analyze_js
            text = Path(args.file).read_text(encoding="utf-8")
            print(json.dumps(analyze_js(text), indent=2, ensure_ascii=False))
        except Exception as e:
            print(f"Ошибка: {e}")

    elif args.command == "phash":
        try:
            from ml.phash import get_phash
            data = Path(args.file).read_bytes()
            print(f"pHash: {get_phash(data)}")
        except Exception as e:
            print(f"Ошибка: {e}")

    elif args.command == "export-rules":
        try:
            from rules.export import export_rules
            export_rules()
        except Exception as e:
            print(f"Ошибка: {e}")

    elif args.command == "train-ml":
        try:
            import subprocess
            subprocess.run([sys.executable, "ml/train.py"])
        except Exception as e:
            print(f"Ошибка: {e}")

    else:
        parser.print_help()

if __name__ == "__main__":
    main()