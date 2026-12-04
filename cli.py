import argparse
import json
import sys
import os
from dataclasses import asdict
from pathlib import Path

# Добавляем корень проекта в пути поиска Python
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

try:
    import yaml  # noqa: F401  (проверка зависимостей при старте)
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
    analyze_parser.add_argument("--deep", action="store_true", help="Глубокий разбор HTML в браузере")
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
    dir_parser.add_argument("--base-url", type=str, default="")
    dir_parser.add_argument("--deep", action="store_true")
    dir_parser.add_argument(
        "--no-resume", action="store_true", help="Не пропускать уже обработанные объекты"
    )

    # Импорт корпуса и сплиты
    import_parser = subparsers.add_parser("import-corpus", help="Импорт размеченного корпуса")
    import_parser.add_argument("root", type=Path)
    import_parser.add_argument("--split-out", type=Path, default=None)
    import_parser.add_argument("--no-save", action="store_true")
    import_parser.add_argument("--deep", action="store_true")

    # Кластеризация кампаний в БЗ
    subparsers.add_parser("cluster", help="Пересчитать кластеры кампаний в БЗ")

    # Метрики
    metrics_parser = subparsers.add_parser("metrics", help="Метрики на фикстурах или корпусе")
    metrics_parser.add_argument("--manifest", type=Path, default=None, help="JSONL-манифест корпуса")
    metrics_parser.add_argument("--json-out", type=Path, default=None)

    # Генерация доков
    subparsers.add_parser("gen-docs", help="Генерация Markdown из YAML")

    # Статистика БЗ
    subparsers.add_parser("kb-stats", help="Статистика базы знаний")

    # JS-анализ
    js_parser = subparsers.add_parser("js", help="Анализ JavaScript в HTML")
    js_parser.add_argument("file", type=str)

    # pHash
    phash_parser = subparsers.add_parser("phash", help="Перцептивный хеш картинки")
    phash_parser.add_argument("file", type=str)

    # Экспорт правил и YARA
    export_parser = subparsers.add_parser("export-rules", help="Экспорт правил в JSON и YARA")
    export_parser.add_argument("--from-kb", action="store_true", help="Добавить правила из базы знаний")

    # Экспорт полного пакета артефактов
    artifacts_parser = subparsers.add_parser(
        "export-artifacts", help="Экспорт правил, YARA и статистики БЗ"
    )
    artifacts_parser.add_argument("--out", type=Path, default=Path("data/artifacts"))
    artifacts_parser.add_argument("--from-kb", action="store_true", help="Добавить правила кампаний из БЗ")

    # Обучение ML
    subparsers.add_parser("train-ml", help="Обучение baseline ML-модели")

    args = parser.parse_args()

    if args.command == "analyze":
        path = Path(args.file)
        if not path.exists(): return print(f"Файл {path} не найден.")
        with open(path, "rb") as f: data = f.read()

        result = analyze_object(data, path.name, args.base_url, deep=args.deep)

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
            process_directory(
                args.dir,
                base_url=args.base_url,
                resume=not args.no_resume,
                deep=args.deep,
            )
        except ImportError:
            print("Модуль kb/batch.py не найден.")

    elif args.command == "import-corpus":
        from scripts.import_corpus import import_corpus

        report = import_corpus(
            args.root,
            split_out=args.split_out,
            save=not args.no_save,
            deep=args.deep,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))

    elif args.command == "cluster":
        from kb.cluster_kb import recluster_campaigns

        print(json.dumps(recluster_campaigns(), ensure_ascii=False, indent=2))

    elif args.command == "metrics":
        if args.manifest:
            from scripts.evaluate_corpus import evaluate

            report = evaluate(args.manifest)
            text = json.dumps(report, ensure_ascii=False, indent=2)
            print(text)
            if args.json_out:
                args.json_out.write_text(text, encoding="utf-8")
        else:
            from scripts.metrics import main as metrics_main

            metrics_main()

    elif args.command == "gen-docs":
        import subprocess
        subprocess.run([sys.executable, "docs/generate.py"])

    elif args.command == "kb-stats":
        from kb.db import kb_stats

        print(json.dumps(kb_stats(), ensure_ascii=False, indent=2))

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
            export_rules(from_kb=args.from_kb)
        except Exception as e:
            print(f"Ошибка: {e}")

    elif args.command == "export-artifacts":
        try:
            from rules.export import YARA_FILE, build_yara, export_rules
            from kb.db import kb_stats

            payload = export_rules(from_kb=args.from_kb)
            args.out.mkdir(parents=True, exist_ok=True)
            (args.out / "rules.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            (args.out / "rules.yar").write_text(
                YARA_FILE.read_text(encoding="utf-8") if YARA_FILE.exists() else build_yara(),
                encoding="utf-8",
            )
            (args.out / "kb_stats.json").write_text(
                json.dumps(kb_stats(), ensure_ascii=False, indent=2), encoding="utf-8"
            )
            print(f"[+] Артефакты сохранены в {args.out}")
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
