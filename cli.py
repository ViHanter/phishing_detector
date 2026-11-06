import argparse
import json
from dataclasses import asdict
from pathlib import Path
from core.pipeline import analyze_object
from kb.db import save_result
from kb.cluster import get_dom_hash


def main():
    parser = argparse.ArgumentParser(description="Phishing Intelligence Pipeline")
    subparsers = parser.add_subparsers(dest="command")

    analyze_parser = subparsers.add_parser("analyze", help="Анализ одного файла")
    analyze_parser.add_argument("file", type=str, help="Путь к файлу")
    analyze_parser.add_argument(
        "--base-url", type=str, default="", help="Базовый URL (для HTML)"
    )
    analyze_parser.add_argument(
        "--save", action="store_true", help="Сохранить в базу знаний"
    )

    args = parser.parse_args()

    if args.command == "analyze":
        path = Path(args.file)
        with open(path, "rb") as f:
            data = f.read()

        result = analyze_object(data, path.name, args.base_url)

        # Если это HTML, считаем DOM-хеш и сохраняем в БД
        if args.save:
            dom_hash = ""
            if result.type == "html":
                try:
                    text = data.decode("utf-8")
                    dom_hash = get_dom_hash(text)
                except:
                    pass

            save_result(asdict(result), dom_hash)
            print(
                f"[+] Сохранено в БД (Кампания: {dom_hash[:8] if dom_hash else 'нет'})"
            )

        print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
