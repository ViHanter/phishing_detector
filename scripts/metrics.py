import sys
import logging
from pathlib import Path

# Настраиваем базовое логирование для скрипта, чтобы видеть ошибки
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("metrics")

EXPECTED_VERDICTS = {
    "legit_login.html": "clean",
    "phish_login.html": "phishing",
    "phish_inline_js.html": "phishing",
    "beautiful_phish.html": "phishing",
    "broken.html": "suspicious",
    "sample.eml": "suspicious",
    "phishing_doc.pdf": "suspicious",
    "js_doc.pdf": "phishing",
    "qr_doc.pdf": "phishing",
    "evil.docx": "phishing",
    "evil.zip": "phishing",
    "evil.7z": "phishing",
    "evil_qr.png": "suspicious",
    "evil_qr_inverted.png": "suspicious",
    "obfuscated.js": "suspicious",
    "benign.js": "clean",
    "render_dynamic.html": "suspicious",
}


def main() -> None:
    # Определяем корень проекта (на две папки выше текущего скрипта)
    root = Path(__file__).resolve().parent.parent
    
    # Добавляем корень в пути поиска, чтобы работали импорты
    sys.path.insert(0, str(root))

    from core.pipeline import analyze_object

    fixtures = root / "tests" / "fixtures"

    if not fixtures.exists():
        logger.error(f"Папка с фикстурами не найдена: {fixtures}")
        return

    matrix: dict[tuple[str, str], int] = {}
    lines: list[str] = []
    
    for name, expected in sorted(EXPECTED_VERDICTS.items()):
        path = fixtures / name
        if not path.exists():
            logger.warning(f"Файл не найден, пропускаем: {name}")
            continue
            
        base_url = "http://test-local-site.com/" if name.endswith(".html") else ""
        
        try:
            result = analyze_object(path.read_bytes(), name, base_url)
            actual = result.verdict
        except Exception as e:
            logger.error(f"Ошибка при анализе файла {name}: {e}")
            continue
            
        pair = (expected, actual)
        matrix[pair] = matrix.get(pair, 0) + 1
        mark = "OK " if expected == actual else "MISS"
        codes = ",".join(r.code for r in result.reasons)
        lines.append(f"{mark} {name:26} ожид: {expected:10} факт: {actual:10} {codes}")

    total = sum(matrix.values())
    correct = sum(v for (e, a), v in matrix.items() if e == a)
    accuracy = correct / total if total else 0.0

    print("\n".join(lines))
    print(f"\n=== CONFUSION (ожид → факт), всего {total} ===")
    
    labels = sorted({e for e, _ in matrix} | {a for _, a in matrix})
    if labels:
        header = "              " + "".join(f"{l:13}" for l in labels)
        print(header)
        for e in labels:
            row = f"{e:13} " + "".join(f"{matrix.get((e, a), 0):<13}" for a in labels)
            print(row)
            
    print(f"\naccuracy: {accuracy:.2f} ({correct}/{total})")

    phishing = sum(v for (e, a), v in matrix.items() if e == "phishing")
    tp = sum(v for (e, a), v in matrix.items() if e == "phishing" and a == "phishing")
    if phishing:
        print(f"recall(phishing): {tp / phishing:.2f}")
        
    benign = sum(v for (e, a), v in matrix.items() if e != "phishing")
    fp = sum(v for (e, a), v in matrix.items() if e != "phishing" and a == "phishing")
    if benign:
        print(f"false positives на чистых: {fp}/{benign}")


if __name__ == "__main__":
    main()