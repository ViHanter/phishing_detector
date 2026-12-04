import logging
import sys
from pathlib import Path

# Windows consoles often default to cp1251; keep Unicode reason text printable.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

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
    "js_doc.pdf": "suspicious",
    "qr_doc.pdf": "suspicious",
    "evil.docx": "phishing",
    "evil.zip": "phishing",
    "evil.7z": "suspicious",
    "evil_qr.png": "suspicious",
    "evil_qr_inverted.png": "suspicious",
    "obfuscated.js": "suspicious",
    "benign.js": "clean",
    "render_dynamic.html": "suspicious",
}

# The API cannot know the page origin unless the client supplies base_url.
# Report both paths: the old synthetic parser benchmark and the real API view.
MODES = {
    "parser_with_base_url": lambda name: "http://test-local-site.com/" if name.endswith(".html") else "",
    "api_without_base_url": lambda name: "",
}


def _report(mode: str, matrix: dict[tuple[str, str], int], lines: list[str]) -> None:
    total = sum(matrix.values())
    correct = sum(v for (e, a), v in matrix.items() if e == a)
    accuracy = correct / total if total else 0.0

    print(f"\n=== MODE: {mode} ===")
    print("\n".join(lines))
    print(f"\n=== CONFUSION (expected -> actual), total {total} ===")

    labels = sorted({e for e, _ in matrix} | {a for _, a in matrix})
    if labels:
        header = "              " + "".join(f"{label:13}" for label in labels)
        print(header)
        for expected in labels:
            row = f"{expected:13} " + "".join(
                f"{matrix.get((expected, actual), 0):<13}" for actual in labels
            )
            print(row)

    print(f"\naccuracy: {accuracy:.2f} ({correct}/{total})")

    phishing = sum(v for (e, a), v in matrix.items() if e == "phishing")
    tp = sum(
        v for (e, a), v in matrix.items()
        if e == "phishing" and a == "phishing"
    )
    if phishing:
        print(f"recall(phishing): {tp / phishing:.2f}")

    benign = sum(v for (e, a), v in matrix.items() if e != "phishing")
    fp = sum(
        v for (e, a), v in matrix.items()
        if e != "phishing" and a == "phishing"
    )
    if benign:
        print(f"false positives on benign: {fp}/{benign}")


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root))

    from core.pipeline import analyze_object

    fixtures = root / "tests" / "fixtures"
    if not fixtures.exists():
        logger.error(f"Fixtures directory not found: {fixtures}")
        return

    for mode, base_url_for in MODES.items():
        matrix: dict[tuple[str, str], int] = {}
        lines: list[str] = []

        for name, expected in sorted(EXPECTED_VERDICTS.items()):
            path = fixtures / name
            if not path.exists():
                logger.warning(f"File not found, skipping: {name}")
                continue

            base_url = base_url_for(name)
            try:
                result = analyze_object(path.read_bytes(), name, base_url)
                actual = result.verdict
            except Exception as e:
                logger.error(f"Analysis failed for {name}: {e}")
                continue

            pair = (expected, actual)
            matrix[pair] = matrix.get(pair, 0) + 1
            mark = "OK " if expected == actual else "MISS"
            codes = ",".join(r.code for r in result.reasons)
            lines.append(
                f"{mark} {name:26} expected: {expected:10} actual: {actual:10} {codes}"
            )

        _report(mode, matrix, lines)


if __name__ == "__main__":
    main()
