import json
import sys
import sqlite3
from pathlib import Path

KB_DB = Path(__file__).resolve().parent.parent.parent / "kb" / "phishing.db"
REASON_CODES_FILE = Path(__file__).resolve().parent.parent / "docs" / "reason-codes.yaml"
OUT_DIR = Path(__file__).resolve().parent / "datasets"


def _meanings() -> dict[str, str]:
    import yaml

    with open(REASON_CODES_FILE, encoding="utf-8") as fh:
        pack = yaml.safe_load(fh)
    return {c["id"]: c.get("meaning", "") for c in pack.get("codes", [])}


def export_explain_dataset(out_file: Path) -> int:
    meanings = _meanings()
    rows = []
    if KB_DB.exists():
        conn = sqlite3.connect(KB_DB)
        rows = conn.execute(
            "SELECT verdict, features FROM objects ORDER BY created_at"
        ).fetchall()

    count = 0
    with open(out_file, "w", encoding="utf-8") as fh:
        for verdict, features_json in rows:
            features = json.loads(features_json)
            reasons = features.get("reasons") or []
            codes = [r["code"] if isinstance(r, dict) else str(r) for r in reasons][:5]
            bullets = "; ".join(meanings.get(code, code) for code in codes)
            if not codes:
                continue
            sample = {
                "messages": [
                    {"role": "system", "content": "Ты поясняешь вердикты антифишинговой системы простым языком."},
                    {
                        "role": "user",
                        "content": f"Вердикт: {verdict}. Коды причин: {', '.join(codes)}",
                    },
                    {
                        "role": "assistant",
                        "content": f"Объект получил вердикт {verdict}. Причины: {bullets}. "
                        "Обратите внимание на перечисленные детали в разборе.",
                    },
                ]
            }
            fh.write(json.dumps(sample, ensure_ascii=False) + "\n")
            count += 1
    return count


def export_mode(mode: str) -> Path:
    OUT_DIR.mkdir(exist_ok=True)
    out_file = OUT_DIR / f"{mode}.jsonl"
    if mode == "explain":
        n = export_explain_dataset(out_file)
    else:
        print(f"неизвестный mode {mode}", file=sys.stderr)
        sys.exit(2)
    print(f"[+] {out_file}: {n} примеров")
    return out_file


if __name__ == "__main__":
    export_mode(sys.argv[1] if len(sys.argv) > 1 else "explain")
