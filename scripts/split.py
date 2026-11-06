import json
import hashlib
from pathlib import Path
from bs4 import BeautifulSoup

def get_dom_hash(html_text: str) -> str:
    soup = BeautifulSoup(html_text, "html.parser")
    skeleton = "".join(tag.name for tag in soup.find_all(True))
    return hashlib.sha256(skeleton.encode()).hexdigest()

def split_dataset(data_dir: Path, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    splits = {"train": [], "val": [], "test": []}
    
    for f in data_dir.rglob("*.html"):
        try:
            text = f.read_text(encoding="utf-8")
            h = get_dom_hash(text)
            # Простое распределение по хешу (70/15/15)
            val = int(h[:8], 16) % 100
            if val < 70: splits["train"].append(str(f))
            elif val < 85: splits["val"].append(str(f))
            else: splits["test"].append(str(f))
        except Exception:
            pass

    for name, files in splits.items():
        with open(out_dir / f"{name}.json", "w") as fp:
            json.dump(files, fp, indent=2)
    print(f"Сплиты готовы: Train: {len(splits['train'])}, Val: {len(splits['val'])}, Test: {len(splits['test'])}")

if __name__ == "__main__":
    # Берем фикстуры как тестовые данные
    split_dataset(Path("tests/fixtures"), Path("data/splits"))