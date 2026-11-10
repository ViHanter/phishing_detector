import yaml
from pathlib import Path

def generate_md():
    yaml_path = Path(__file__).parent / "reason-codes.yaml"
    md_path = Path(__file__).parent / "reason-codes.md"
    
    with open(yaml_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    
    lines = ["# Справочник кодов причин\n"]
    lines.append("| Код | Описание | Уровень |")
    lines.append("|---|---|---|")
    
    for code in data.get("codes", []):
        lines.append(f"| `{code['id']}` | {code['meaning']} | {code['level']} |")
    
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    
    print(f"Документация сгенерирована: {md_path}")

if __name__ == "__main__":
    generate_md()