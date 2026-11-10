import math
import re
from collections import Counter
from bs4 import BeautifulSoup

def shannon_entropy(data: str) -> float:
    """Считает энтропию Шеннона (чем выше, тем вероятнее обфускация)."""
    if not data:
        return 0.0
    entropy = 0.0
    for x in Counter(data).values():
        p_x = float(x) / len(data)
        entropy -= p_x * math.log(p_x, 2)
    return entropy

def analyze_js(html_text: str) -> dict:
    """Извлекает JS-признаки из HTML."""
    soup = BeautifulSoup(html_text, "html.parser")
    scripts = soup.find_all("script")
    
    inline_scripts = [s.string for s in scripts if not s.get("src") and s.string]
    full_js = "\n".join(inline_scripts)
    
    features = {
        "scripts_inline_count": len(inline_scripts),
        "js_entropy": round(shannon_entropy(full_js), 2),
        "has_eval": bool(re.search(r"\beval\s*\(", full_js)),
        "has_atob": bool(re.search(r"\batob\s*\(", full_js)),
        "has_document_write": bool(re.search(r"document\.write\s*\(", full_js)),
        "has_dynamic_iframe": bool(re.search(r"createElement\s*\(\s*['\"]iframe['\"]", full_js)),
        "has_location_redirect": bool(re.search(r"(window\.|document\.)location\s*=", full_js)),
        "suspicious_js": False
    }
    
    # Подозрительно, если:
    # 1. Высокая энтропия (обфускация)
    # 2. Опасные вызовы (eval, atob)
    # 3. Скрытые редиректы или динамическая вставка
    if (features["js_entropy"] > 4.5 or 
        features["has_eval"] or 
        features["has_atob"] or
        features["has_location_redirect"] or
        features["has_dynamic_iframe"]):
        features["suspicious_js"] = True
        
    return features