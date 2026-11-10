import json
from pathlib import Path

RULES_DIR = Path(__file__).parent
OUTPUT_FILE = RULES_DIR / "rules.json"

def export_rules():
    """Генерирует JSON с правилами на основе наших кодов причин."""

    # Формат правил для антиспам-движка Заказчика
    rules = {
        "version": "1.0",
        "generated_by": "Phishing Intelligence Pipeline",
        "rules": [
            {
                "id": "rule_url_ip_host",
                "description": "URL указывает напрямую на IP-адрес",
                "condition": "URL_IP_HOST == true",
                "verdict": "suspect",
                "reason": "ip_instead_of_domain",
                "weight": 0.8
            },
            {
                "id": "rule_url_shortener",
                "description": "URL — домен сокращателя ссылок",
                "condition": "URL_SHORTENER == true",
                "verdict": "suspect",
                "reason": "url_shortener",
                "weight": 0.8
            },
            {
                "id": "rule_url_credentials",
                "description": "Логин/пароль прямо в URL",
                "condition": "URL_CREDENTIALS == true",
                "verdict": "suspect",
                "reason": "credentials_in_url",
                "weight": 0.8
            },
            {
                "id": "rule_url_idn",
                "description": "Punycode/IDN в домене (визуальные двойники)",
                "condition": "URL_IDN == true",
                "verdict": "suspect",
                "reason": "idn_characters",
                "weight": 0.8
            },
            {
                "id": "rule_url_port",
                "description": "Нестандартный порт в URL",
                "condition": "URL_PORT == true",
                "verdict": "suspect",
                "reason": "non_standard_port",
                "weight": 0.6
            },
            {
                "id": "rule_html_steal",
                "description": "Форма отправляет данные на чужой домен",
                "condition": "HTML_CROSS_DOMAIN_ACTION == true",
                "verdict": "phishing",
                "weight": 1.0
            },
            {
                "id": "rule_macro_attachment",
                "description": "В Office-документе есть макросы",
                "condition": "OFFICE_MACROS == true",
                "verdict": "phishing",
                "weight": 0.9
            },
            {
                "id": "rule_path_traversal",
                "description": "Архив содержит path traversal",
                "condition": "ARCHIVE_PATH_TRAVERSAL == true",
                "verdict": "phishing",
                "weight": 1.0
            },
            {
                "id": "rule_suspicious_js",
                "description": "Подозрительный JS (eval, редирект)",
                "condition": "SUSPICIOUS_JS == true",
                "verdict": "suspicious",
                "weight": 0.5
            }
        ]
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(rules, f, indent=2, ensure_ascii=False)
    
    print(f"[+] Правила экспортированы: {OUTPUT_FILE}")
    print(f"Всего правил: {len(rules['rules'])}")

if __name__ == "__main__":
    export_rules()