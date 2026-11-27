"""Explicit, safe mapping of declarative rule condition names to features."""
CONDITION_FEATURES = {
    "URL_IP_HOST": "is_ip_host", "URL_SHORTENER": "shortener",
    "URL_CREDENTIALS": "has_credentials", "URL_IDN": "is_idn",
    "URL_PORT": "non_standard_port", "HTML_CROSS_DOMAIN_ACTION": "cross_domain_action",
    "OFFICE_MACROS": "has_macros", "ARCHIVE_PATH_TRAVERSAL": "has_path_traversal",
    "SUSPICIOUS_JS": "looks_obfuscated",
}
