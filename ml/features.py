def to_vector(result_dict: dict) -> list[float]:
    f = result_dict.get("features", {})
    return [
        float(f.get("is_ip_host", False)),
        float(f.get("is_idn", False)),
        float(bool(f.get("shortener", ""))),
        float(f.get("has_credentials", False)),
        float(f.get("cross_domain_action", False)),
        float(f.get("password_capture", False)),
        float(f.get("reply_to_domain_mismatch", False)),
        float(f.get("has_macros", False)),
        float(f.get("has_javascript", False)),
        float(f.get("has_path_traversal", False)),
    ]

FEATURE_NAMES = [
    "is_ip_host", "is_idn", "shortener", "has_credentials",
    "cross_domain_action", "password_capture", "reply_to_mismatch",
    "has_macros", "has_javascript", "path_traversal"
]