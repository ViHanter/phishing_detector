"""Conservative fusion of deterministic rules and optional experimental ML."""
PRIORITY = {"unknown": 0, "clean": 1, "suspicious": 2, "phishing": 3}


def fuse_verdicts(rule_verdict: str, ml_verdict: str | None = None, ml_enabled: bool = False) -> str:
    """Rules remain authoritative; experimental ML may only raise suspicion, never clear a rule."""
    if rule_verdict not in PRIORITY:
        rule_verdict = "unknown"
    if not ml_enabled or ml_verdict not in {"phishing", "suspicious", "clean"}:
        return rule_verdict
    if rule_verdict in {"phishing", "suspicious", "unknown"}:
        return rule_verdict
    if ml_verdict == "phishing":
        return "suspicious"  # unvalidated model cannot independently assert phishing
    if ml_verdict == "suspicious":
        return "suspicious"
    return rule_verdict
