from core.verdict_fusion import fuse_verdicts


def test_deterministic_phishing_cannot_be_downgraded():
    assert fuse_verdicts("phishing", "clean", True) == "phishing"


def test_experimental_ml_cannot_assert_phishing_alone():
    assert fuse_verdicts("clean", "phishing", True) == "suspicious"


def test_ml_disabled_keeps_rule_verdict():
    assert fuse_verdicts("clean", "suspicious", False) == "clean"
