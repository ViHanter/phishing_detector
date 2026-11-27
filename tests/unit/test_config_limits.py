import os
import subprocess
import sys


def test_non_positive_upload_limit_fails_fast():
    env = os.environ.copy()
    env["MAX_UPLOAD_BYTES"] = "-1"
    result = subprocess.run(
        [sys.executable, "-c", "import core.config"],
        env=env, capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "MAX_UPLOAD_BYTES" in result.stderr
