from dataclasses import dataclass, field
from typing import Any

@dataclass
class Reason:
    code: str
    level: str
    evidence: str = ""

@dataclass
class AnalysisResult:
    sha256: str
    type: str
    verdict: str = "unknown"  # phishing, suspicious, clean, unknown
    reasons: list[Reason] = field(default_factory=list)
    features: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    ml: dict[str, Any] | None = None