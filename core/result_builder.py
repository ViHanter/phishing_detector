"""Small helpers for normalized analysis results."""
from dataclasses import asdict
from .schemas import AnalysisResult


def result_to_dict(result: AnalysisResult) -> dict:
    return asdict(result)
