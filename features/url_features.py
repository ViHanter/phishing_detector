"""Runtime URL feature extraction; deliberately performs no network requests."""
from dataclasses import asdict
from parsers.url_parser import parse_url


def extract_url_features(url: str) -> dict:
    parsed = parse_url(url)
    return asdict(parsed)
