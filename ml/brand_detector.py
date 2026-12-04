"""Brand detection and «brand — domain» consistency checking.

This module no longer ships synthetic perceptual hashes: placeholder pHash
strings were not real logos and could only produce meaningless matches.  Real
logo/favicon templates must be supplied explicitly via ``BRAND_REFERENCE_FILE``
(JSON: ``{brand: [phash, ...]}``).  Without templates the detector works with
curated brand names, legitimate domains and textual markers.

It is used for TZ p. 4.1.3/4.1.4.  The Customer's full 175-brand registry and
logo assets are external data and must be provided separately.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .phash import get_phash, hamming_distance

from core.brand_match import (
    BRAND_DOMAINS as _CORE_BRAND_DOMAINS,
    BRAND_KEYWORDS as _CORE_BRAND_KEYWORDS,
)

# Kept for backwards compatibility with older imports.
DEFAULT_BRAND_DOMAINS: dict[str, list[str]] = dict(_CORE_BRAND_DOMAINS)
BRAND_KEYWORDS: dict[str, list[str]] = dict(_CORE_BRAND_KEYWORDS)


def _load_reference_hashes() -> dict[str, list[str]]:
    """Load real logo pHash templates from an explicit file, if configured."""
    path = os.getenv("BRAND_REFERENCE_FILE", "")
    if not path:
        return {}
    candidate = Path(path)
    if not candidate.exists():
        return {}
    try:
        payload = json.loads(candidate.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(payload, dict):
        return {}
    return {
        str(brand): [str(item) for item in hashes]
        for brand, hashes in payload.items()
        if isinstance(hashes, list)
    }


BRAND_REFERENCE_PHASH: dict[str, list[str]] = _load_reference_hashes()


@dataclass
class BrandMatchResult:
    """Результат сопоставления с эталонным брендом."""
    detected_brand: Optional[str] = None
    confidence: float = 0.0
    matched_by: str = "none"  # "phash", "keyword", "domain"
    is_legit_domain: bool = True
    is_mismatch: bool = False  # Бренд имитируется на нелегитимном домене
    reason_code: Optional[str] = None


class VisualBrandDetector:
    """Детектор брендов по реальным pHash-эталонам (опционально) и тексту."""

    def __init__(self, brands_file: Optional[Path] = None, max_hamming_dist: int = 12):
        self.max_hamming_dist = max_hamming_dist
        self.brand_domains = dict(DEFAULT_BRAND_DOMAINS)
        self.brand_keywords = dict(BRAND_KEYWORDS)
        self.reference_hashes = dict(BRAND_REFERENCE_PHASH) or _load_reference_hashes()

        if brands_file and Path(brands_file).exists():
            try:
                with open(brands_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        for b, doms in loaded.items():
                            if b in self.brand_domains:
                                self.brand_domains[b] = list(
                                    set(self.brand_domains[b] + doms)
                                )
                            else:
                                self.brand_domains[b] = doms
            except Exception:
                pass

    def check_domain_legitimacy(self, brand: str, domain_or_url: str) -> bool:
        """Проверяет, принадлежит ли домен легитимным ресурсам бренда."""
        if not brand or brand not in self.brand_domains or not domain_or_url:
            return True

        domain = self._extract_domain(domain_or_url).lower()
        if not domain:
            return True

        legit_domains = [d.lower() for d in self.brand_domains[brand]]
        for legit in legit_domains:
            if domain == legit or domain.endswith("." + legit):
                return True
        return False

    def detect_by_phash(self, image_bytes: bytes) -> tuple[Optional[str], float, int]:
        """Сопоставляет pHash изображения с *реальными* эталонами (если заданы)."""
        if not image_bytes or not self.reference_hashes:
            return None, 0.0, 999

        sample_hash = get_phash(image_bytes)
        if sample_hash.startswith("error"):
            return None, 0.0, 999

        best_brand: Optional[str] = None
        min_dist = 999

        for brand, ref_hashes in self.reference_hashes.items():
            for ref in ref_hashes:
                dist = hamming_distance(sample_hash, ref)
                if dist < min_dist:
                    min_dist = dist
                    best_brand = brand

        if best_brand and min_dist <= self.max_hamming_dist:
            confidence = max(0.0, 1.0 - (min_dist / 64.0))
            return best_brand, round(confidence, 3), min_dist

        return None, 0.0, min_dist

    def detect_by_text(self, text: str) -> tuple[Optional[str], float]:
        """Определяет бренд по текстовым маркерам на странице / в заголовке / названии формы."""
        if not text:
            return None, 0.0

        text_lower = text.lower()
        scores: dict[str, int] = {}

        for brand, keywords in self.brand_keywords.items():
            for kw in keywords:
                matches = len(
                    re.findall(
                        r"(?<![0-9a-zа-яё])" + re.escape(kw) + r"(?![0-9a-zа-яё])",
                        text_lower,
                    )
                )
                if matches > 0:
                    scores[brand] = scores.get(brand, 0) + matches

        if scores:
            best_brand = max(scores, key=scores.get)
            count = scores[best_brand]
            confidence = min(0.95, 0.6 + count * 0.1)
            return best_brand, round(confidence, 3)

        return None, 0.0

    def evaluate(
        self,
        image_bytes: Optional[bytes] = None,
        text: str = "",
        domain_or_url: str = "",
        logo_phash: Optional[str] = None,
    ) -> BrandMatchResult:
        """Комплексная оценка: сопоставление логотипа/текста и проверка домена."""
        brand = None
        conf = 0.0
        matched_by = "none"

        # 1. Попытка визуального сопоставления по реальным pHash-эталонам.
        if image_bytes and self.reference_hashes:
            b, c, _ = self.detect_by_phash(image_bytes)
            if b:
                brand, conf, matched_by = b, c, "phash"

        # 2. Если передан готовый pHash — только при наличии эталонов.
        if not brand and logo_phash and self.reference_hashes:
            min_dist = 999
            best_brand = None
            for b, ref_hashes in self.reference_hashes.items():
                for ref in ref_hashes:
                    dist = hamming_distance(logo_phash, ref)
                    if dist < min_dist:
                        min_dist = dist
                        best_brand = b
            if best_brand and min_dist <= self.max_hamming_dist:
                brand = best_brand
                conf = round(max(0.0, 1.0 - (min_dist / 64.0)), 3)
                matched_by = "phash"

        # 3. Текстовое сопоставление как дополнение.
        if not brand and text:
            b, c = self.detect_by_text(text)
            if b:
                brand, conf, matched_by = b, c, "keyword"

        if not brand:
            return BrandMatchResult()

        # 4. Проверка домена.
        is_legit = self.check_domain_legitimacy(brand, domain_or_url)
        is_mismatch = (not is_legit) and (conf >= 0.70)
        reason = "BRAND_DOMAIN_MISMATCH" if is_mismatch else None

        return BrandMatchResult(
            detected_brand=brand,
            confidence=conf,
            matched_by=matched_by,
            is_legit_domain=is_legit,
            is_mismatch=is_mismatch,
            reason_code=reason,
        )

    def extract_brand_features(
        self,
        image_bytes: Optional[bytes] = None,
        text: str = "",
        domain_or_url: str = "",
        logo_phash: Optional[str] = None,
    ) -> dict[str, float]:
        """Возвращает числовые признаки для ML-модели."""
        res = self.evaluate(
            image_bytes=image_bytes,
            text=text,
            domain_or_url=domain_or_url,
            logo_phash=logo_phash,
        )
        return {
            "brand_detected": 1.0 if res.detected_brand else 0.0,
            "brand_domain_mismatch": 1.0 if res.is_mismatch else 0.0,
            "brand_confidence": float(res.confidence),
        }

    @staticmethod
    def _extract_domain(url_or_dom: str) -> str:
        s = url_or_dom.strip()
        if "://" in s:
            s = s.split("://", 1)[1]
        s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in s:
            s = s.split(":", 1)[0]
        return s.strip()


# Глобальный синглтон детектора
_detector_instance: Optional[VisualBrandDetector] = None


def get_brand_detector() -> VisualBrandDetector:
    global _detector_instance
    if _detector_instance is None:
        data_file = (
            Path(__file__).resolve().parent.parent
            / "data"
            / "brand_domains.json"
        )
        _detector_instance = VisualBrandDetector(
            brands_file=data_file if data_file.exists() else None
        )
    return _detector_instance
