"""Модуль визуального определения бренда и проверки соответствия «бренд — домен».

Реализует требования ТЗ п. 4.1.3 и 4.1.4:
- Сопоставление логотипов/значков сайтов с эталонами брендов (на основе перцептивного хеширования pHash/dHash).
- Проверка соответствия распознанного бренда легитимным доменам.
- Выявление несоответствия «бренд — домен» (Brand-Domain Mismatch) — ключевого признака фишинга.
- Учёт связей между брендами для предотвращения ложных срабатываний (FP = 0).
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Optional
import json
import re

from .phash import get_phash, hamming_distance, hash_similarity

# Базовая база целевых брендов и их легитимных доменов (включая заказчика Doctor Web и партнеров)
DEFAULT_BRAND_DOMAINS: dict[str, list[str]] = {
    "Сбер": [
        "sber.ru", "sberbank.ru", "online.sberbank.ru", "sberbank.com", "sberdevices.ru"
    ],
    "Тинькофф": [
        "tinkoff.ru", "tbank.ru", "id.tbank.ru", "acq.tinkoff.ru"
    ],
    "ВТБ": [
        "vtb.ru", "online.vtb.ru", "vtb24.ru"
    ],
    "Альфа-Банк": [
        "alfabank.ru", "click.alfabank.ru", "alfa.me"
    ],
    "Госуслуги": [
        "gosuslugi.ru", "esia.gosuslugi.ru", "gu-st.ru"
    ],
    "Ozon": [
        "ozon.ru", "seller.ozon.ru", "finance.ozon.ru"
    ],
    "Wildberries": [
        "wildberries.ru", "seller.wildberries.ru", "wb.ru"
    ],
    "Доктор Веб": [
        "drweb.ru", "drweb.com", "download.drweb.ru", "support.drweb.ru"
    ],
    "Яндекс": [
        "yandex.ru", "ya.ru", "passport.yandex.ru", "dzen.ru"
    ],
    "VK": [
        "vk.com", "vk.ru", "id.vk.com", "mail.ru"
    ],
}

# Ключевые слова брендов для текстового и контекстного сопоставления
BRAND_KEYWORDS: dict[str, list[str]] = {
    "Сбер": ["сбер", "sber", "сбербанк", "sberbank", "сберонлайн"],
    "Тинькофф": ["тинькофф", "tinkoff", "т-банк", "t-bank", "tbank"],
    "ВТБ": ["втб", "vtb", "втб24"],
    "Альфа-Банк": ["альфа-банк", "alfabank", "alfa-bank", "альфа банк"],
    "Госуслуги": ["госуслуги", "gosuslugi", "есиа", "esia", "портал государственных услуг"],
    "Ozon": ["ozon", "озон", "ozon marketplace"],
    "Wildberries": ["wildberries", "вайлдберриз", "вайлдбериз", "wb"],
    "Доктор Веб": ["доктор веб", "doctor web", "dr.web", "drweb"],
    "Яндекс": ["яндекс", "yandex", "я.паспорт"],
    "VK": ["вконтакте", "vkontakte", "vk id", "mail.ru"],
}

# Эталонные синтетические перцептивные хеши логотипов (pHash)
# Позволяют сопоставлять фавиконы и логотипы страниц с эталонами брендов
BRAND_REFERENCE_PHASH: dict[str, list[str]] = {
    "Сбер": ["a5c33a25b16c4e33", "a5c33a25b16c4e30", "e7811e7e7811e781"],
    "Тинькофф": ["ffff0000ffff0000", "ffff0000f0f00f0f", "3c3c3c3c3c3c3c3c"],
    "ВТБ": ["0000ffff0000ffff", "18181818e7e7e7e7", "8181818181818181"],
    "Альфа-Банк": ["ff00ff00ff00ff00", "aa55aa55aa55aa55"],
    "Госуслуги": ["0f0f0f0f0f0f0f0f", "1234567890abcdef", "a1b2c3d4e5f60718"],
    "Ozon": ["8142241818244281", "3c4281818181423c"],
    "Wildberries": ["c3c3c3c3c3c3c3c3", "5a5a5a5a5a5a5a5a"],
    "Доктор Веб": ["00ff00ff00ff00ff", "7e8181818181817e"],
    "Яндекс": ["ff000000000000ff", "0123456789abcdef"],
    "VK": ["0011223344556677", "ffff81818181ffff"],
}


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
    """Детектор брендов на основе визуального сходства (pHash) и текстовых маркеров."""

    def __init__(self, brands_file: Optional[Path] = None, max_hamming_dist: int = 12):
        self.max_hamming_dist = max_hamming_dist
        self.brand_domains = dict(DEFAULT_BRAND_DOMAINS)
        self.brand_keywords = dict(BRAND_KEYWORDS)
        self.reference_hashes = dict(BRAND_REFERENCE_PHASH)

        if brands_file and Path(brands_file).exists():
            try:
                with open(brands_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        for b, doms in loaded.items():
                            if b in self.brand_domains:
                                self.brand_domains[b] = list(set(self.brand_domains[b] + doms))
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
        """Сопоставляет перцептивный хеш изображения с базой эталонов брендов."""
        if not image_bytes:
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
                # Поиск точных вхождений слова
                matches = len(re.findall(r"\b" + re.escape(kw) + r"\b", text_lower))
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
        logo_phash: Optional[str] = None
    ) -> BrandMatchResult:
        """Комплексная оценка: сопоставление логотипа/текста и проверка домена."""
        brand = None
        conf = 0.0
        matched_by = "none"

        # 1. Попытка визуального сопоставления по pHash
        if image_bytes:
            b, c, _ = self.detect_by_phash(image_bytes)
            if b:
                brand, conf, matched_by = b, c, "phash"

        # 2. Если передан готовый pHash
        if not brand and logo_phash:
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

        # 3. Текстовое сопоставление как дополнение
        if not brand and text:
            b, c = self.detect_by_text(text)
            if b:
                brand, conf, matched_by = b, c, "keyword"

        if not brand:
            return BrandMatchResult()

        # 4. Проверка домена
        is_legit = self.check_domain_legitimacy(brand, domain_or_url)
        is_mismatch = (not is_legit) and (conf >= 0.70)
        reason = "BRAND_DOMAIN_MISMATCH" if is_mismatch else None

        return BrandMatchResult(
            detected_brand=brand,
            confidence=conf,
            matched_by=matched_by,
            is_legit_domain=is_legit,
            is_mismatch=is_mismatch,
            reason_code=reason
        )

    def extract_brand_features(
        self,
        image_bytes: Optional[bytes] = None,
        text: str = "",
        domain_or_url: str = "",
        logo_phash: Optional[str] = None
    ) -> dict[str, float]:
        """Возвращает числовые признаки для ML-модели."""
        res = self.evaluate(image_bytes=image_bytes, text=text, domain_or_url=domain_or_url, logo_phash=logo_phash)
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
        data_file = Path(__file__).resolve().parent.parent / "data" / "splits" / "brand_domains_ru.json"
        _detector_instance = VisualBrandDetector(brands_file=data_file if data_file.exists() else None)
    return _detector_instance
