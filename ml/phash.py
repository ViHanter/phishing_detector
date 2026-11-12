"""Перцептивное хеширование изображений (pHash / dHash) для детекции логотипов и скриншотов."""

from io import BytesIO
import imagehash
from PIL import Image


def get_phash(image_bytes: bytes) -> str:
    """Вычисляет перцептивный хеш (pHash) изображения.
    
    Сохраняет обратную совместимость с существующим CLI/кодом.
    """
    if not image_bytes:
        return "error: empty image bytes"
    try:
        img = Image.open(BytesIO(image_bytes))
        return str(imagehash.phash(img))
    except Exception as e:
        return f"error: {e}"


def get_dhash(image_bytes: bytes) -> str:
    """Вычисляет разностный хеш (dHash) изображения."""
    if not image_bytes:
        return "error: empty image bytes"
    try:
        img = Image.open(BytesIO(image_bytes))
        return str(imagehash.dhash(img))
    except Exception as e:
        return f"error: {e}"


def hamming_distance(hash1: str, hash2: str) -> int:
    """Вычисляет расстояние Хэмминга между двумя hex-хешами.
    
    Чем меньше расстояние, тем более похожи изображения.
    Расстояние 0..10 обычно свидетельствует о практически идентичных логотипах.
    """
    if not hash1 or not hash2 or hash1.startswith("error") or hash2.startswith("error"):
        return 999
    try:
        h1 = imagehash.hex_to_hash(hash1)
        h2 = imagehash.hex_to_hash(hash2)
        return int(h1 - h2)
    except Exception:
        # Посимвольное сравнение в случае ошибки формата
        try:
            val1 = int(hash1, 16)
            val2 = int(hash2, 16)
            return bin(val1 ^ val2).count("1")
        except Exception:
            return 999


def hash_similarity(hash1: str, hash2: str, hash_size: int = 8) -> float:
    """Вычисляет сходство перцептивных хешей от 0.0 (разные) до 1.0 (идентичные)."""
    dist = hamming_distance(hash1, hash2)
    if dist >= 999:
        return 0.0
    max_dist = hash_size * hash_size  # 64 бита по умолчанию
    similarity = max(0.0, 1.0 - (dist / max_dist))
    return round(similarity, 4)
