import imagehash
from PIL import Image
from io import BytesIO

def get_phash(image_bytes: bytes) -> str:
    try:
        img = Image.open(BytesIO(image_bytes))
        return str(imagehash.phash(img))
    except Exception as e:
        return f"error: {e}"