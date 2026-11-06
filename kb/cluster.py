import hashlib
from bs4 import BeautifulSoup

def get_dom_hash(html_text: str) -> str:
    soup = BeautifulSoup(html_text, "html.parser")
    # Берем только названия тегов, без текста и атрибутов (остов DOM)
    skeleton = "".join(tag.name for tag in soup.find_all(True))
    return hashlib.sha256(skeleton.encode()).hexdigest()