import re
from typing import Any

def sanitize_text(text: Any, max_length: int = 80) -> str:
    """
    Kullanıcı girdilerini ve ağ başlıklarını LLM Prompt Enjeksiyonuna (Prompt Injection)
    karşı temizler. Yalnızca güvenli karakterleri tutar, uzunluğu sınırlar ve
    kontrol karakterlerini, tırnakları, süslü ve köşeli parantezleri ayıklar.
    """
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)

    # 1. Baş ve sondaki boşlukları kaldır ve uzunluk sınırla
    cleaned = text.strip()[:max_length]

    # 2. Tehlikeli prompt manipülasyon karakterlerini temizle (tırnak, parantez, ters bölü vb.)
    # Yalnızca alfanümerik, boşluk, alt çizgi, tire, nokta, iki nokta ve bölüye izin verilir
    cleaned = re.sub(r'[^a-zA-Z0-9_\-\./:\s=,]', '', cleaned)

    # 3. Ardışık boşlukları teke indir
    cleaned = re.sub(r'\s+', ' ', cleaned)

    return cleaned.strip()

def sanitize_user_agent(ua: Any, max_length: int = 70) -> str:
    """
    User-Agent başlığını LLM prompt'u için güvenli hale getirir.
    """
    return sanitize_text(ua, max_length=max_length)

def sanitize_endpoint(ep: Any, max_length: int = 60) -> str:
    """
    HTTP istek yolunu güvenli hale getirir.
    """
    return sanitize_text(ep, max_length=max_length)
